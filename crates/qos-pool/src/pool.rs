use std::collections::HashSet;
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use nlink_tc::{HtbClassSpec, TcError, TcMonitor, TcSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::allocator::{AllocOutcome, BucketKey, ClassAllocator, WanScope};
use crate::error::PoolError;
use crate::iface::{IfaceTarget, InterfaceTable};
use crate::types::{ClassId, ClientKey, PoolConfig, PoolMetrics, Qos, WanId};
use crate::worker;

pub(crate) struct PoolState<K> {
    pub(crate) alloc: ClassAllocator<K>,
    pub(crate) ifaces: InterfaceTable,
}

#[derive(Debug, Default)]
pub(crate) struct MetricsCounters {
    pub(crate) allocated_total: AtomicU64,
    pub(crate) evictions: AtomicU64,
    pub(crate) reconcile_runs: AtomicU64,
    pub(crate) reconcile_repairs: AtomicU64,
    pub(crate) overruns: AtomicU64,
}

impl MetricsCounters {
    pub(crate) fn snapshot(
        &self,
        active_classes: usize,
        idle_classes: usize,
        active_inner_classes: usize,
        idle_inner_classes: usize,
    ) -> PoolMetrics {
        PoolMetrics {
            active_classes,
            idle_classes,
            active_inner_classes,
            idle_inner_classes,
            allocated_total: self.allocated_total.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            reconcile_runs: self.reconcile_runs.load(Ordering::Relaxed),
            reconcile_repairs: self.reconcile_repairs.load(Ordering::Relaxed),
            overruns: self.overruns.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct QosPoolInner<K> {
    pub(crate) cfg: PoolConfig,
    pub(crate) socket: TcSocket,
    pub(crate) state: Mutex<PoolState<K>>,
    pub(crate) metrics: MetricsCounters,
    pub(crate) shutdown: AtomicBool,
    pub(crate) shutdown_tx: Notify,
    pub(crate) worker: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl<K> QosPoolInner<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    pub(crate) fn new(cfg: PoolConfig, socket: TcSocket) -> Self {
        let alloc = ClassAllocator::new(cfg.min_class, cfg.max_class);
        let ifaces = InterfaceTable::new(cfg.lan_iface.clone(), cfg.default_wans.clone());
        Self {
            cfg,
            socket,
            state: Mutex::new(PoolState { alloc, ifaces }),
            metrics: MetricsCounters::default(),
            shutdown: AtomicBool::new(false),
            shutdown_tx: Notify::new(),
            worker: tokio::sync::Mutex::new(None),
        }
    }

    pub fn release_ref(&self, id: ClassId) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.alloc.release_ref(id);
    }

    pub(crate) async fn probe_and_update_ifaces(
        &self,
        names: &[String],
    ) -> Result<Vec<u32>, TcError> {
        let mut probed = Vec::with_capacity(names.len());
        for name in names {
            if let Some(info) = self.socket.get_link_by_name(name).await? {
                probed.push(info);
            }
        }
        let mut up_to_reconcile = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for info in &probed {
                guard.ifaces.apply_link_info(info);
                if info.is_up {
                    up_to_reconcile.push(info.ifindex);
                }
            }
        }
        Ok(up_to_reconcile)
    }

    pub(crate) async fn reconcile_interface(&self, ifindex: u32) -> Result<u64, TcError> {
        self.metrics.reconcile_runs.fetch_add(1, Ordering::Relaxed);
        let mut repairs = 0u64;

        let has_root = match self.socket.has_htb_root(ifindex).await {
            Ok(has) => has,
            Err(e) if e.is_not_found() => {
                self.mark_iface_down(ifindex);
                return Ok(0);
            }
            Err(e) => return Err(e),
        };

        if !has_root {
            match self
                .socket
                .ensure_htb_root(ifindex, ClassId::DEFAULT_MINOR)
                .await
            {
                Ok(()) => {
                    repairs += 1;
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    guard.ifaces.mark_root_installed(ifindex);
                }
                Err(e) if e.is_not_found() => {
                    self.mark_iface_down(ifindex);
                    return Ok(0);
                }
                Err(e) => return Err(e),
            }
        } else {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.ifaces.mark_root_installed(ifindex);
        }

        let desired: Vec<HtbClassSpec> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.ifaces.is_up_ifindex(ifindex) {
                return Ok(repairs);
            }
            let buckets = guard.alloc.active_buckets_snapshot();
            buckets
                .into_iter()
                .filter_map(|(cid, key)| {
                    guard
                        .ifaces
                        .desired_spec_for_ifindex(key.qos, &key.wans, ifindex, cid)
                })
                .collect()
        };

        for spec in &desired {
            match self.socket.upsert_htb_class(ifindex, *spec).await {
                Ok(()) => {}
                Err(e) if e.is_not_found() => {
                    self.mark_iface_down(ifindex);
                    return Ok(repairs);
                }
                Err(e) => return Err(e),
            }
        }

        let kernel_classes = match self.socket.dump_htb_classes(ifindex).await {
            Ok(list) => list,
            Err(e) if e.is_not_found() => {
                self.mark_iface_down(ifindex);
                return Ok(repairs);
            }
            Err(e) => return Err(e),
        };

        let desired_ids: HashSet<u16> = desired.iter().map(|s| s.class_id).collect();
        let orphans = filter_scoped_orphans(
            &kernel_classes,
            &desired_ids,
            self.cfg.min_class,
            self.cfg.max_class,
        );

        if !orphans.is_empty() {
            match self
                .socket
                .delete_htb_classes_batch(ifindex, &orphans)
                .await
            {
                Ok(()) => {
                    repairs += orphans.len() as u64;
                }
                Err(e) if e.is_not_found() => {
                    self.mark_iface_down(ifindex);
                }
                Err(e) => return Err(e),
            }
        }

        if repairs > 0 {
            self.metrics
                .reconcile_repairs
                .fetch_add(repairs, Ordering::Relaxed);
        }
        Ok(repairs)
    }

    pub(crate) fn mark_iface_down(&self, ifindex: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.ifaces.mark_down_by_ifindex(ifindex);
    }
}

pub(crate) fn filter_scoped_orphans(
    kernel_classes: &[u16],
    desired_ids: &HashSet<u16>,
    min_class: u16,
    max_class: u16,
) -> Vec<u16> {
    kernel_classes
        .iter()
        .copied()
        .filter(|cid| (min_class..=max_class).contains(cid) && !desired_ids.contains(cid))
        .collect()
}

/// Manages a pool of Linux HTB traffic-control classes across configured LAN and WAN interfaces.
pub struct QosPool<K = ClientKey> {
    pub(crate) inner: Arc<QosPoolInner<K>>,
}

impl<K> QosPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Validates configuration, initializes root HTB qdiscs on available interfaces, and spawns the background worker.
    pub async fn start(cfg: PoolConfig) -> Result<Self, PoolError> {
        cfg.validate()?;
        let socket = TcSocket::connect()?;
        let monitor = TcMonitor::connect()?;
        let inner = Arc::new(QosPoolInner::new(cfg, socket));

        let names = {
            let guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.ifaces.tracked_names()
        };
        let up_ifindexes = inner.probe_and_update_ifaces(&names).await?;
        for ifindex in up_ifindexes {
            inner.reconcile_interface(ifindex).await?;
        }

        let handle = worker::spawn_worker(Arc::clone(&inner), monitor);
        *inner.worker.lock().await = Some(handle);
        Ok(Self { inner })
    }

    pub async fn allocate(
        &self,
        qos: Qos,
        wans: Option<&[WanId]>,
        client: Option<K>,
    ) -> Result<QosToken<K>, PoolError> {
        let class_id = self.allocate_ref(qos, wans, client).await?;
        Ok(QosToken {
            class_id,
            pool: Arc::clone(&self.inner),
        })
    }

    /// Allocates or reuses an HTB class for the specified limits, WAN scope, and client key.
    pub async fn allocate_ref(
        &self,
        qos: Qos,
        wans: Option<&[WanId]>,
        client: Option<K>,
    ) -> Result<Option<ClassId>, PoolError> {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(PoolError::Shutdown);
        }
        qos.validate()?;
        if qos.is_unlimited() {
            return Ok(None);
        }

        let scope = WanScope::from_opt(wans);
        if let WanScope::Explicit(ref list) = scope {
            let to_probe = {
                let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.ifaces.register_explicit_wans(list)
            };
            if !to_probe.is_empty() {
                self.inner.probe_and_update_ifaces(&to_probe).await?;
            }
        }

        let key = BucketKey {
            qos,
            wans: scope,
            client,
        };

        enum ProvisionPlan<K> {
            Ready(ClassId),
            Sync {
                class_id: ClassId,
                key: BucketKey<K>,
                targets: Vec<IfaceTarget>,
                stale_ifindexes: Vec<u32>,
                rollback_on_err: bool,
            },
        }

        let plan = {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let outcome = guard.alloc.allocate_or_reuse(key.clone())?;
            match outcome {
                AllocOutcome::ReusedExisting {
                    class_id,
                    needs_provision: false,
                    ..
                } => ProvisionPlan::Ready(class_id),
                AllocOutcome::ReusedExisting {
                    class_id,
                    needs_provision: true,
                    ..
                } => {
                    let targets = guard.ifaces.target_ifaces_for_bucket(key.qos, &key.wans);
                    ProvisionPlan::Sync {
                        class_id,
                        key,
                        targets,
                        stale_ifindexes: Vec::new(),
                        rollback_on_err: false,
                    }
                }
                AllocOutcome::NewlyAllocated { class_id, key } => {
                    self.inner
                        .metrics
                        .allocated_total
                        .fetch_add(1, Ordering::Relaxed);
                    let targets = guard.ifaces.target_ifaces_for_bucket(key.qos, &key.wans);
                    ProvisionPlan::Sync {
                        class_id,
                        key,
                        targets,
                        stale_ifindexes: Vec::new(),
                        rollback_on_err: true,
                    }
                }
                AllocOutcome::EvictedAndAllocated {
                    class_id,
                    evicted_key,
                    key,
                } => {
                    self.inner.metrics.evictions.fetch_add(1, Ordering::Relaxed);
                    self.inner
                        .metrics
                        .allocated_total
                        .fetch_add(1, Ordering::Relaxed);
                    let targets = guard.ifaces.target_ifaces_for_bucket(key.qos, &key.wans);
                    let target_set: HashSet<u32> = targets.iter().map(|t| t.ifindex).collect();
                    let stale_ifindexes = guard
                        .ifaces
                        .target_ifaces_for_bucket(evicted_key.qos, &evicted_key.wans)
                        .into_iter()
                        .map(|t| t.ifindex)
                        .filter(|idx| !target_set.contains(idx))
                        .collect();
                    ProvisionPlan::Sync {
                        class_id,
                        key,
                        targets,
                        stale_ifindexes,
                        rollback_on_err: true,
                    }
                }
            }
        };

        let class_id = match plan {
            ProvisionPlan::Ready(id) => id,
            ProvisionPlan::Sync {
                class_id,
                key,
                targets,
                stale_ifindexes,
                rollback_on_err,
            } => {
                for stale_ifindex in stale_ifindexes {
                    match self
                        .inner
                        .socket
                        .delete_htb_classes_batch(stale_ifindex, &[class_id.get()])
                        .await
                    {
                        Ok(()) => {}
                        Err(e) if e.is_not_found() => {
                            self.inner.mark_iface_down(stale_ifindex);
                        }
                        Err(e) => {
                            if rollback_on_err {
                                let mut guard =
                                    self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                                guard.alloc.rollback_if_unshared(class_id, &key);
                            }
                            return Err(PoolError::Netlink(e));
                        }
                    }
                }

                for target in targets {
                    if target.needs_root {
                        match self
                            .inner
                            .socket
                            .ensure_htb_root(target.ifindex, ClassId::DEFAULT_MINOR)
                            .await
                        {
                            Ok(()) => {
                                let mut guard =
                                    self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                                guard.ifaces.mark_root_installed(target.ifindex);
                            }
                            Err(e) if e.is_not_found() => {
                                self.inner.mark_iface_down(target.ifindex);
                                continue;
                            }
                            Err(e) => {
                                if rollback_on_err {
                                    let mut guard =
                                        self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.alloc.rollback_if_unshared(class_id, &key);
                                }
                                return Err(PoolError::Netlink(e));
                            }
                        }
                    }

                    let spec = HtbClassSpec {
                        class_id: class_id.get(),
                        parent_class_id: None,
                        rate_kbps: target.rate_kbps,
                        ceil_kbps: target.rate_kbps,
                        burst_kb: None,
                        mtu: target.mtu,
                    };
                    match self
                        .inner
                        .socket
                        .upsert_htb_class(target.ifindex, spec)
                        .await
                    {
                        Ok(()) => {}
                        Err(e) if e.is_not_found() => {
                            self.inner.mark_iface_down(target.ifindex);
                        }
                        Err(e) => {
                            if rollback_on_err {
                                let mut guard =
                                    self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                                guard.alloc.rollback_if_unshared(class_id, &key);
                            }
                            return Err(PoolError::Netlink(e));
                        }
                    }
                }

                {
                    let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    guard.alloc.mark_provisioned(class_id, &key);
                }
                class_id
            }
        };

        Ok(Some(class_id))
    }

    /// Dynamically updates default WAN interfaces and reconciles affected interfaces.
    pub async fn set_default_wans(&self, wans: Vec<WanId>) -> Result<(), PoolError> {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(PoolError::Shutdown);
        }

        let upd = {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.ifaces.set_default_wans(wans)
        };

        let mut to_reconcile = upd.affected_up_ifindexes;
        if !upd.added_to_probe.is_empty() {
            let newly_up = self
                .inner
                .probe_and_update_ifaces(&upd.added_to_probe)
                .await?;
            to_reconcile.extend(newly_up);
        }

        let mut seen = HashSet::with_capacity(to_reconcile.len());
        for ifindex in to_reconcile {
            if seen.insert(ifindex) {
                self.inner.reconcile_interface(ifindex).await?;
            }
        }
        Ok(())
    }

    /// Returns a snapshot of pool usage and background worker counters.
    pub fn metrics(&self) -> PoolMetrics {
        let (active, idle) = {
            let guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.alloc.counts()
        };
        self.inner.metrics.snapshot(active, idle, 0, 0)
    }

    /// Stops and joins the background worker while leaving kernel HTB qdiscs and classes intact.
    pub async fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::Release);
        self.inner.shutdown_tx.notify_one();
        let handle = self.inner.worker.lock().await.take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

/// RAII token keeping a `ClassId` bucket active until dropped.
pub struct QosToken<K = ClientKey>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    pub(crate) class_id: Option<ClassId>,
    pub(crate) pool: Arc<QosPoolInner<K>>,
}

impl<K> QosToken<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Returns the `ClassId` (`1..=65534`), or `0` when the flow is unlimited.
    pub fn class_id(&self) -> u16 {
        self.class_id.map_or(0, ClassId::get)
    }
}

impl<K> Drop for QosToken<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn drop(&mut self) {
        if let Some(id) = self.class_id {
            self.pool.release_ref(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn test_pool(min_class: u16, max_class: u16) -> QosPool<IpAddr> {
        let cfg = PoolConfig {
            min_class,
            max_class,
            ..PoolConfig::default()
        };
        let sock = TcSocket::connect().expect("AF_NETLINK socket opens without root");
        QosPool {
            inner: Arc::new(QosPoolInner::new(cfg, sock)),
        }
    }

    #[tokio::test]
    async fn unlimited_token_is_zero_and_zero_rate_is_rejected() {
        let pool = test_pool(10, 20);

        let unlim = pool
            .allocate(Qos::UNLIMITED, None, None)
            .await
            .expect("unlimited always succeeds");
        assert_eq!(unlim.class_id(), 0);
        assert_eq!(pool.metrics().active_classes, 0);
        drop(unlim);
        assert_eq!(pool.metrics().idle_classes, 0);

        let invalid = pool
            .allocate(
                Qos {
                    download_kbps: Some(0),
                    upload_kbps: None,
                },
                None,
                None,
            )
            .await;
        assert!(matches!(invalid, Err(PoolError::InvalidRate)));
        assert_eq!(pool.metrics().allocated_total, 0);
    }

    #[tokio::test]
    async fn token_drop_transitions_refcount_synchronously_without_syscalls() {
        let pool = test_pool(100, 110);
        let t1 = pool
            .allocate(
                Qos {
                    download_kbps: Some(10_000),
                    upload_kbps: None,
                },
                None,
                None,
            )
            .await
            .expect("alloc with no UP interfaces still reserves slot");
        let cid = t1.class_id();
        assert!((100..=110).contains(&cid));

        let t2 = pool
            .allocate(
                Qos {
                    download_kbps: Some(10_000),
                    upload_kbps: None,
                },
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(t2.class_id(), cid);

        let snap = pool.metrics();
        assert_eq!(snap.active_classes, 1);
        assert_eq!(snap.idle_classes, 0);
        assert_eq!(snap.allocated_total, 1);

        drop(t1);
        assert_eq!(pool.metrics().active_classes, 1);
        drop(t2);
        let after = pool.metrics();
        assert_eq!(after.active_classes, 0);
        assert_eq!(after.idle_classes, 1);
    }

    #[test]
    fn filter_scoped_orphans_preserves_static_classes_outside_range() {
        let kernel = [10, 50, 100, 101, 105, 20000];
        let desired: HashSet<u16> = [100, 105].into_iter().collect();
        let orphans = filter_scoped_orphans(&kernel, &desired, 100, 500);
        assert_eq!(orphans, vec![101]);
    }
}
