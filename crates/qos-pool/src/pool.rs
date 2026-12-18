use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use nlink_tc::{HtbClassSpec, HtbObservedClass, TcError, TcMonitor, TcSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::allocator::{ClassAllocator, NodeKey, WanScope};
use crate::error::PoolError;
use crate::iface::{InterfaceTable, NodeIfaceTarget};
use crate::types::{
    ClassId, ClientKey, DirChain, HierarchicalQos, PoolConfig, PoolMetrics, Qos, RateTier, ScopeId,
    WanId,
};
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
    /// Serializes slow-path Netlink mutations (`ProvisionPlan::Sync`, `run_gc_pass`, `reconcile_interface`).
    /// Never acquired on hot-path `Ready` cache hits or inside `QosToken::drop`.
    pub(crate) netlink_op_lock: tokio::sync::Mutex<()>,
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
            netlink_op_lock: tokio::sync::Mutex::new(()),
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
        let _op_guard = self.netlink_op_lock.lock().await;
        self.reconcile_interface_locked(ifindex).await
    }

    pub(crate) async fn reconcile_interface_locked(&self, ifindex: u32) -> Result<u64, TcError> {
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

        let (mut desired_inners, desired_leaves): (Vec<(u8, HtbClassSpec)>, Vec<HtbClassSpec>) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.ifaces.is_up_ifindex(ifindex) {
                return Ok(repairs);
            }
            let mut inners = Vec::new();
            let mut leaves = Vec::new();
            for node in guard.alloc.active_nodes_snapshot() {
                if let Some((is_inner, spec)) = guard.ifaces.desired_spec_for_node_on_ifindex(
                    node.class_id,
                    &node.key,
                    node.eff_rate_kbps,
                    node.eff_ceil_kbps,
                    ifindex,
                ) {
                    if is_inner {
                        inners.push((node.depth, spec));
                    } else {
                        leaves.push(spec);
                    }
                }
            }
            (inners, leaves)
        };

        desired_inners.sort_by_key(|(depth, spec)| (*depth, spec.class_id));

        let desired_parents: HashMap<u16, Option<u16>> = desired_inners
            .iter()
            .map(|(_, s)| (s.class_id, s.parent_class_id))
            .chain(
                desired_leaves
                    .iter()
                    .map(|s| (s.class_id, s.parent_class_id)),
            )
            .collect();

        // 1. Dump full observed hierarchy BEFORE upserting so orphans and reparent-drifted classes
        //    (plus their in-range descendants) are deleted bottom-up prior to recreation.
        let observed = match self.socket.dump_htb_classes_with_parent(ifindex).await {
            Ok(list) => list,
            Err(e) if e.is_no_device() => {
                self.mark_iface_down(ifindex);
                return Ok(repairs);
            }
            Err(e) if e.is_missing_object() => Vec::new(),
            Err(e) => return Err(e),
        };

        let cleanup = filter_scoped_cleanup_order(
            &observed,
            &desired_parents,
            self.cfg.min_class,
            self.cfg.max_class,
        );

        if !cleanup.is_empty() {
            match self
                .socket
                .delete_htb_classes_batch(ifindex, &cleanup)
                .await
            {
                Ok(()) => {
                    repairs += cleanup.len() as u64;
                }
                Err(e) if e.is_no_device() => {
                    self.mark_iface_down(ifindex);
                    return Ok(repairs);
                }
                Err(e) if e.is_missing_object() => {}
                Err(TcError::Kernel { code: 16, .. }) => {
                    tracing::warn!(
                        ifindex,
                        "reconcile cleanup encountered EBUSY (external unmanaged child class?)"
                    );
                }
                Err(e) => return Err(e),
            }
        }

        // 2. Restore inner parents top-down (`depth` ascending), then leaves.
        for (_, spec) in &desired_inners {
            match self.socket.upsert_htb_parent_class(ifindex, *spec).await {
                Ok(()) => {}
                Err(e) if e.is_no_device() => {
                    self.mark_iface_down(ifindex);
                    return Ok(repairs);
                }
                Err(e) => return Err(e),
            }
        }

        for spec in &desired_leaves {
            match self.socket.upsert_htb_class(ifindex, *spec).await {
                Ok(()) => {}
                Err(e) if e.is_no_device() => {
                    self.mark_iface_down(ifindex);
                    return Ok(repairs);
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

/// Computes the bottom-up deletion order for kernel HTB classes inside `min_class..=max_class`
/// that are either orphaned (absent from `desired`) or reparent-drifted (`observed.parent != desired.parent`),
/// including all in-range observed descendants of such classes.
/// Classes outside `min_class..=max_class` are never touched.
pub(crate) fn filter_scoped_cleanup_order(
    observed: &[HtbObservedClass],
    desired: &HashMap<u16, Option<u16>>,
    min_class: u16,
    max_class: u16,
) -> Vec<u16> {
    let parent_of: HashMap<u16, Option<u16>> = observed
        .iter()
        .map(|c| (c.class_id, c.parent_class_id))
        .collect();

    let mut to_delete: HashSet<u16> = HashSet::new();
    for c in observed {
        if !(min_class..=max_class).contains(&c.class_id) {
            continue;
        }
        let needs_delete = match desired.get(&c.class_id) {
            None => true,
            Some(&desired_parent) => c.parent_class_id != desired_parent,
        };
        if needs_delete {
            to_delete.insert(c.class_id);
        }
    }

    // Propagate deletion to in-range descendants whose parent is scheduled for deletion.
    loop {
        let mut added = false;
        for c in observed {
            if !(min_class..=max_class).contains(&c.class_id) || to_delete.contains(&c.class_id) {
                continue;
            }
            if c.parent_class_id.is_some_and(|p| to_delete.contains(&p)) {
                to_delete.insert(c.class_id);
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    // Compute observed depth safely (guarding against synthetic cycles) and sort deepest-first.
    let mut ordered: Vec<(usize, u16)> = to_delete
        .into_iter()
        .map(|cid| {
            let mut depth = 0usize;
            let mut cur = cid;
            let mut visited = HashSet::new();
            visited.insert(cur);
            while let Some(Some(parent)) = parent_of.get(&cur).copied() {
                if !visited.insert(parent) {
                    break;
                }
                depth += 1;
                cur = parent;
            }
            (depth, cid)
        })
        .collect();

    ordered.sort_by_key(|&(depth, cid)| (Reverse(depth), cid));
    ordered.into_iter().map(|(_, cid)| cid).collect()
}

struct NodeProvisionOp<K> {
    class_id: ClassId,
    key: NodeKey<K>,
    newly_created: bool,
    targets: Vec<NodeIfaceTarget>,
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

    /// Allocates or reuses a flat HTB class and returns an RAII `QosToken`.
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

    /// Allocates or reuses a flat HTB class for the specified limits, WAN scope, and client key.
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

        let plan = HierarchicalQos {
            download: qos.download_kbps.map_or(DirChain::Unlimited, |ceil_kbps| {
                DirChain::Flat(RateTier {
                    scope: ScopeId::ANONYMOUS,
                    client: client.clone(),
                    ceil_kbps,
                    burst_kb: None,
                })
            }),
            upload: qos.upload_kbps.map_or(DirChain::Unlimited, |ceil_kbps| {
                DirChain::Flat(RateTier {
                    scope: ScopeId::ANONYMOUS,
                    client,
                    ceil_kbps,
                    burst_kb: None,
                })
            }),
        };
        self.allocate_hierarchical_ref(plan, wans).await
    }

    /// Allocates or reuses an asymmetric HTB hierarchy and returns an RAII `QosToken`
    /// holding the single leaf `ClassId` shared across both directions.
    pub async fn allocate_hierarchical(
        &self,
        plan: HierarchicalQos<K>,
        wans: Option<&[WanId]>,
    ) -> Result<QosToken<K>, PoolError> {
        let class_id = self.allocate_hierarchical_ref(plan, wans).await?;
        Ok(QosToken {
            class_id,
            pool: Arc::clone(&self.inner),
        })
    }

    /// Allocates or reuses an asymmetric HTB hierarchy and returns `Some(leaf_class_id)`
    /// (or `None` when unlimited in both directions).
    pub async fn allocate_hierarchical_ref(
        &self,
        plan: HierarchicalQos<K>,
        wans: Option<&[WanId]>,
    ) -> Result<Option<ClassId>, PoolError> {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(PoolError::Shutdown);
        }
        plan.validate(self.inner.cfg.max_depth)?;
        if plan.is_unlimited() {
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

        // Fast path: zero syscalls and no `netlink_op_lock` when the whole chain is already provisioned.
        {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ready_id) = guard.alloc.try_reuse_ready(&plan, &scope, &self.inner.cfg) {
                return Ok(Some(ready_id));
            }
        }

        // Slow path: serialize multi-step kernel mutations under `netlink_op_lock`.
        let _op_guard = self.inner.netlink_op_lock.lock().await;

        let (leaf_id, evicted_deletes, inner_ops, leaf_op) = {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ready_id) = guard.alloc.try_reuse_ready(&plan, &scope, &self.inner.cfg) {
                return Ok(Some(ready_id));
            }

            let outcome = guard
                .alloc
                .allocate_hierarchical(&plan, &scope, &self.inner.cfg)?;
            if outcome.newly_allocated_count > 0 {
                self.inner
                    .metrics
                    .allocated_total
                    .fetch_add(outcome.newly_allocated_count, Ordering::Relaxed);
            }
            if !outcome.evicted.is_empty() {
                self.inner
                    .metrics
                    .evictions
                    .fetch_add(outcome.evicted.len() as u64, Ordering::Relaxed);
            }
            if outcome.all_provisioned {
                return Ok(Some(outcome.leaf_id));
            }

            let mut evicted_deletes = Vec::new();
            for ev in &outcome.evicted {
                for target in
                    guard
                        .ifaces
                        .target_ifaces_for_node(&ev.key, ev.eff_rate_kbps, ev.eff_ceil_kbps)
                {
                    evicted_deletes.push((target.ifindex, ev.class_id.get()));
                }
            }

            let inner_ops: Vec<NodeProvisionOp<K>> = outcome
                .inners_to_provision
                .into_iter()
                .map(|node| {
                    let targets = guard.ifaces.target_ifaces_for_node(
                        &node.key,
                        node.eff_rate_kbps,
                        node.eff_ceil_kbps,
                    );
                    NodeProvisionOp {
                        class_id: node.class_id,
                        key: node.key,
                        newly_created: node.newly_created,
                        targets,
                    }
                })
                .collect();

            let leaf_op = outcome.leaf_to_provision.map(|node| {
                let targets = guard.ifaces.target_ifaces_for_node(
                    &node.key,
                    node.eff_rate_kbps,
                    node.eff_ceil_kbps,
                );
                NodeProvisionOp {
                    class_id: node.class_id,
                    key: node.key,
                    newly_created: node.newly_created,
                    targets,
                }
            });

            (outcome.leaf_id, evicted_deletes, inner_ops, leaf_op)
        };

        let created_inners: Vec<(ClassId, NodeKey<K>)> = inner_ops
            .iter()
            .filter(|op| op.newly_created)
            .map(|op| (op.class_id, op.key.clone()))
            .collect();
        let created_leaf_key: Option<NodeKey<K>> = leaf_op
            .as_ref()
            .filter(|op| op.newly_created)
            .map(|op| op.key.clone());

        let rollback = || {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .alloc
                .rollback_chain(leaf_id, created_leaf_key.as_ref(), &created_inners);
        };

        // 1. Delete evicted classes on ALL their old UP interfaces (ordered bottom-up) before upserting.
        for (old_ifindex, old_cid) in evicted_deletes {
            match self
                .inner
                .socket
                .delete_htb_class(old_ifindex, old_cid)
                .await
            {
                Ok(()) => {}
                Err(e) if e.is_no_device() => {
                    self.inner.mark_iface_down(old_ifindex);
                }
                Err(e) if e.is_missing_object() => {}
                Err(e) => {
                    rollback();
                    return Err(PoolError::Netlink(e));
                }
            }
        }

        let mut roots_ensured: HashSet<u32> = HashSet::new();
        let mut needs_reconcile: HashSet<u32> = HashSet::new();

        // 2. Provision inner ancestors strictly top-down (already sorted by depth ascending).
        for op in &inner_ops {
            for target in &op.targets {
                if target.needs_root && roots_ensured.insert(target.ifindex) {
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
                        Err(e) if e.is_no_device() => {
                            self.inner.mark_iface_down(target.ifindex);
                            continue;
                        }
                        Err(e) if e.is_missing_object() => {
                            needs_reconcile.insert(target.ifindex);
                            continue;
                        }
                        Err(e) => {
                            rollback();
                            return Err(PoolError::Netlink(e));
                        }
                    }
                }

                let spec = HtbClassSpec {
                    class_id: op.class_id.get(),
                    parent_class_id: target.parent_class_id,
                    rate_kbps: target.rate_kbps,
                    ceil_kbps: target.ceil_kbps,
                    burst_kb: target.burst_kb,
                    mtu: target.mtu,
                };
                match self
                    .inner
                    .socket
                    .upsert_htb_parent_class(target.ifindex, spec)
                    .await
                {
                    Ok(()) => {}
                    Err(e) if e.is_no_device() => {
                        self.inner.mark_iface_down(target.ifindex);
                    }
                    Err(e) if e.is_missing_object() => {
                        needs_reconcile.insert(target.ifindex);
                    }
                    Err(e) => {
                        rollback();
                        return Err(PoolError::Netlink(e));
                    }
                }
            }
        }

        // 3. Provision leaf class (with fq_codel) under its parent(s).
        if let Some(ref op) = leaf_op {
            for target in &op.targets {
                if target.needs_root && roots_ensured.insert(target.ifindex) {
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
                        Err(e) if e.is_no_device() => {
                            self.inner.mark_iface_down(target.ifindex);
                            continue;
                        }
                        Err(e) if e.is_missing_object() => {
                            needs_reconcile.insert(target.ifindex);
                            continue;
                        }
                        Err(e) => {
                            rollback();
                            return Err(PoolError::Netlink(e));
                        }
                    }
                }

                let spec = HtbClassSpec {
                    class_id: op.class_id.get(),
                    parent_class_id: target.parent_class_id,
                    rate_kbps: target.rate_kbps,
                    ceil_kbps: target.ceil_kbps,
                    burst_kb: target.burst_kb,
                    mtu: target.mtu,
                };
                match self
                    .inner
                    .socket
                    .upsert_htb_class(target.ifindex, spec)
                    .await
                {
                    Ok(()) => {}
                    Err(e) if e.is_no_device() => {
                        self.inner.mark_iface_down(target.ifindex);
                    }
                    Err(e) if e.is_missing_object() => {
                        needs_reconcile.insert(target.ifindex);
                    }
                    Err(e) => {
                        rollback();
                        return Err(PoolError::Netlink(e));
                    }
                }
            }
        }

        // If an UP interface returned ENOENT (externally removed root qdisc or parent class),
        // run a single locked reconciliation pass to rebuild the hierarchy cleanly.
        for ifindex in needs_reconcile {
            if let Err(e) = self.inner.reconcile_interface_locked(ifindex).await {
                rollback();
                return Err(PoolError::Netlink(e));
            }
        }

        // 4. Mark all newly provisioned nodes ready for fast-path reuse.
        {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            for op in &inner_ops {
                guard.alloc.mark_provisioned(op.class_id, &op.key);
            }
            if let Some(ref op) = leaf_op {
                guard.alloc.mark_provisioned(op.class_id, &op.key);
            }
        }

        Ok(Some(leaf_id))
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
        let counts = {
            let guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.alloc.counts()
        };
        self.inner.metrics.snapshot(
            counts.active_total,
            counts.idle_total,
            counts.active_inner,
            counts.idle_inner,
        )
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
    use std::net::{IpAddr, Ipv4Addr};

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

        let hier_unlim = pool
            .allocate_hierarchical(HierarchicalQos::default(), None)
            .await
            .expect("unlimited hierarchical succeeds");
        assert_eq!(hier_unlim.class_id(), 0);

        let bad_hier = pool
            .allocate_hierarchical(
                HierarchicalQos {
                    download: DirChain::Hierarchical {
                        parents: Vec::new(),
                        leaf: None,
                    },
                    upload: DirChain::Unlimited,
                },
                None,
            )
            .await;
        assert!(matches!(bad_hier, Err(PoolError::InvalidHierarchy(_))));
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
        assert_eq!(snap.active_inner_classes, 0);
        assert_eq!(snap.allocated_total, 1);

        drop(t1);
        assert_eq!(pool.metrics().active_classes, 1);
        drop(t2);
        let after = pool.metrics();
        assert_eq!(after.active_classes, 0);
        assert_eq!(after.idle_classes, 1);
    }

    #[tokio::test]
    async fn hierarchical_pool_metrics_and_fast_path_reuse() {
        let pool = test_pool(100, 120);
        let kid = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let plan = HierarchicalQos {
            download: DirChain::Hierarchical {
                parents: vec![RateTier {
                    scope: ScopeId(1),
                    client: None,
                    ceil_kbps: 30_000,
                    burst_kb: None,
                }],
                leaf: Some(RateTier {
                    scope: ScopeId(2),
                    client: Some(kid),
                    ceil_kbps: 10_000,
                    burst_kb: None,
                }),
            },
            upload: DirChain::Flat(RateTier {
                scope: ScopeId(2),
                client: Some(kid),
                ceil_kbps: 2_000,
                burst_kb: None,
            }),
        };

        let t1 = pool
            .allocate_hierarchical(plan.clone(), None)
            .await
            .unwrap();
        let t2 = pool.allocate_hierarchical(plan, None).await.unwrap();
        assert_eq!(t1.class_id(), t2.class_id());

        let m = pool.metrics();
        assert_eq!(m.active_classes, 2);
        assert_eq!(m.active_inner_classes, 1);
        assert_eq!(m.idle_classes, 0);
        assert_eq!(m.allocated_total, 2);

        drop(t1);
        drop(t2);
        let m2 = pool.metrics();
        assert_eq!(m2.active_classes, 1);
        assert_eq!(m2.active_inner_classes, 1);
        assert_eq!(m2.idle_classes, 1);
        assert_eq!(m2.idle_inner_classes, 0);
    }

    #[test]
    fn filter_scoped_cleanup_order_handles_orphans_reparent_drift_static_and_cycles() {
        let obs = |class_id: u16, parent_class_id: Option<u16>| HtbObservedClass {
            class_id,
            parent_class_id,
        };

        // 1. Happy path: orphan subtree (102 under 101) deleted bottom-up; static 50 & 20000 untouched
        let observed = vec![
            obs(50, None),
            obs(100, None),
            obs(101, None),
            obs(102, Some(101)),
            obs(105, Some(100)),
            obs(20_000, None),
        ];
        let desired: HashMap<u16, Option<u16>> =
            [(100, None), (105, Some(100))].into_iter().collect();
        assert_eq!(
            filter_scoped_cleanup_order(&observed, &desired, 100, 500),
            vec![102, 101]
        );

        // 2. Edge case: reparent drift on 110 causes both its in-range child 111 and 110 to delete bottom-up,
        //    while external static child 600 outside 100..=500 is never touched
        let drifted = vec![
            obs(100, None),
            obs(110, None),
            obs(111, Some(110)),
            obs(600, Some(110)),
        ];
        let desired_drifted: HashMap<u16, Option<u16>> =
            [(100, None), (110, Some(100)), (111, Some(110))]
                .into_iter()
                .collect();
        assert_eq!(
            filter_scoped_cleanup_order(&drifted, &desired_drifted, 100, 500),
            vec![111, 110]
        );

        // 3. Negative/defensive edge case: synthetic parent cycle terminates cleanly
        let cyclic = vec![obs(120, Some(121)), obs(121, Some(120))];
        let empty: HashMap<u16, Option<u16>> = HashMap::new();
        let cleaned = filter_scoped_cleanup_order(&cyclic, &empty, 100, 500);
        assert_eq!(cleaned.len(), 2);
        assert!(cleaned.contains(&120) && cleaned.contains(&121));
    }
}
