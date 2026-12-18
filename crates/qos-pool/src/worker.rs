use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use nlink_tc::{TC_H_MAJOR_1, TcError, TcEvent, TcMonitor};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::iface::LinkTransition;
use crate::pool::QosPoolInner;

pub(crate) fn spawn_worker<K>(inner: Arc<QosPoolInner<K>>, mut monitor: TcMonitor) -> JoinHandle<()>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut gc_tick = tokio::time::interval(inner.cfg.gc_interval);
        gc_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        gc_tick.tick().await;

        let mut reconcile_tick = tokio::time::interval(inner.cfg.reconcile_interval);
        reconcile_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        reconcile_tick.tick().await;

        loop {
            if inner.shutdown.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                biased;
                _ = inner.shutdown_tx.notified() => break,
                ev = monitor.next_event() => match ev {
                    Ok(event) => handle_monitor_event(&inner, event).await,
                    Err(TcError::Overrun) => {
                        inner.metrics.overruns.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!("TcMonitor socket buffer overrun (ENOBUFS); triggering full reconciliation");
                        reconcile_all_tracked(&inner).await;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "TcMonitor event read failed");
                    }
                },
                _ = gc_tick.tick() => {
                    run_gc_pass(&inner, Instant::now()).await;
                }
                _ = reconcile_tick.tick() => {
                    reconcile_all_tracked(&inner).await;
                }
            }
        }
    })
}

pub(crate) async fn run_gc_pass<K>(inner: &Arc<QosPoolInner<K>>, now: Instant)
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    let _op_guard = inner.netlink_op_lock.lock().await;

    let by_ifindex: HashMap<u32, Vec<u16>> = {
        let mut guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let expired = guard.alloc.collect_expired(now, inner.cfg.idle_grace);
        if expired.is_empty() {
            return;
        }
        // `collect_expired` returns nodes sorted deepest-first (`depth` descending),
        // so per-interface deletion batches naturally remove children before parents.
        let mut map: HashMap<u32, Vec<u16>> = HashMap::new();
        for item in &expired {
            for target in guard.ifaces.target_ifaces_for_node(
                &item.key,
                item.eff_rate_kbps,
                item.eff_ceil_kbps,
            ) {
                map.entry(target.ifindex)
                    .or_default()
                    .push(item.class_id.get());
            }
        }
        map
    };

    for (ifindex, class_ids) in by_ifindex {
        match inner
            .socket
            .delete_htb_classes_batch(ifindex, &class_ids)
            .await
        {
            Ok(()) => {}
            Err(e) if e.is_no_device() => {
                inner.mark_iface_down(ifindex);
            }
            Err(e) if e.is_missing_object() => {}
            Err(err) => {
                tracing::warn!(ifindex, error = %err, "GC batch delete failed");
            }
        }
    }
}

pub(crate) async fn handle_monitor_event<K>(inner: &Arc<QosPoolInner<K>>, event: TcEvent)
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    match event {
        TcEvent::LinkUpdated(info) => {
            let transition = {
                let mut guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.ifaces.apply_link_info(&info)
            };
            if let LinkTransition::NeedsReconcile(ifindex) = transition
                && let Err(err) = inner.reconcile_interface(ifindex).await
            {
                tracing::warn!(ifindex, error = %err, "reconcile failed after LinkUpdated");
            }
        }
        TcEvent::LinkDeleted { ifindex, name } => {
            let mut guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.ifaces.apply_link_deleted(ifindex, name.as_deref());
        }
        TcEvent::QdiscDeleted { ifindex, handle } if handle == TC_H_MAJOR_1 => {
            let should_reconcile = {
                let mut guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.ifaces.mark_root_missing(ifindex)
            };
            if should_reconcile && let Err(err) = inner.reconcile_interface(ifindex).await {
                tracing::warn!(ifindex, error = %err, "reconcile failed after QdiscDeleted");
            }
        }
        TcEvent::QdiscChanged {
            ifindex,
            handle,
            kind,
        } if handle == TC_H_MAJOR_1 && kind != "htb" => {
            let should_reconcile = {
                let mut guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.ifaces.mark_root_missing(ifindex)
            };
            if should_reconcile && let Err(err) = inner.reconcile_interface(ifindex).await {
                tracing::warn!(ifindex, error = %err, "reconcile failed after QdiscChanged");
            }
        }
        TcEvent::QdiscDeleted { .. } | TcEvent::QdiscChanged { .. } => {}
    }
}

async fn reconcile_all_tracked<K>(inner: &Arc<QosPoolInner<K>>)
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    let names = {
        let guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.ifaces.tracked_names()
    };
    if let Err(err) = inner.probe_and_update_ifaces(&names).await {
        tracing::warn!(error = %err, "interface probe failed during full reconciliation");
    }

    let up_ifindexes = {
        let guard = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.ifaces.up_ifindexes()
    };
    for ifindex in up_ifindexes {
        if let Err(err) = inner.reconcile_interface(ifindex).await {
            tracing::warn!(ifindex, error = %err, "reconcile failed during periodic sweep");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QosPool;
    use crate::error::PoolError;
    use crate::types::{PoolConfig, Qos};
    use nlink_tc::{LinkInfo, TcSocket};
    use std::net::IpAddr;
    use std::time::Duration;

    fn test_inner(cfg: PoolConfig) -> Arc<QosPoolInner<IpAddr>> {
        let sock = TcSocket::connect().expect("AF_NETLINK socket opens without root");
        Arc::new(QosPoolInner::new(cfg, sock))
    }

    #[tokio::test]
    async fn gc_pass_reclaims_expired_and_spares_grace_slots() {
        let cfg = PoolConfig {
            min_class: 10,
            max_class: 20,
            idle_grace: Duration::from_secs(5),
            ..PoolConfig::default()
        };
        let inner = test_inner(cfg);
        let pool = QosPool {
            inner: Arc::clone(&inner),
        };

        let tok = pool
            .allocate(
                Qos {
                    download_kbps: Some(5_000),
                    upload_kbps: None,
                },
                None,
                None,
            )
            .await
            .unwrap();
        drop(tok);
        assert_eq!(pool.metrics().idle_classes, 1);

        // Before idle_grace expires -> spared
        run_gc_pass(&inner, Instant::now() + Duration::from_secs(1)).await;
        assert_eq!(pool.metrics().idle_classes, 1);

        // After idle_grace expires -> reclaimed
        run_gc_pass(&inner, Instant::now() + Duration::from_secs(10)).await;
        assert_eq!(pool.metrics().idle_classes, 0);
    }

    #[tokio::test]
    async fn monitor_events_handle_link_deleted_and_non_root_qdisc() {
        let cfg = PoolConfig {
            lan_iface: "dummy-nonexistent-lan".into(),
            ..PoolConfig::default()
        };
        let inner = test_inner(cfg);
        let pool = QosPool {
            inner: Arc::clone(&inner),
        };

        // Allocate while link is down -> succeeds in memory without root syscalls
        let tok = pool
            .allocate(
                Qos {
                    download_kbps: Some(1_000),
                    upload_kbps: None,
                },
                None,
                None,
            )
            .await
            .unwrap();

        {
            let mut guard = inner.state.lock().unwrap();
            guard.ifaces.apply_link_info(&LinkInfo {
                ifindex: 42,
                name: "dummy-nonexistent-lan".into(),
                is_up: true,
                mtu: 1500,
            });
            guard.ifaces.mark_root_installed(42);
        }

        // Non-root qdisc deletion must not clear UP / root state
        handle_monitor_event(
            &inner,
            TcEvent::QdiscDeleted {
                ifindex: 42,
                handle: 0x0002_0000,
            },
        )
        .await;
        assert!(inner.state.lock().unwrap().ifaces.is_up_ifindex(42));

        // LinkDeleted clears UP state while preserving active slots
        handle_monitor_event(
            &inner,
            TcEvent::LinkDeleted {
                ifindex: 42,
                name: Some("dummy-nonexistent-lan".into()),
            },
        )
        .await;
        assert!(!inner.state.lock().unwrap().ifaces.is_up_ifindex(42));
        assert_eq!(pool.metrics().active_classes, 1);
        drop(tok);
    }

    #[tokio::test]
    async fn start_rejects_invalid_config_and_shutdown_blocks_subsequent_calls() {
        let bad = PoolConfig {
            min_class: 0,
            ..PoolConfig::default()
        };
        assert!(matches!(
            QosPool::<IpAddr>::start(bad).await,
            Err(PoolError::InvalidConfig(_))
        ));

        let valid = PoolConfig {
            lan_iface: "no-such-lan-0".into(),
            default_wans: Vec::new(),
            min_class: 50,
            max_class: 60,
            gc_interval: Duration::from_millis(50),
            idle_grace: Duration::from_secs(5),
            reconcile_interval: Duration::from_secs(30),
            ..PoolConfig::default()
        };
        let pool = QosPool::<IpAddr>::start(valid)
            .await
            .expect("start succeeds when configured interfaces are absent");
        pool.shutdown().await;
        // Calling shutdown twice is idempotent
        pool.shutdown().await;

        let post = pool
            .allocate(
                Qos {
                    download_kbps: Some(1_000),
                    upload_kbps: None,
                },
                None,
                None,
            )
            .await;
        assert!(matches!(post, Err(PoolError::Shutdown)));
        assert!(matches!(
            pool.set_default_wans(Vec::new()).await,
            Err(PoolError::Shutdown)
        ));
    }
}
