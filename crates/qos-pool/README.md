# qos-pool

Async Linux HTB class pool manager built on `nlink-tc`, providing flat and asymmetric hierarchical shaping, RAII `QosToken` handles, bounded FIFO `ClassId` reuse, deferred garbage collection, and self-healing `TcMonitor` reconciliation.

## Purpose

Dynamic traffic shapers (such as DPI gateways and policy routers) classify concurrent flows into bandwidth limits without rewriting kernel qdiscs on every packet or connection close. `qos-pool` solves five operational problems:

- **Class deduplication with `ScopeId` isolation:** Flows sharing the same hierarchy and `ScopeId` share one kernel HTB class (`1:<class_id>`), while distinct rules with identical rates remain isolated.
- **Asymmetric HTB hierarchies on a single `ClassId`:** Each flow receives one `QosToken` / `ClassId` (for a single `ct mark`), while Download (LAN egress) and Upload (WAN egress) maintain independent HTB tree depths and parent classes (`DirChain::{Unlimited, Flat, Hierarchical}`).
- **Isolated `ClassId` sub-range:** Callers configure an explicit `min_class..=max_class` range inside `1..=65534` so existing static HTB classes outside the pool range stay untouched.
- **Zero-syscall `Drop` and `EBUSY`-free GC:** Dropping a `QosToken` decrements a synchronous reference count with zero syscalls and never touches `netlink_op_lock`. `Inner` parents track `child_slots` (active and idle children) so GC and eviction always remove leaves before parents.
- **Self-healing across OpenWrt interface events:** A background worker watches `TcMonitor` events to rebuild missing `htb 1:` root qdiscs, repair reparent drift and orphan subtrees via `dump_htb_classes_with_parent`, and handle `set_default_wans` multi-WAN failover.

## Architecture

`qos-pool` separates hot-path in-memory metadata (`std::sync::Mutex<PoolState<K>>`, never held across `.await`) from slow-path Netlink mutations (`netlink_op_lock: tokio::sync::Mutex<()>`):

```text
  Caller tasks                               Background Tokio worker
  (allocate / allocate_hierarchical /        (TcMonitor + GC + Reconcile)
   set_default_wans)
        |                                          |
        |  Fast path: lock PoolState only          |  select! { biased; }
        |  Slow path: netlink_op_lock -> PoolState |  netlink_op_lock -> PoolState
        v                                          v
+---------------------------------------------------------------+
|                    Mutex<PoolState<K>>                        |
|  +-------------------------+   +---------------------------+  |
|  |   ClassAllocator<K>     |   |      InterfaceTable       |  |
|  | - free_list (FIFO)      |   | - lan_iface (DL)          |  |
|  | - slots[min..=max]      |   | - default_wans (UL)       |  |
|  | - NodeKey (Inner/Leaf)  |   | - explicit WANs (UL)      |  |
|  | - child_slots + depth   |   | - ifindex, up, mtu        |  |
|  +-------------------------+   +---------------------------+  |
+---------------------------------------------------------------+
        |                                          |
        |  Drop PoolState guard before .await      |
        v                                          v
+---------------------------------------------------------------+
|               nlink_tc::{TcSocket, TcMonitor}                 |
|  ensure_htb_root / upsert_htb_parent_class / upsert_htb_class |
|  dump_htb_classes_with_parent / delete_htb_classes_batch      |
+---------------------------------------------------------------+
```

### Module Layout

| Module | Responsibility |
| :--- | :--- |
| `types` | `Qos`, `ScopeId`, `RateTier`, `DirChain`, `HierarchicalQos`, `WanId`, `ClientKey`, `ClassId`, `PoolConfig`, and `PoolMetrics`. |
| `error` | `PoolError` (`InvalidConfig`, `InvalidRate`, `InvalidHierarchy`, `Exhausted`, `Netlink`, `Shutdown`). |
| `allocator` | Bounded FIFO `ClassAllocator`, `NodeKey` (`Inner`/`Leaf`), `child_slots` tracking, non-destructive capacity checks, and bottom-up GC/eviction. |
| `iface` | `InterfaceTable` tracking `ifindex`, link `is_up`, `mtu`, `root_installed`, and per-direction `HtbClassSpec` resolution. |
| `pool` | `QosPool`, `QosToken` (zero-syscall `Drop`), `allocate`, `allocate_hierarchical`, `netlink_op_lock`, `set_default_wans`, `metrics`, `shutdown`, and hierarchical `reconcile_interface`. |
| `worker` | Background task running `shutdown_tx`, `TcMonitor::next_event()`, depth-sorted `run_gc_pass`, and periodic reconciliation. |

### Lifecycle & Hierarchy Rules

- **Unlimited & validation:** `Qos::UNLIMITED` and `HierarchicalQos::default()` return a `QosToken` with `class_id() == 0` (HTB `default 1:ffff`). Zero rates return `Err(PoolError::InvalidRate)`; empty `parents` or `parents.len() + 1 > max_depth` returns `Err(PoolError::InvalidHierarchy)`.
- **Order-independent parent sharing:** `DirChain::Hierarchical { parents, leaf: None }` attaches a shared `default leaf` under `parents.last()`, while `leaf: Some(tier)` attaches a dedicated child leaf under the same `Inner` parent. Both arrival orders produce identical sibling trees with no live `leaf <-> inner` conversion.
- **Parent-ceiling HTB math:** Root nodes set `rate = ceil`. Child nodes clamp `eff_ceil = tier.ceil_kbps.min(parent_ceil)` and reserve `rate = (parent_rate / 16).max(1).min(base_cap).min(eff_ceil).max(1)` (`100 kbps` default leaf cap, `1_000 kbps` default inner cap), keeping `sum(child.rate) <= parent.ceil` without small-quantum `dmesg` spam on typical links.
- **Non-destructive exhaustion & FIFO cooldown:** Multi-slot allocations verify capacity (`free_list` plus cascading evictable idle subtrees) before mutating any slot. When evicting, old classes are deleted on all old `UP` interfaces before upserting so parent/role switches never fail in the kernel.
- **Scoped hierarchical reconciliation:** `reconcile_interface` dumps observed `(class_id, parent_class_id)` pairs via `dump_htb_classes_with_parent`, deletes in-range orphans and reparent-drifted subtrees bottom-up, restores `Inner` parents top-down, and restores `Leaf` classes. Static classes outside `min_class..=max_class` remain untouched.
- **`ENODEV` vs `ENOENT` handling:** `ENODEV` marks the interface down in `InterfaceTable`; `ENOENT` during hierarchical provisioning triggers a locked reconciliation pass to rebuild externally removed parents or root qdiscs.
- **Graceful shutdown:** `QosPool::shutdown()` stops and joins the background worker while leaving kernel HTB qdiscs and classes intact.

## How to Use

Add `qos-pool` and `tokio` to your `Cargo.toml`:

```toml
[dependencies]
qos-pool = "0.1"
tokio = { version = "1", features = ["macros", "rt", "time"] }
```

### Example: Flat and Asymmetric Hierarchical Shaping

```rust,no_run
use std::net::IpAddr;
use std::time::Duration;
use qos_pool::{
    DirChain, HierarchicalQos, PoolConfig, PoolError, Qos, QosPool, RateTier, ScopeId, WanId,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), PoolError> {
    let cfg = PoolConfig {
        lan_iface: "br-lan".into(),
        default_wans: vec![WanId::from("eth0")],
        min_class: 100,
        max_class: 4096,
        gc_interval: Duration::from_secs(2),
        idle_grace: Duration::from_secs(20),
        reconcile_interval: Duration::from_secs(30),
        ..PoolConfig::default()
    };

    let pool: QosPool<IpAddr> = QosPool::start(cfg).await?;

    // 1. Flat bucket (existing API): 25 Mbps download (LAN), 5 Mbps upload (default WAN).
    let flat_qos = Qos {
        download_kbps: Some(25_000),
        upload_kbps: Some(5_000),
    };
    let flat_token = pool.allocate(flat_qos, None, None).await?;
    assert_ne!(flat_token.class_id(), 0);

    // 2. Asymmetric hierarchy: LAN-wide 30 Mbps Streaming cap with a 10 Mbps per-device child
    //    on Download, paired with a flat 2 Mbps per-device Upload limit on WAN.
    let kid_ip: IpAddr = "192.168.1.50".parse().expect("valid IP");
    let lan_streaming = RateTier {
        scope: ScopeId(1),
        client: None,
        ceil_kbps: 30_000,
        burst_kb: None,
    };
    let kid_token = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![lan_streaming.clone()],
                    leaf: Some(RateTier {
                        scope: ScopeId(2),
                        client: Some(kid_ip),
                        ceil_kbps: 10_000,
                        burst_kb: None,
                    }),
                },
                upload: DirChain::Flat(RateTier {
                    scope: ScopeId(2),
                    client: Some(kid_ip),
                    ceil_kbps: 2_000,
                    burst_kb: None,
                }),
            },
            None,
        )
        .await?;

    // 3. Another host matching only the LAN-wide Streaming cap shares the same Inner parent
    //    via `leaf: None` (default sibling leaf), with Unlimited upload.
    let default_streaming = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![lan_streaming],
                    leaf: None,
                },
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await?;

    let metrics = pool.metrics();
    println!(
        "active={} (inner={}) idle={} (inner={})",
        metrics.active_classes,
        metrics.active_inner_classes,
        metrics.idle_classes,
        metrics.idle_inner_classes
    );

    drop(flat_token);
    drop(kid_token);
    drop(default_streaming);
    pool.shutdown().await;
    Ok(())
}
```

### Type Inference Note

`QosPool<K = ClientKey>` defaults `K` to `std::net::IpAddr`. If a caller constructs `QosPool` without passing `Some(client)` to `allocate`, annotate the binding explicitly (`let pool: QosPool = QosPool::start(cfg).await?;`).

## Requirements

- **OS:** Linux kernel with `NETLINK_ROUTE`, `sch_htb`, and `sch_fq_codel`.
- **Privileges:** `CAP_NET_ADMIN` (root or rootless user + network namespace via `unshare -Urn`).
- **Rust:** MSRV `1.85` (Edition 2024).

## Running Tests

```bash
# Unit tests only (no privileges needed)
./run-tests.sh -u

# Rootless netns integration tests (requires unshare -Urn + iproute2)
./run-tests.sh -i

# Run inside an ephemeral virtme-ng VM
./run-tests.sh -s
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
