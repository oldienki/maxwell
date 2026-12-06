# qos-pool

Async Linux HTB class pool manager built on `nlink-tc`, providing RAII `QosToken` handles, bounded FIFO `ClassId` reuse, deferred garbage collection, and self-healing `TcMonitor` reconciliation.

## Purpose

Dynamic traffic shapers (such as DPI gateways and policy routers) classify concurrent flows into bandwidth limits without rewriting kernel qdiscs on every packet or connection close. `qos-pool` solves four operational problems:

- **Class deduplication:** Flows sharing the same `(Qos, WanScope, Option<K>)` bucket share one kernel HTB class (`1:<class_id>`) and reference count.
- **Isolated `ClassId` sub-range:** Callers configure an explicit `min_class..=max_class` range inside `1..=65534` so existing static HTB classes outside the pool range stay untouched.
- **Reduced `rtnl_lock` churn:** Dropping a `QosToken` decrements a synchronous reference count with zero syscalls and moves the bucket into an `idle_grace` cooldown window before batched kernel deletion (`delete_htb_classes_batch`).
- **Self-healing across OpenWrt interface events:** A background worker watches `TcMonitor` events to rebuild missing `htb 1:` root qdiscs, restore classes after link down/up flaps or `ifindex` changes, and handle `set_default_wans` multi-WAN failover.

## Architecture

`qos-pool` isolates all synchronous pool metadata under a short-lived `std::sync::Mutex<PoolState<K>>` that never crosses any `.await` point:

```text
  Caller tasks                         Background Tokio worker
  (QosPool::allocate / set_default_wans)   (TcMonitor + GC + Reconcile)
        |                                        |
        |  1. lock PoolState synchronously       |  select! { biased; }
        v                                        v
+--------------------------------------------------------+
|               Mutex<PoolState<K>>                      |
|  +----------------------+   +-----------------------+  |
|  |   ClassAllocator<K>  |   |    InterfaceTable     |  |
|  | - free_list (FIFO)   |   | - lan_iface (DL)      |  |
|  | - slots[min..=max]   |   | - default_wans (UL)   |  |
|  | - buckets HashMap    |   | - explicit WANs (UL)  |  |
|  +----------------------+   | - ifindex, up, mtu    |  |
|                             +-----------------------+  |
+--------------------------------------------------------+
        |                                        |
        |  2. drop MutexGuard before .await      |
        v                                        v
+--------------------------------------------------------+
|            nlink_tc::{TcSocket, TcMonitor}             |
|   ensure_htb_root / upsert_htb_class / dump / delete   |
+--------------------------------------------------------+
```

### Module Layout

| Module | Responsibility |
| :--- | :--- |
| `types` | Public types `Qos`, `WanId`, `ClientKey`, `ClassId`, `PoolConfig`, and `PoolMetrics`. |
| `error` | `PoolError` (`InvalidConfig`, `InvalidRate`, `Exhausted`, `Netlink`, `Shutdown`). |
| `allocator` | Bounded FIFO `ClassAllocator`, `BucketKey`, `WanScope` normalization, GC expiration, and oldest-idle eviction. |
| `iface` | `InterfaceTable` tracking `ifindex`, link `is_up`, `mtu`, `root_installed`, and download/upload target resolution. |
| `pool` | `QosPool`, `QosToken` (zero-syscall `Drop`), `allocate`, `set_default_wans`, `metrics`, `shutdown`, and scoped `reconcile_interface`. |
| `worker` | Background task running `shutdown_tx`, `TcMonitor::next_event()`, `gc_interval`, and `reconcile_interval`. |

### Lifecycle & Reconciliation Rules

- **Unlimited & zero rates:** `Qos::UNLIMITED` (`download_kbps: None, upload_kbps: None`) returns a `QosToken` whose `class_id()` is `0` (traffic falls through to HTB `default 1:ffff`). `Some(0)` rates return `Err(PoolError::InvalidRate)`.
- **FIFO cooldown & emergency eviction:** `ClassAllocator` pops new `ClassId` values from the head of `free_list` and pushes GC-reclaimed IDs to the tail. When `free_list` is empty, `allocate` evicts the oldest `idle` (`refcount == 0`) bucket before returning `Err(PoolError::Exhausted)`.
- **Scoped orphan deletion:** `reconcile_interface` deletes unknown kernel classes only inside `min_class..=max_class`. Static classes outside that range remain intact.
- **Transient down/missing WAN tolerance:** If an interface returns `ENODEV` or `ENOENT` during `allocate`, `qos-pool` marks the interface down in `InterfaceTable` and keeps the logical bucket ready for later reconciliation when the link returns `UP`.
- **Graceful shutdown:** `QosPool::shutdown()` stops and joins the background worker while leaving kernel HTB qdiscs and classes intact.

## How to Use

Add `qos-pool` and `tokio` to your `Cargo.toml`:

```toml
[dependencies]
qos-pool = "0.1"
tokio = { version = "1", features = ["macros", "rt", "time"] }
```

### Example: Starting a Pool, Shaping Flows, and Handling Failover

```rust,no_run
use std::net::IpAddr;
use std::time::Duration;
use qos_pool::{PoolConfig, PoolError, Qos, QosPool, WanId};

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
    };

    // Start the pool and spawn the background TcMonitor / GC worker.
    let pool: QosPool<IpAddr> = QosPool::start(cfg).await?;

    // 1. Shared bucket: 25 Mbps download (LAN), 5 Mbps upload (default WAN).
    let shared_qos = Qos {
        download_kbps: Some(25_000),
        upload_kbps: Some(5_000),
    };
    let flow_a = pool.allocate(shared_qos, None, None).await?;
    let flow_b = pool.allocate(shared_qos, None, None).await?;
    assert_eq!(flow_a.class_id(), flow_b.class_id());

    // Write `0x0001_0000 | flow_a.class_id()` (or `ClassId::as_tc_handle()`) to skb->priority / conntrack.
    let tc_priority = 0x0001_0000u32 | (flow_a.class_id() as u32);
    println!("shared tc priority handle: {tc_priority:#x}");

    // 2. Per-client isolation: distinct ClassId per LAN host IP.
    let client_ip: IpAddr = "192.168.1.50".parse().expect("valid IP");
    let client_token = pool.allocate(shared_qos, None, Some(client_ip)).await?;
    assert_ne!(client_token.class_id(), flow_a.class_id());

    // 3. Explicit WAN override (e.g., LTE backup interface) and unlimited flows.
    let backup_wan = [WanId::from("wwan0")];
    let _backup_token = pool
        .allocate(shared_qos, Some(&backup_wan), None)
        .await?;
    let unthrottled = pool.allocate(Qos::UNLIMITED, None, None).await?;
    assert_eq!(unthrottled.class_id(), 0);

    // 4. Multi-WAN failover: move default-scoped buckets from eth0 to pppoe-wan.
    pool.set_default_wans(vec![WanId::from("pppoe-wan")]).await?;

    // Inspect metrics and drop tokens (releases synchronously without syscalls).
    let metrics = pool.metrics();
    println!("active={} idle={}", metrics.active_classes, metrics.idle_classes);
    drop(flow_a);
    drop(flow_b);
    drop(client_token);

    // Stop the background worker cleanly; existing kernel HTB classes remain in place.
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
