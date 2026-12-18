# Architecture of the `qos-pool` Crate

## 1. Purpose and Architectural Boundaries

`qos-pool` (`crates/qos-pool`) is an asynchronous Linux traffic-control (`tc` HTB) class pool manager built for Linux and OpenWrt routers.

The crate maps flat bandwidth limits (`Qos`) and asymmetric hierarchical shaping plans (`HierarchicalQos`) to concrete 16-bit HTB minor class identifiers (`ClassId` in `1..=65534` / `0x0001..=0xFFFE`, formatted as `skb->priority = 1:<class_id>`), bounded to a caller-configured `min_class..=max_class` range (defaulting to the 14-bit range `1..=16383` / `0x0001..=0x3FFF` to fit `ct mark` bit budgets).

### Separation of Responsibilities

* **What `qos-pool` does:**
  * Manages a bounded pool of `ClassId` identifiers within `min_class..=max_class` (`1..=65534`) shared across `Inner` (parent) and `Leaf` (packet-carrying `fq_codel`) HTB nodes.
  * Deduplicates identical shaping requirements across shared (`client: None`) or per-client (`client: Some(K)`) tiers, isolated by logical `ScopeId` and canonicalized WAN scopes (`Default` vs `Explicit`).
  * Supports asymmetric HTB hierarchies up to `max_depth` (`1..=8`, default `3`), allowing one flow `ClassId` to sit at different depths and under different `Inner` parents on LAN egress (Download) versus WAN egress (Upload).
  * Provides RAII `QosToken` handles (and lower-level `allocate_ref` / `allocate_hierarchical_ref` identifiers) with synchronous, zero-syscall reference counting on `Drop`.
  * Performs deferred, `EBUSY`-free bottom-up garbage collection (GC) of idle HTB classes after `idle_grace` to avoid `rtnl_lock` thrashing under bursty connection churn, plus non-destructive capacity checks and cascading oldest-idle eviction when the pool is full.
  * Tracks LAN, default WAN, and explicit WAN interfaces (`ifindex`, `is_up`, `mtu`, `root_installed`), automatically provisioning or reconciling root `htb 1:` qdiscs and hierarchical trees across link flaps, `ifindex` recreations, `mwan3`-style `set_default_wans` failovers, external `tc qdisc del` resets, reparent drift, and Netlink monitor buffer overruns.
  * Preserves external/static HTB classes outside `min_class..=max_class` during orphan cleanup.

* **What `qos-pool` does NOT do:**
  * Has no knowledge of DPI rules, domain names, applications, or filtering policies.
  * Does not interact directly with `NFQUEUE`, `nftables`, or `ctnetlink`.
  * Does not serialize low-level Netlink packets or compute `rtab`/`ctab` HTB timing tables — this is delegated to **`nlink-tc`**.

## 2. Dependencies and Crate Layout

### Dependencies (`crates/qos-pool/Cargo.toml`)

* **`nlink-tc`** (workspace crate) — provides `TcSocket` (serialized `NETLINK_ROUTE` requests for `get_link_by_name`, `has_htb_root`, `ensure_htb_root`, `upsert_htb_parent_class`, `upsert_htb_class`, `delete_htb_class`, `delete_htb_classes_batch`, and `dump_htb_classes_with_parent`), `TcMonitor` (`RTMGRP_LINK | RTMGRP_TC`), and `TcError::{is_no_device, is_missing_object, is_not_found}`.
* **`tokio`** — async runtime primitives (`tokio::sync::Notify`, `tokio::sync::Mutex` for `netlink_op_lock` and the worker `JoinHandle`, `tokio::time::interval` with `MissedTickBehavior::Delay`, and `tokio::select!`).
* **`thiserror`** — strongly typed `PoolError` definitions.
* **`tracing`** — structured warning diagnostics for `TcError::Overrun` (`ENOBUFS`), `EBUSY` orphan cleanup conflicts, GC batch failures, and background reconciliation errors.

### Module Structure (`crates/qos-pool/src/`)

| Module | Responsibility |
| :--- | :--- |
| `lib.rs` | Declares internal modules and re-exports the public API (`PoolError`, `QosPool`, `QosToken`, `ClassId`, `ClientKey`, `DirChain`, `HierarchicalQos`, `PoolConfig`, `PoolMetrics`, `Qos`, `RateTier`, `ScopeId`, `WanId`). |
| `types.rs` | Defines `Qos`, `ScopeId`, `RateTier`, `DirChain`, `HierarchicalQos`, `WanId`, `ClientKey`, `ClassId`, `PoolConfig` (including `child_rate_kbps`), and `PoolMetrics`. |
| `error.rs` | Defines `PoolError` (`InvalidConfig`, `InvalidRate`, `InvalidHierarchy`, `Exhausted`, `Netlink`, `Shutdown`). |
| `allocator.rs` | Implements `WanScope`, `Direction`, `InnerKey`, `LeafDirBinding`, `LeafKey`, `NodeKey`, `SlotEntry` (`refcount`, `child_slots`, `depth`), `ClassAllocator` (bounded FIFO free-list, `try_reuse_ready`, non-destructive `can_satisfy_new_slots`, cascading eviction, bottom-up `rollback_chain` and `collect_expired`). |
| `iface.rs` | Implements `InterfaceTable`, `TrackedIface`, and `NodeIfaceTarget` for LAN/WAN state tracking, directional `HtbClassSpec` construction, and `set_default_wans` diffing. |
| `pool.rs` | Implements `QosPool`, `QosPoolInner` (`netlink_op_lock` + `Mutex<PoolState>`), `QosToken`, `allocate` / `allocate_ref`, `allocate_hierarchical` / `allocate_hierarchical_ref`, `set_default_wans`, `metrics`, `shutdown`, `reconcile_interface_locked`, and topological `filter_scoped_cleanup_order`. |
| `worker.rs` | Runs the background Tokio task (`TcMonitor` events, depth-sorted `run_gc_pass`, periodic `reconcile_all_tracked`, and `Overrun` recovery). |

## 3. Data Model and Public API

### 3.1. Core Types (`types.rs` and `error.rs`)

```rust
/// Bandwidth limits for a flat flow or group of flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Qos {
    pub download_kbps: Option<u32>,
    pub upload_kbps: Option<u32>,
}

/// Logical rule or bucket scope identifier (isolates distinct policies with equal rates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct ScopeId(pub u64);

/// Single bandwidth tier for one traffic direction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RateTier<K = ClientKey> {
    pub scope: ScopeId,
    pub client: Option<K>,
    pub ceil_kbps: u32,
    pub burst_kb: Option<u32>,
}

/// Compile-time-safe HTB chain description for one direction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum DirChain<K = ClientKey> {
    #[default]
    Unlimited,
    Flat(RateTier<K>),
    Hierarchical {
        parents: Vec<RateTier<K>>,
        leaf: Option<RateTier<K>>,
    },
}

/// Asymmetric hierarchical shaping plan across Download (LAN) and Upload (WAN).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HierarchicalQos<K = ClientKey> {
    pub download: DirChain<K>,
    pub upload: DirChain<K>,
}
```

### 3.2. Configuration, Metrics, and `QosPool`

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    pub lan_iface: String,                  // default: "br-lan"
    pub default_wans: Vec<WanId>,           // default: empty
    pub min_class: u16,                     // default: 1
    pub max_class: u16,                     // default: 0x3FFF
    pub max_depth: u8,                      // 1..=8, default: 3
    pub inner_child_base_rate_kbps: u32,    // >= 1, default: 1_000
    pub leaf_child_base_rate_kbps: u32,     // >= 1, default: 100
    pub gc_interval: Duration,              // default: 2s
    pub idle_grace: Duration,               // default: 20s
    pub reconcile_interval: Duration,       // default: 30s
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolMetrics {
    pub active_classes: usize,
    pub idle_classes: usize,
    pub active_inner_classes: usize,
    pub idle_inner_classes: usize,
    pub allocated_total: u64,
    pub evictions: u64,
    pub reconcile_runs: u64,
    pub reconcile_repairs: u64,
    pub overruns: u64,
}
```

`QosPool<K = ClientKey>` exposes:
* `start(cfg: PoolConfig) -> Result<Self, PoolError>`
* `allocate(qos, wans, client) -> Result<QosToken<K>, PoolError>` / `allocate_ref(...)` (flat wrapper delegating to `DirChain::Flat` with `ScopeId::ANONYMOUS`)
* `allocate_hierarchical(plan: HierarchicalQos<K>, wans) -> Result<QosToken<K>, PoolError>` / `allocate_hierarchical_ref(...)`
* `set_default_wans(wans: Vec<WanId>) -> Result<(), PoolError>`
* `metrics() -> PoolMetrics`
* `shutdown(&self)`

## 4. Internal Architecture and Algorithms

### 4.1. Concurrency and Lock Discipline (`QosPoolInner`)

* `state: std::sync::Mutex<PoolState<K>>` wraps `ClassAllocator<K>` and `InterfaceTable`. Every caller and worker task locks `PoolState` synchronously and **drops the `MutexGuard` before any `.await`**.
* `netlink_op_lock: tokio::sync::Mutex<()>` serializes slow-path multi-step Netlink operations (`allocate_hierarchical_ref` slow path, `run_gc_pass`, and `reconcile_interface`). **Lock ordering is strictly `netlink_op_lock` -> `state.lock()` -> drop `state` -> Netlink `.await`.**
* **Hot-path isolation:** `try_reuse_ready` (when all `Inner` ancestors and the `Leaf` are already `provisioned == true`) and synchronous `QosToken::drop` acquire only `Mutex<PoolState>` and never touch `netlink_op_lock` or Netlink sockets.

### 4.2. Hierarchical `NodeKey`, `child_slots`, and HTB Rate Math

* **Unified slot space:** Both `NodeKey::Inner(InnerKey<K>)` and `NodeKey::Leaf(LeafKey<K>)` allocate `ClassId` values from the same `min_class..=max_class` range, preventing ID collisions between inner and leaf classes.
* **Directional decoupling:** `Inner(Direction::Download)` targets only `lan_iface` (with `wans = WanScope::Default`), while `Inner(Direction::Upload)` targets WANs from `wans`. A single `Leaf` holds independent `Option<LeafDirBinding<K>>` entries for `download` and `upload` under one `ClassId`.
* **Arrival-order independence:** Every entry in `DirChain::Hierarchical::parents` always allocates an `Inner` class (without `fq_codel`). A chain with `leaf: None` attaches a shared default leaf under `parents.last()`, and `leaf: Some(t)` attaches a dedicated child leaf under `parents.last()`. Live classes never convert between `leaf` and `inner`.
* **HTB parent-ceiling safety (`PoolConfig::child_rate_kbps`):**
  * Root-level nodes (`parent == None`): `rate_kbps = ceil_kbps`.
  * Child nodes: `eff_ceil = tier.ceil_kbps.min(parent_ceil)` (`parent_ceil` for `leaf: None`) and `rate_kbps = (parent_rate / 16).max(1).min(base_cap).min(eff_ceil).max(1)`.
  * Up to 16 simultaneous children per node satisfy `sum(child.rate) <= parent.rate <= parent.ceil`, preventing kernel parent-ceiling breaches; at typical rates (`>= 1.6 Mbps`), `rate = 100 kbps` yields `quantum = 1250 B >= 1000 B` (zero `dmesg` warnings).
* **Zero-`EBUSY` lifecycle:** `SlotEntry::is_busy() == (refcount > 0 || child_slots > 0)`. `child_slots` counts both active and idle-in-grace children. `SlotEntry::parent_ids(&self) -> [Option<ClassId>; 2]` ensures dual-parent leaves update both `download.parent` and `upload.parent` on allocate, rollback, eviction, and GC expiration.
* **Non-destructive capacity check and eviction:** Before mutating `slots`, `can_satisfy_new_slots(needed, &pinned)` verifies that `free_list` plus cascading eviction of non-pinned idle subtrees can provide all needed slots. On eviction, evicted classes are deleted on **all** their old `UP` interfaces before upserting new classes so parent/role switches never fail under `NLM_F_REPLACE`.

### 4.3. Scoped Hierarchical Reconciliation (`reconcile_interface_locked`)

1. Verify/install root `htb 1: default ffff` (`ensure_htb_root`).
2. Snapshot desired `Inner` nodes (sorted by `(depth, class_id)`) and `Leaf` nodes for `ifindex`.
3. Call `TcSocket::dump_htb_classes_with_parent(ifindex)` and compute `filter_scoped_cleanup_order`:
   * Selects in-range (`min_class..=max_class`) orphans and reparent-drifted classes (`observed.parent_class_id != desired_parent`), plus all in-range observed descendants of such classes.
   * Sorts cleanup IDs bottom-up (deepest children strictly before parents, cycle-safe).
   * Deletes via `delete_htb_classes_batch`; logs `EBUSY` warnings without panicking if an unmanaged external child sits below a managed class.
4. Restore all `desired_inners` top-down (`upsert_htb_parent_class`), then all `desired_leaves` (`upsert_htb_class`).
5. Static/external classes outside `min_class..=max_class` are never modified or deleted.

### 4.4. `ENODEV` vs `ENOENT` Recovery

* `TcError::is_no_device()` (`ENODEV`) marks the interface down in `InterfaceTable`.
* `TcError::is_missing_object()` (`ENOENT`) during slow-path provisioning on an `UP` interface (externally removed root qdisc or parent class) triggers a single `reconcile_interface_locked(ifindex)` pass while `netlink_op_lock` is already held.

## 5. Verification Coverage

* **Unit tests (`crates/qos-pool/src/*.rs` — 24 tests via `./crates/qos-pool/run-tests.sh -u`):** cover `ClassId` bounds, `Qos` / `DirChain` / `HierarchicalQos` validation, `child_rate_kbps` math, `PoolConfig` validation, `WanScope` canonicalization, arrival-order independence, `ScopeId` isolation, dual-parent `child_slots` and two-pass GC, non-destructive `Exhausted` and cascading idle-subtree eviction, `rollback_chain`, `InterfaceTable` directional node targeting, synchronous `QosToken::drop`, topological `filter_scoped_cleanup_order` (orphans, reparent drift, static preservation, synthetic cycles), `run_gc_pass`, `handle_monitor_event`, and `start`/`shutdown` lifecycle.
* **Rootless netns integration tests (`crates/qos-pool/tests/netns_pool.rs` — 8 tests via `./crates/qos-pool/run-tests.sh -i` inside `unshare -Urn`):** cover flat allocation/dedup/MTU/GC, emergency eviction and stale WAN cleanup, `set_default_wans` failover with static class preservation, monitor self-healing, asymmetric Download/Upload hierarchy on a single `ClassId`, reverse arrival order with shared parent and `EBUSY`-free GC, tight-pool eviction with reparent and `Inner <-> Leaf` role switching, and hierarchical reconciliation of orphan subtrees and qdisc deletion.
