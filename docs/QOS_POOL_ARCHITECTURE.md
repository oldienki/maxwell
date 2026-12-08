# Architecture of the `qos-pool` Crate

## 1. Purpose and Architectural Boundaries

`qos-pool` (`crates/qos-pool`) is an asynchronous Linux traffic-control (`tc` HTB) class pool manager built for Linux and OpenWrt routers.

The crate maps abstract bandwidth limits (`Qos`) to concrete 16-bit HTB minor class identifiers (`ClassId` in `1..=65534` / `0x0001..=0xFFFE`, formatted as `skb->priority = 1:<class_id>`), bounded to a caller-configured `min_class..=max_class` range (defaulting to the 14-bit range `1..=16383` / `0x0001..=0x3FFF` to fit `ct mark` bit budgets).

### Separation of Responsibilities

* **What `qos-pool` does:**
  * Manages a bounded pool of `ClassId` identifiers within `min_class..=max_class` (`1..=65534`).
  * Deduplicates identical shaping requirements across shared (`client: None`) or per-client (`client: Some(K)`) buckets and canonicalized WAN scopes (`Default` vs `Explicit`).
  * Provides RAII `QosToken` handles (and lower-level `allocate_ref` identifiers) with synchronous, zero-syscall reference counting on `Drop`.
  * Performs deferred garbage collection (GC) of idle HTB classes after `idle_grace` to avoid `rtnl_lock` thrashing under bursty connection churn, plus emergency oldest-idle eviction when the pool is full.
  * Tracks LAN, default WAN, and explicit WAN interfaces (`ifindex`, `is_up`, `mtu`, `root_installed`), automatically provisioning or reconciling root `htb 1:` qdiscs and classes across link flaps, `ifindex` recreations, `mwan3`-style `set_default_wans` failovers, external `tc qdisc del` resets, and Netlink monitor buffer overruns.
  * Preserves external/static HTB classes outside `min_class..=max_class` during orphan cleanup.

* **What `qos-pool` does NOT do:**
  * Has no knowledge of DPI rules, domain names, applications, or filtering policies.
  * Does not interact directly with `NFQUEUE`, `nftables`, or `ctnetlink`.
  * Does not serialize low-level Netlink packets or compute `rtab`/`ctab` HTB timing tables — this is delegated to **`nlink-tc`**.

## 2. Dependencies and Crate Layout

### Dependencies (`crates/qos-pool/Cargo.toml`)

* **`nlink-tc`** (workspace crate) — provides `TcSocket` (serialized `NETLINK_ROUTE` requests for `get_link_by_name`, `has_htb_root`, `ensure_htb_root`, `upsert_htb_class`, `dump_htb_classes`, and `delete_htb_classes_batch`) and `TcMonitor` (multicast event stream for `RTMGRP_LINK | RTMGRP_TC`). `LinkInfo` includes `IFLA_MTU` (defaulting to `1500`), and HTB `class_id` validation spans `1..=0xFFFE`.
* **`tokio`** — async runtime primitives (`tokio::sync::Notify`, `tokio::sync::Mutex` for the worker `JoinHandle`, `tokio::time::interval` with `MissedTickBehavior::Delay`, and `tokio::select!`).
* **`thiserror`** — strongly typed `PoolError` definitions.
* **`tracing`** — structured warning diagnostics for `TcError::Overrun` (`ENOBUFS`), GC batch failures, and background reconciliation errors.

### Module Structure (`crates/qos-pool/src/`)

| Module | Responsibility |
| :--- | :--- |
| `lib.rs` | Declares internal modules and re-exports the public API (`PoolError`, `QosPool`, `QosToken`, `ClassId`, `ClientKey`, `PoolConfig`, `PoolMetrics`, `Qos`, `WanId`). |
| `types.rs` | Defines `Qos`, `WanId`, `ClientKey`, `ClassId`, `PoolConfig`, and `PoolMetrics`, plus rate and config validation. |
| `error.rs` | Defines `PoolError`. |
| `allocator.rs` | Implements `WanScope`, `BucketKey`, `SlotEntry`, and `ClassAllocator` (bounded FIFO free-list, deduplication map, GC expiration, rollback, and oldest-idle eviction). |
| `iface.rs` | Implements `InterfaceTable` and `TrackedIface` for LAN/WAN state tracking, target resolution, and `set_default_wans` diffing. |
| `pool.rs` | Implements `QosPool`, `QosPoolInner`, `QosToken`, `allocate` / `allocate_ref`, `set_default_wans`, `metrics`, `shutdown`, and scoped `reconcile_interface`. |
| `worker.rs` | Runs the background Tokio task (`TcMonitor` events, `gc_interval` sweeps, `reconcile_interval` sweeps, and `Overrun` recovery). |

## 3. Data Model and Public API

### 3.1. Core Types (`types.rs` and `error.rs`)

```rust
/// Bandwidth limits for a flow or group of flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Qos {
    /// Inbound traffic limit (egress on `lan_iface`), in kbps.
    /// `None` means unlimited (traffic falls back to `default 1:ffff`).
    pub download_kbps: Option<u32>,
    /// Outbound traffic limit (egress on WAN interfaces), in kbps.
    /// `None` means unlimited.
    pub upload_kbps: Option<u32>,
}

impl Qos {
    pub const UNLIMITED: Self = Self {
        download_kbps: None,
        upload_kbps: None,
    };

    pub const fn is_unlimited(&self) -> bool;
    /// Rejects `Some(0)` rates with `Err(PoolError::InvalidRate)`.
    pub fn validate(&self) -> Result<(), PoolError>;
}

/// WAN interface identifier (e.g., `"eth0"`, `"pppoe-wan"`).
/// Implements `From<&str>`, `From<String>`, `AsRef<str>`, `Borrow<str>`, and `Display`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WanId(pub Arc<str>);

/// Default client key type (local LAN host IP address).
pub type ClientKey = IpAddr;

/// Validated HTB minor ID in `1..=65534` (`0x0001..=0xFFFE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClassId(NonZeroU16);

impl ClassId {
    pub const MAX: u16 = 0xFFFE;
    pub const DEFAULT_MINOR: u16 = 0xFFFF;

    pub fn new(raw: u16) -> Option<Self>;
    pub const fn get(self) -> u16;
    /// Value formatted for `skb->priority` (`1:<class_id>`).
    pub const fn as_tc_handle(self) -> u32;
}

#[derive(Debug, Error)]
pub enum PoolError {
    InvalidConfig(&'static str),
    InvalidRate,
    Exhausted,
    Netlink(#[from] TcError),
    Shutdown,
}
```

### 3.2. Configuration, Metrics, and `QosPool` (`types.rs` and `pool.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    /// LAN interface for download shaping (default: `"br-lan"`).
    pub lan_iface: String,
    /// Default WAN interfaces used when `wans == None` in `allocate` (default: empty).
    pub default_wans: Vec<WanId>,
    /// Inclusive lower bound of the managed `ClassId` range (`>= 1`, default: `1`).
    pub min_class: u16,
    /// Inclusive upper bound of the managed `ClassId` range (`<= ClassId::MAX`, default: `0x3FFF`).
    pub max_class: u16,
    /// Background garbage collection interval (default: `2s`).
    pub gc_interval: Duration,
    /// Grace period to retain an idle (`refcount == 0`) class before kernel removal (default: `20s`).
    pub idle_grace: Duration,
    /// Failsafe state reconciliation interval with the kernel (default: `30s`).
    pub reconcile_interval: Duration,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolMetrics {
    pub active_classes: usize,
    pub idle_classes: usize,
    pub allocated_total: u64,
    pub evictions: u64,
    pub reconcile_runs: u64,
    pub reconcile_repairs: u64,
    pub overruns: u64,
}

pub struct QosPool<K = ClientKey> {
    inner: Arc<QosPoolInner<K>>,
}

impl<K> QosPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Validates `cfg`, opens `TcSocket` and `TcMonitor`, probes tracked interfaces,
    /// reconciles any `UP` interfaces, and spawns the background worker.
    pub async fn start(cfg: PoolConfig) -> Result<Self, PoolError>;

    /// Allocates or reuses an HTB class and returns an RAII `QosToken`.
    pub async fn allocate(
        &self,
        qos: Qos,
        wans: Option<&[WanId]>,
        client: Option<K>,
    ) -> Result<QosToken<K>, PoolError>;

    /// Allocates or reuses an HTB class and returns `Some(ClassId)` (or `None` if unlimited)
    /// without constructing a `QosToken`.
    pub async fn allocate_ref(
        &self,
        qos: Qos,
        wans: Option<&[WanId]>,
        client: Option<K>,
    ) -> Result<Option<ClassId>, PoolError>;

    /// Updates `default_wans` (e.g., on `mwan3` failover), probes new WAN interfaces,
    /// and reconciles affected `UP` interfaces.
    pub async fn set_default_wans(&self, wans: Vec<WanId>) -> Result<(), PoolError>;

    /// Returns a point-in-time snapshot of pool usage and worker counters.
    pub fn metrics(&self) -> PoolMetrics;

    /// Signals the background worker to stop and awaits its `JoinHandle`,
    /// leaving kernel HTB root qdiscs and classes intact. Idempotent.
    pub async fn shutdown(&self);
}
```

> **Type inference note:** `QosPool<K = ClientKey>` defaults `K` to `IpAddr`. If a caller invokes `QosPool::start(cfg)` and only ever passes `client = None`, Rust requires a type annotation such as `let pool: QosPool = QosPool::start(cfg).await?;`.

### 3.3. RAII `QosToken` (`pool.rs`)

```rust
pub struct QosToken<K = ClientKey>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    class_id: Option<ClassId>,
    pool: Arc<QosPoolInner<K>>,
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
```

## 4. Internal Architecture and Algorithms

### 4.1. Concurrency and Lock Discipline (`QosPoolInner`)

`QosPoolInner<K>` separates synchronous in-memory metadata from asynchronous Netlink I/O:

* `state: std::sync::Mutex<PoolState<K>>` wraps `ClassAllocator<K>` and `InterfaceTable`. Every caller and worker task locks `PoolState` synchronously, computes its plan or state transition, and **drops the `MutexGuard` before any `.await`**. Poisoned locks are recovered via `.unwrap_or_else(|e| e.into_inner())`.
* `metrics: MetricsCounters` uses lock-free `AtomicU64` (`Ordering::Relaxed`) for `allocated_total`, `evictions`, `reconcile_runs`, `reconcile_repairs`, and `overruns`, combined with `ClassAllocator::counts()` under `PoolState` in `metrics()`.
* `socket: TcSocket` is shared across caller tasks and the background worker; `nlink-tc` serializes request/response sequences internally using `TcSocket`'s async `io_lock`.
* `shutdown: AtomicBool` (`Release`/`Acquire`) and `shutdown_tx: tokio::sync::Notify` coordinate clean termination; `worker: tokio::sync::Mutex<Option<JoinHandle<()>>>` allows `shutdown(&self)` to join the worker task once and stay idempotent.

### 4.2. Deduplication Key and Provisioning Coordination (`allocator.rs`, `pool.rs`)

Classes are indexed in `ClassAllocator` by a composite `BucketKey<K>`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum WanScope {
    Default,
    Explicit(Box<[WanId]>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct BucketKey<K> {
    pub(crate) qos: Qos,
    pub(crate) wans: WanScope,
    pub(crate) client: Option<K>,
}
```

* **Shared vs per-client buckets:** `client: None` maps all matching `(qos, wans)` flows to one `ClassId`; `client: Some(key)` isolates each client in its own bucket and HTB class.
* **`wans` normalization:** `WanScope::from_opt(None)` selects `WanScope::Default` with zero heap allocations. `WanScope::from_opt(Some(slice))` sorts and deduplicates the slice into `WanScope::Explicit(Box<[WanId]>)`, and `register_explicit_wans` probes any previously unseen WAN interface names via `TcSocket::get_link_by_name`.
* **Policy changes without `tc class change`:** Calling `allocate` with a changed `Qos` resolves to a different `BucketKey` and allocates a new `ClassId`. Existing flows hold their old `QosToken` until closed, while new flows immediately use the new class.
* **Concurrent provisioning of a new bucket:** Each `SlotEntry<K>` carries `{ key, refcount, idle_since, provisioned: bool }`. When `allocate_ref` creates a new slot, the `BucketKey` is visible immediately with `provisioned = false` while `PoolState` is unlocked for Netlink I/O. Concurrent callers hitting the same key increment `refcount` and also run idempotent `ensure_htb_root` / `upsert_htb_class` calls (`AllocOutcome::ReusedExisting { needs_provision: true }`). Once provisioning finishes, `mark_provisioned` sets `provisioned = true` so subsequent hits take the zero-syscall `ProvisionPlan::Ready` fast path.
* **Symmetric rate/ceil:** Each provisioned `HtbClassSpec` sets `rate_kbps = rate`, `ceil_kbps = rate`, and `mtu` from the target interface's `TrackedIface.mtu`.

### 4.3. `ClassId` Allocator, `Drop` Fast-Path, and Rollback (`allocator.rs`)

1. **Bounded FIFO Free-List:** `ClassAllocator::new(min_class, max_class)` pre-allocates `slots: Vec<Option<SlotEntry<K>>>` of size `max_class - min_class + 1` (indexed by `id.get() - min_class`) and populates `free_list: VecDeque<ClassId>` in ascending order `min_class..=max_class`. Fresh allocations always pop from the front (`pop_front()`), and GC reclamations push to the back (`push_back()`), maximizing cooldown time before a `ClassId` is reused against stale `conntrack` marks.
2. **Synchronous `Drop` Fast-Path:** `QosToken::drop` calls `release_ref(id)` under `std::sync::Mutex<PoolState>`: it decrements `refcount` and, on reaching `0`, stamps `idle_since = Some(Instant::now())`. Zero syscalls occur inside `Drop`.
3. **Hard-error Rollback:** If `allocate_ref` fails with a non-not-found Netlink error while provisioning a newly allocated or evicted slot, `rollback_if_unshared(class_id, &key)` removes the slot and pushes `class_id` back onto `free_list` only if `refcount == 1` and the slot still holds `expected_key`.

### 4.4. Garbage Collection and Pool Exhaustion (`worker.rs`, `allocator.rs`)

Every `gc_interval` (using `MissedTickBehavior::Delay`), `run_gc_pass` locks `PoolState` and calls `collect_expired(now, idle_grace)`:

* **Grace expiration:** Slots with `refcount == 0` and `now - idle_since >= idle_grace` are removed from `slots` and `buckets`, their `ClassId` is pushed to the back of `free_list`, and their `UP` target interfaces are collected. After releasing `PoolState`, the worker issues one `TcSocket::delete_htb_classes_batch(ifindex, &class_ids)` call per affected `ifindex`.
* **Short-pause caching:** If `allocate` matches an existing idle slot before `idle_grace` expires, `refcount` returns to `1`, `idle_since` is cleared, and if `provisioned` is already `true`, `allocate_ref` returns immediately with zero kernel calls.
* **Emergency eviction:** If `free_list` is empty during `allocate_or_reuse`, `ClassAllocator` scans `slots` for the `refcount == 0` entry with the earliest `idle_since`, replaces it in place (reusing its `ClassId` and incrementing `metrics.evictions`), and `allocate_ref` deletes that `ClassId` from any `UP` interfaces where the evicted bucket was present (`stale_ifindexes`) that are not targets of the new bucket before upserting the new class specs. If every slot in `min_class..=max_class` has `refcount > 0`, `allocate_or_reuse` returns `Err(PoolError::Exhausted)`.

## 5. Interface Tracking and Self-Healing (`iface.rs`, `worker.rs`, `pool.rs`)

### 5.1. Interface State Cache (`InterfaceTable`)

`InterfaceTable` tracks `lan_iface`, deduplicated `default_wans`, and a `HashMap<String, TrackedIface>` covering `lan_iface`, `default_wans`, and all interfaces referenced by `WanScope::Explicit` allocations:

```rust
pub(crate) struct TrackedIface {
    pub(crate) name: String,
    pub(crate) ifindex: Option<u32>,
    pub(crate) is_up: bool,
    pub(crate) root_installed: bool,
    pub(crate) mtu: u32, // defaults to 1500 until probed or updated via LinkInfo
}
```

### 5.2. Background Worker Event Loop (`worker.rs`)

`spawn_worker` runs a single Tokio task driving `tokio::select! { biased; ... }` in priority order:

1. **`shutdown_tx.notified()`** — exits the loop immediately (alongside `shutdown.load(Ordering::Acquire)`).
2. **`monitor.next_event()`** (`RTMGRP_LINK | RTMGRP_TC`):
   * **`TcEvent::LinkUpdated(info)`:** Updates `ifindex`, `is_up`, and `mtu` in `InterfaceTable`. Clears `root_installed` if `!info.is_up || ifindex_changed`. If `info.is_up` and the interface came up, changed `ifindex`, changed `mtu`, or has `!root_installed`, immediately runs `reconcile_interface(info.ifindex)`.
   * **`TcEvent::LinkDeleted { ifindex, name }`:** Matches by `name` (falling back to `ifindex`) and marks `is_up = false`, `ifindex = None`, `root_installed = false`. All buckets in `ClassAllocator` are preserved in memory; while down, GC skips kernel deletes for that interface.
   * **`TcEvent::QdiscDeleted { ifindex, handle }` (`handle == TC_H_MAJOR_1`)** and **`TcEvent::QdiscChanged { ifindex, handle, kind }` (`handle == TC_H_MAJOR_1 && kind != "htb"`):** Clears `root_installed` and, if the interface is `UP`, immediately triggers `reconcile_interface(ifindex)`. Other qdisc handles or `"htb"` change notifications are ignored.
   * **`Err(TcError::Overrun)` (`ENOBUFS`):** Increments `metrics.overruns`, logs a `tracing::warn!`, and invokes `reconcile_all_tracked` (re-probing all tracked interface names via `get_link_by_name` and reconciling every `UP` interface). Other `TcMonitor` read errors are logged without stopping the worker.
3. **`gc_tick.tick()`** — runs `run_gc_pass` every `gc_interval`.
4. **`reconcile_tick.tick()`** — runs `reconcile_all_tracked` every `reconcile_interval` as a failsafe sweep.

### 5.3. Scoped Reconciliation (`reconcile_interface`)

1. **Root qdisc verification:** Increments `metrics.reconcile_runs`. Calls `TcSocket::has_htb_root(ifindex)`; if absent, installs `htb 1: default ffff` via `ensure_htb_root(ifindex, ClassId::DEFAULT_MINOR)`, increments `repairs`, and sets `root_installed = true`.
2. **Desired class restoration:** Snapshots all buckets in `ClassAllocator` (both active and in `idle_grace`), filters to buckets targeting `ifindex` (`lan_iface` for `download_kbps`, or matching default/explicit WAN for `upload_kbps`) with each interface's current `mtu`, and calls `TcSocket::upsert_htb_class(ifindex, spec)`.
3. **Scoped orphan cleanup:** Calls `TcSocket::dump_htb_classes(ifindex)` and computes `filter_scoped_orphans` — collecting only kernel `class_id`s that fall **inside `min_class..=max_class`** and are absent from the desired set. Removes those orphans with `delete_htb_classes_batch` and adds `orphans.len()` to `reconcile_repairs`. Static or external classes outside `min_class..=max_class` are never touched.
4. **Transient disappearance tolerance:** If any Netlink call during `reconcile_interface`, `allocate_ref`, or `run_gc_pass` fails with `TcError::is_not_found()` (`ENODEV` / `ENOENT`), the interface is marked down in `InterfaceTable` without failing reconciliation or `allocate`.

## 6. Component Interaction Diagram

```text
+-----------------------------------------------------------------------+
|                           External Consumer                           |
|                     (e.g., nfqueue-dpi daemon)                        |
+-----------------------------------------------------------------------+
        | 1. allocate / allocate_ref /            | 4. Drop(QosToken)
        |    set_default_wans / shutdown          v  (sync refcount--)
        v
+-----------------------------------------------------------------------+
|                               qos-pool                                |
|  +-----------------------------------------------------------------+  |
|  | QosPoolInner<K>                                                 |  |
|  |  - std::sync::Mutex<PoolState<K>> (never held across .await)    |  |
|  |    * ClassAllocator<K>: BucketMap, Slots[min..=max], FIFO       |  |
|  |    * InterfaceTable: lan_iface, default_wans, explicit WANs     |  |
|  |  - MetricsCounters (AtomicU64) + Worker (TcMonitor + GC + Tick) |  |
|  +-----------------------------------------------------------------+  |
|        | 2. get_link_by_name /               ^ 3. LinkUpdated /       |
|        |    ensure_htb_root /                |    LinkDeleted /       |
|        |    upsert_htb_class /               |    QdiscDeleted|Changed|
|        |    dump_htb_classes /               |    Overrun (ENOBUFS)   |
|        |    delete_htb_classes_batch         |                        |
+--------|-------------------------------------|------------------------+
         v                                     |
+-----------------------------------------------------------------------+
|                               nlink-tc                                |
|  +-------------------------------+  +------------------------------+  |
|  | TcSocket (NETLINK_ROUTE)      |  | TcMonitor (Multicast)        |  |
|  | - RTM_GETLINK (name, up, mtu) |  | - RTMGRP_LINK                |  |
|  | - RTM_NEWQDISC / GETQDISC     |  | - RTMGRP_TC                  |  |
|  | - RTM_NEWTCLASS / DELTCLASS   |  |                              |  |
|  | - rtab/ctab/burst/64-bit math |  |                              |  |
|  +-------------------------------+  +------------------------------+  |
+-----------------------------------------------------------------------+
                                   |
                                   v
                   [ Linux Kernel: sch_htb + fq_codel ]
```

## 7. Error Handling, Edge Cases, and Verification

### Edge Case Behavior

| Scenario | Implemented `qos-pool` Behavior |
| :--- | :--- |
| `PoolConfig` invalid (`lan_iface` blank, `min_class < 1`, `max_class > 0xFFFE`, `min_class > max_class`, or zero duration) | `QosPool::start(cfg)` returns `Err(PoolError::InvalidConfig(_))` before opening sockets or spawning the worker. |
| `Qos` has `Some(0)` in `download_kbps` or `upload_kbps` | `allocate` / `allocate_ref` returns `Err(PoolError::InvalidRate)` before modifying `ClassAllocator`. |
| `qos.is_unlimited()` (`None`, `None`) | Returns `Ok(QosToken { class_id: None })` (`token.class_id() == 0`) or `Ok(None)` from `allocate_ref` without touching `ClassAllocator` or `nlink-tc`. |
| Target interface does not exist yet or is `DOWN` during `allocate` | Registers the bucket in memory, allocates a `ClassId`, and returns `Ok(QosToken)`. Kernel classes are created only on `UP` interfaces; remaining interfaces are provisioned upon `TcEvent::LinkUpdated` or periodic reconciliation. |
| `ENODEV` / `ENOENT` (`TcError::is_not_found()`) mid-provisioning | Marks the interface down in `InterfaceTable` and completes `allocate` without rolling back the slot. |
| Other `TcError` during initial slot provisioning | Rolls back the slot via `rollback_if_unshared` (only if `refcount == 1` and key matches) and returns `Err(PoolError::Netlink(err))`. |
| `upload_kbps.is_some()`, with empty `default_wans` or `Some(&[])` | Creates the download class on `lan_iface` (if `download_kbps.is_some()` and LAN is `UP`) and skips upload classes. Later `set_default_wans` updates reconcile new default WANs automatically. |
| `TcMonitor` overrun (`TcError::Overrun` / `ENOBUFS`) | Increments `PoolMetrics::overruns`, logs a `tracing::warn!`, probes all tracked interfaces, and reconciles every `UP` interface. |
| Exhaustion of `min_class..=max_class` | Evicts the oldest `idle` (`refcount == 0`) slot, deletes stale kernel classes on interfaces not used by the new bucket, and reuses its `ClassId`. If all slots have `refcount > 0`, returns `Err(PoolError::Exhausted)`. |
| Static HTB classes outside `min_class..=max_class` | Left untouched by `reconcile_interface` (`filter_scoped_orphans` only deletes unknown classes inside `min_class..=max_class`). |
| Operations after `QosPool::shutdown()` | `shutdown()` stops and joins the worker while preserving kernel HTB qdiscs/classes; subsequent `allocate`, `allocate_ref`, and `set_default_wans` calls return `Err(PoolError::Shutdown)`. |

### Verification Coverage

* **Unit tests (`crates/qos-pool/src/*.rs` — 19 tests via `./crates/qos-pool/run-tests.sh -u`):** cover `ClassId` bounds, `Qos` validation, `WanId` conversions, `PoolConfig::validate`, `WanScope` canonicalization, FIFO allocation/GC cooldown, oldest-idle emergency eviction, `PoolError::Exhausted`, unshared rollback, `InterfaceTable` target/failover/ifindex-swap transitions, synchronous `QosToken::drop`, `run_gc_pass`, `handle_monitor_event`, and `start`/`shutdown` lifecycle.
* **Rootless netns integration tests (`crates/qos-pool/tests/netns_pool.rs` — 4 tests via `./crates/qos-pool/run-tests.sh -i` inside `unshare -Urn`):** verify end-to-end dummy interface HTB lifecycle with custom MTUs, `tc class show` kernel state, short-pause reuse, `idle_grace` batched GC deletion, emergency eviction with stale WAN cleanup, `PoolError::Exhausted`, `set_default_wans` failover with static class preservation (`50` and `20000` outside `100..=200`), and self-healing after external `tc qdisc del` and `ip link` down/up flaps.
