# Architectural Design of the `qos-pool` Crate

## 1. Purpose and Architectural Boundaries

`qos-pool` is a standalone asynchronous traffic-control (`tc` HTB) class pool manager for Linux and OpenWrt.

The crate maps abstract bandwidth constraints (`Qos`) to concrete 14-bit kernel class identifiers (`class_id` in the range `1..=16383`, corresponding to `skb->priority = 1:<class_id>` and the upper bits of `ct mark`).

### Separation of Responsibilities

* **What `qos-pool` does:**

  * Manages a pool of `ClassId` identifiers (`1..=16383`).

  * Deduplicates identical shaping requirements (either a shared token bucket across all hosts or an isolated token bucket per client).

  * Provides RAII handles (`QosToken`) with reference counting at the active network flow level (`PerFlow`).

  * Performs deferred garbage collection (GC) of unused HTB classes to prevent `rtnl_lock` thrashing.

  * Monitors the lifecycle of network interfaces (`up`/`down`/creation/deletion) and root `qdisc` integrity, automatically restoring kernel configuration after failures or network script reloads (`netifd`, `fw4`).

* **What `qos-pool` does NOT do:**

  * Has no knowledge of DPI rules, domain names, applications, or filtering policies.

  * Does not interact directly with `NFQUEUE`, `nftables`, or `ctnetlink`.

  * Does not handle low-level Netlink packet serialization or `rtab`/`ctab` timing table calculations — this responsibility is fully delegated to the dependent **`nlink-tc`** crate.

## 2. Dependencies

The crate relies on a minimal set of dependencies:

* **`nlink-tc`** (internal dependency) — provides an asynchronous command socket (`TcSocket`) for idempotently configuring root `htb 1: default ffff` qdiscs and creating/deleting HTB classes with `fq_codel` leaf qdiscs, as well as a multicast monitor (`TcMonitor`) subscribed to `RTMGRP_LINK | RTMGRP_TC`.

* **`tokio`** — asynchronous runtime, synchronization primitives (`Mutex`, `Notify`), timers (`interval`), and background task management (`CancellationToken` or an internal `JoinHandle`).

* **`thiserror`** — strongly typed pool error definitions.

## 3. Data Model and Public API

### 3.1. Core Types

```rust
use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

/// Bandwidth limits for a flow or group of flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Qos {
    /// Inbound traffic limit (egress on the LAN interface, e.g., `br-lan`), in kbps.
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

    pub const fn is_unlimited(&self) -> bool {
        self.download_kbps.is_none() && self.upload_kbps.is_none()
    }
}

/// WAN interface identifier (interface name, e.g., `"eth0"`, `"pppoe-wan"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WanId(pub Arc<str>);

impl From<&str> for WanId {
    fn from(s: &str) -> Self {
        Self(Arc::from(s))
    }
}

/// Client key (defaults to the local LAN host IP address).
pub type ClientKey = IpAddr;

/// Validated HTB minor ID in the range `1..=16383` (`0x0001..=0x3FFF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClassId(NonZeroU16);

impl ClassId {
    pub const MAX: u16 = 0x3FFF;
    pub const DEFAULT_MINOR: u16 = 0xFFFF;

    pub fn new(raw: u16) -> Option<Self> {
        (1..=Self::MAX)
            .contains(&raw)
            .then(|| NonZeroU16::new(raw))
            .flatten()
            .map(Self)
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// Value formatted for `skb->priority` (`1:<class_id>`).
    pub const fn as_tc_handle(self) -> u32 {
        0x0001_0000 | (self.0.get() as u32)
    }
}
```

### 3.2. Pool Configuration and Management

```rust
pub struct PoolConfig {
    /// Name of the LAN interface for download shaping (e.g., `"br-lan"`).
    pub lan_iface: String,
    /// Default list of WAN interfaces (used when `wans == None` in `allocate`).
    pub default_wans: Vec<WanId>,
    /// Background garbage collection interval (e.g., `2s`).
    pub gc_interval: Duration,
    /// Grace period to retain an empty (`refcount == 0`) class before removing it from the kernel (e.g., `20s`).
    pub idle_grace: Duration,
    /// Failsafe state reconciliation interval with the kernel (e.g., `30s`).
    pub reconcile_interval: Duration,
}

pub struct QosPool<K = ClientKey> {
    inner: Arc<QosPoolInner<K>>,
}

impl<K> QosPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Initializes the pool, connects to `nlink_tc::{TcSocket, TcMonitor}`,
    /// configures root `htb 1:` on available interfaces, and spawns the background worker.
    pub async fn start(cfg: PoolConfig) -> Result<Self, PoolError>;

    /// Allocates or reuses an HTB class for the given parameters:
    /// - `qos`: bandwidth limits;
    /// - `wans`: `None` -> apply `upload_kbps` to all `default_wans`;
    ///           `Some(list)` -> apply `upload_kbps` only to the specified interfaces;
    /// - `client`: `None` -> shared bucket across all hosts (Global);
    ///             `Some(key)` -> isolated bucket for a specific client (PerClient).
    pub async fn allocate(
        &self,
        qos: Qos,
        wans: Option<&[WanId]>,
        client: Option<K>,
    ) -> Result<QosToken<K>, PoolError>;

    /// Dynamically updates the default WAN interface list (e.g., on `mwan3` failover).
    /// Automatically provisions missing classes for all active `WanScope::Default` buckets.
    pub async fn set_default_wans(&self, wans: Vec<WanId>) -> Result<(), PoolError>;

    /// Returns a snapshot of pool metrics (active classes, classes pending GC, reconciliation repairs).
    pub fn metrics(&self) -> PoolMetrics;

    /// Stops the background worker and gracefully shuts down the pool.
    pub async fn shutdown(&self);
}
```

### 3.3. RAII `QosToken`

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
    /// Returns the `class_id` (`1..=16383`) to be written into the upper bits of `ct mark`,
    /// or `0` if the flow is unlimited (`Qos::is_unlimited()`).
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

### 4.1. Deduplication Key (`BucketKey`)

Internally, classes are indexed by a composite key `BucketKey<K>`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum WanScope {
    Default,
    Explicit(Box<[WanId]>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BucketKey<K> {
    qos: Qos,
    wans: WanScope,
    client: Option<K>,
}
```

* **"All hosts through the same class" mode:** the caller passes `client: None`. All flows sharing `(qos, wans)` resolve to the same `BucketKey` and receive the exact same `ClassId`.

* **"Dedicated class per host" mode:** the caller passes `client: Some(local_ip)`. Each unique client gets its own `BucketKey` and an isolated HTB class.

* **`wans` normalization:** When `None` is passed, `WanScope::Default` is used with zero heap allocations. When `Some(slice)` is passed, the slice is sorted and deduplicated prior to lookup.

* **Seamless policy updates:** If a rule's rate limit changes in external configuration (e.g., from `5 Mbps` to `10 Mbps`), the caller simply calls `allocate` with the new `Qos`. Existing flows continue holding their `QosToken` for the old `ClassId` until they close, while new flows immediately receive the new `ClassId` — avoiding in-place kernel class mutations (`tc class change`) or rewriting `ct mark` entries.

### 4.2. `ClassId` Allocator and `conntrack` Collision Protection

1. **FIFO Free-List:** Available identifiers (`1..=16383`) are stored in a double-ended queue (`VecDeque<ClassId>`). New allocations always pop from the front (`pop_front`), while IDs reclaimed by GC are pushed to the back (`push_back`). This maximizes the cooldown interval before any `ClassId` is reused, preventing stale `conntrack` entries carrying an outdated `ct mark` from accidentally matching a newly created bucket.

2. **Fast-Path on `Drop`:** `release_ref(id)` executes synchronously under a brief in-memory lock: it decrements `refcount` and, upon reaching `0`, records `idle_since = Some(Instant::now())`. No `nlink-tc` syscalls are ever issued inside `Drop`, ensuring that bulk connection teardowns (e.g., during `ctnetlink` `ENOBUFS` reconciliation) never stall packet-processing workers.

### 4.3. Garbage Collection (GC) and Pool Exhaustion Handling

Every `gc_interval`, the background worker scans slots with `refcount == 0`:

* If `now - idle_since >= idle_grace`, the slot is removed from the registry, `TcSocket::delete_htb_classes_batch` deletes the corresponding HTB classes on the affected interfaces, and the `ClassId` is appended to the tail of `free_list`.

* **Short-pause caching:** If a client closes a connection and opens a new one with identical parameters 2 seconds later (before `idle_grace` expires), `allocate` hits the existing slot, clears `idle_since = None`, increments `refcount` to `1`, and returns a `QosToken` in $O(1)$ without touching the kernel (`rtnl_lock` is completely bypassed).

* **Emergency eviction:** If `free_list` is empty during `allocate`, the pool immediately evicts the oldest slot with `refcount == 0` (ignoring `idle_grace`), deletes it from the kernel, and reuses its `ClassId`. If all 16,383 slots are actively referenced (`refcount > 0`), `Err(PoolError::Exhausted)` is returned.

## 5. Interface Tracking and Self-Healing (`nlink-tc`)

On OpenWrt, network interfaces (`br-lan`, `eth0`, `pppoe-wan`, `wg0`) are dynamic: they may appear after the daemon starts or be recreated during PPPoE/LTE reconnects (`ifdown`/`ifup`), and `netifd` or `fw4` may wipe root `qdisc`s.

### 5.1. Interface State Cache (`InterfaceTable`)

`qos-pool` maintains an in-memory map of tracked interfaces (covering `lan_iface`, `default_wans`, and all interfaces referenced by active `WanScope::Explicit` buckets):

```rust
struct TrackedIface {
    name: String,
    ifindex: Option<u32>,
    is_up: bool,
    root_installed: bool,
    mtu: u32,
}
```

### 5.2. Handling `TcMonitor` Events (`RTMGRP_LINK | RTMGRP_TC`)

The background worker continuously consumes events from `nlink_tc::TcMonitor`:

1. **`TcEvent::LinkUpdated(info)`:**

   * If the interface name is present in `InterfaceTable`:

     * Updates `ifindex` and `is_up`.

     * If the interface transitioned to `is_up == true` (or acquired a new `ifindex` after a virtual tunnel recreation), the worker immediately triggers **`reconcile_interface`**.

2. **`TcEvent::LinkDeleted { ifindex, .. }`:**

   * Marks the interface as `is_up = false`, `ifindex = None`, `root_installed = false`.

   * Active buckets in memory are **preserved**: as long as their `QosToken`s remain alive, classes stay in the registry and are automatically re-applied once the interface comes back up. While an interface is `Down`, GC skips `delete_htb_classes_batch` calls for that `ifindex` to avoid `ENODEV` errors.

3. **`TcEvent::QdiscDeleted { ifindex, handle }` / `QdiscChanged`:**

   * If the root `qdisc` (`handle == TC_H_MAJOR_1`) on a tracked `UP` interface is deleted or overwritten, the worker resets `root_installed = false` and immediately triggers `reconcile_interface`.

### 5.3. Reconciliation Procedure (`reconcile_interface`)

Triggered reactively on `TcMonitor` events as well as periodically every `reconcile_interval` (serving as a failsafe if netlink events are dropped due to `TcError::Overrun` / `ENOBUFS`):

1. **Root qdisc verification:** Checks for `htb 1:` via `TcSocket::has_htb_root(ifindex)`. If missing, installs it using `TcSocket::ensure_htb_root(ifindex, ClassId::DEFAULT_MINOR)`.

2. **Active class restoration:** Collects all buckets in the registry (including those in `idle_grace`) targeting this interface (`lan_iface` when `download_kbps.is_some()`, or a WAN interface when `upload_kbps.is_some()`), and calls `TcSocket::upsert_htb_class(ifindex, spec)`.

3. **Orphan cleanup:** Dumps all existing classes under `1:` in the kernel via `TcSocket::dump_htb_classes(ifindex)`. Any `class_id` absent from `qos-pool`'s registry (e.g., left over from a previous daemon crash) is removed via `TcSocket::delete_htb_classes_batch`.

## 6. Component Interaction Diagram

```text
+-------------------------------------------------------------------+
|                         External Consumer                         |
|                   (e.g., nfqueue-dpi daemon)                      |
+-------------------------------------------------------------------+
        | 1. allocate(qos, wans, client)           | 4. Drop(QosToken)
        v                                          v
+-------------------------------------------------------------------+
|                             qos-pool                              |
|  +-------------------------------------------------------------+  |
|  | QosPoolInner (State Machine & Registry)                     |  |
|  |  - Map<BucketKey, ClassId>   - FreeList (FIFO 1..16383)     |  |
|  |  - Slots[ClassId] { refcount, idle_since }                  |  |
|  |  - InterfaceTable { lan_iface, default_wans, explicit_wans }|  |
|  +-------------------------------------------------------------+  |
|        | 2. ensure_htb_root /            ^ 3. LinkUpdated /       |
|        |    upsert_htb_class /           |    QdiscDeleted /      |
|        |    delete_htb_classes_batch     |    Overrun (ENOBUFS)   |
+--------|---------------------------------|------------------------+
         v                                 |
+-------------------------------------------------------------------+
|                             nlink-tc                              |
|  +-----------------------------+  +----------------------------+  |
|  | TcSocket (NETLINK_ROUTE)    |  | TcMonitor (Multicast)      |  |
|  | - RTM_NEWQDISC / GETQDISC   |  | - RTMGRP_LINK              |  |
|  | - RTM_NEWTCLASS / DELTCLASS |  | - RTMGRP_TC                |  |
|  | - rtab/ctab/burst math      |  |                            |  |
|  +-----------------------------+  +----------------------------+  |
+-------------------------------------------------------------------+
                                   |
                                   v
                   [ Linux Kernel: sch_htb + fq_codel ]
```

## 7. Error Handling and Edge Cases

| Scenario | `qos-pool` Behavior |
| :--- | :--- |
| `qos.is_unlimited()` (`None`, `None`) | Returns `Ok(QosToken { class_id: None })` without touching the registry or `nlink-tc`. `token.class_id()` returns `0`. |
| Target interface does not exist yet or is `DOWN` during `allocate` | Registers the bucket in memory, allocates a `ClassId`, and returns `Ok(QosToken)`. Kernel classes are created only on currently `UP` interfaces; remaining interfaces are provisioned automatically upon receiving `TcEvent::LinkUpdated(is_up=true)`. |
| `upload_kbps.is_some()`, but `default_wans` is empty (or `Some(&[])` is passed) | Creates the download class on `lan_iface` and skips upload classes. If WAN interfaces are later added via `set_default_wans`, upload classes are provisioned automatically. |
| `TcMonitor` event socket buffer overrun (`TcError::Overrun` / `ENOBUFS`) | The background worker logs a warning and triggers an immediate full reconciliation of all interfaces in `InterfaceTable` via `TcSocket`. |
| Exhaustion of all 16,383 `ClassId` slots under active load | Evicts all `idle` (`refcount == 0`) buckets first; if no free slots remain, returns `Err(PoolError::Exhausted)`. |

