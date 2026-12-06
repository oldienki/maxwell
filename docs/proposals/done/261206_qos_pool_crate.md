# Architecture Proposal: `qos-pool` Crate
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Antigravity (agent session)
- **Created:** 2026-12-06
- **Status:** implemented
- **Implemented:** 2026-12-06

## 1. Summary

This proposal introduces the `qos-pool` workspace crate (`crates/qos-pool`) and extends `nlink-tc` (`crates/nlink-tc`) to manage Linux HTB traffic-control class pools. `qos-pool` maps `Qos` bandwidth limits to configurable `ClassId` slots within `min_class..=max_class` (`1..=65534`), deduplicates identical rules, tracks active flows via RAII `QosToken` handles, defers kernel class deletion through an `idle_grace` period, and repairs missing root qdiscs or classes after OpenWrt interface flaps.

## 2. Motivation

`nlink-tc` exposes raw async `NETLINK_ROUTE` operations (`TcSocket` and `TcMonitor`) in [socket.rs](crates/nlink-tc/src/socket.rs), but no crate coordinates class allocation, reference counting, or interface recovery. Without `qos-pool`, callers face four architectural gaps documented in [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [QOS_POOL_ARCHITECTURE.md](docs/QOS_POOL_ARCHITECTURE.md):

- **Class lifecycle management:** Callers cannot share one HTB class across flows with identical bandwidth limits or track when flows finish.
- **Kernel lock contention:** Deleting an HTB class immediately on every closed connection creates `rtnl_lock` thrashing under bursty traffic.
- **`LinkInfo` omits interface MTU:** `parse_link_msg` in [socket.rs](crates/nlink-tc/src/socket.rs#L604) parses only interface name and flags, yet [`HtbClassSpec`](crates/nlink-tc/src/htb.rs#L65-L74) requires an accurate `mtu` for `calc_cell_log` and `min_burst` calculations.
- **Fixed 14-bit class limit:** [`compute_htb_class`](crates/nlink-tc/src/htb.rs#L120-L122) and [`dump_htb_classes`](crates/nlink-tc/src/socket.rs#L504) restrict `class_id` to `1..=0x3FFF` (`16383`) and start from `1`, preventing callers from isolating a custom `min_class..=max_class` sub-range or using full 16-bit non-default HTB minors (`1..=0xFFFE`).

## 3. Current Architecture

The workspace defines three library crates in [Cargo.toml](Cargo.toml): `maxwell-core`, `wildcard-dns`, and `nlink-tc`. Only `nlink-tc` contains domain and kernel I/O logic: `TcSocket` executes serialized `NETLINK_ROUTE` requests, and `TcMonitor` streams multicast `TcEvent` values.

```mermaid
flowchart TD
    WS[Workspace Cargo.toml] --> CORE[maxwell-core stub]
    WS --> DNS[wildcard-dns stub]
    WS --> NL[nlink-tc]
    NL --> SOCK[TcSocket: 1..0x3FFF, LinkInfo without mtu]
    NL --> MON[TcMonitor: RTMGRP_LINK and RTMGRP_TC]
    SOCK --> KERN[Linux Kernel sch_htb + fq_codel]
    MON --> KERN
```

## 4. Proposed Changes

### Structural Changes

1. Add `"crates/qos-pool"` to `[workspace].members` in [Cargo.toml](Cargo.toml).
2. Add `qos-pool` and `tracing` (`"0.1"`) to `[workspace.dependencies]` in [Cargo.toml](Cargo.toml).
3. Create `crates/qos-pool` with six focused modules plus integration harness:
   - `crates/qos-pool/Cargo.toml`: depends on `nlink-tc`, `tokio`, `thiserror`, and `tracing`.
   - `crates/qos-pool/run-tests.sh`: mirrors [crates/nlink-tc/run-tests.sh](crates/nlink-tc/run-tests.sh) with `-u`, `-i`, `-a`, and `-s` flags.
   - `crates/qos-pool/src/lib.rs`: exports public types and hides internal modules.
   - `crates/qos-pool/src/types.rs`: defines `Qos`, `WanId`, `ClientKey`, `ClassId`, `PoolConfig`, and `PoolMetrics`.
   - `crates/qos-pool/src/error.rs`: defines `PoolError`.
   - `crates/qos-pool/src/allocator.rs`: defines `BucketKey`, `WanScope`, `SlotEntry`, and the bounded FIFO `ClassAllocator`.
   - `crates/qos-pool/src/iface.rs`: defines `InterfaceTable` and `TrackedIface`.
   - `crates/qos-pool/src/pool.rs`: defines `QosPool`, `QosPoolInner`, and `QosToken`.
   - `crates/qos-pool/src/worker.rs`: runs the `TcMonitor` event loop, GC tick, and reconciliation tick.

### Data and Type Changes

1. **Extend `nlink-tc` ([netlink.rs](crates/nlink-tc/src/netlink.rs), [socket.rs](crates/nlink-tc/src/socket.rs), [htb.rs](crates/nlink-tc/src/htb.rs), [error.rs](crates/nlink-tc/src/error.rs)):**
   - Add `pub const IFLA_MTU: u16 = 4;` in [netlink.rs](crates/nlink-tc/src/netlink.rs).
   - Add `pub mtu: u32` to [`LinkInfo`](crates/nlink-tc/src/socket.rs#L17-L22) and parse `IFLA_MTU` via `read_pod::<u32>` in `parse_link_msg`, defaulting to `1500` when absent.
   - Widen the valid `class_id` range from `1..=0x3FFF` to `1..=0xFFFE` (`1..=65534`) in [`TcError::InvalidClassId`](crates/nlink-tc/src/error.rs#L22-L23), [`compute_htb_class`](crates/nlink-tc/src/htb.rs#L120-L122), and [`dump_htb_classes`](crates/nlink-tc/src/socket.rs#L504).
2. **Define `qos-pool` public API (`crates/qos-pool/src/types.rs`, `error.rs`):**
   - `ClassId(NonZeroU16)`: sets `ClassId::MAX = 0xFFFE` (`65534`) and `ClassId::DEFAULT_MINOR = 0xFFFF` (`65535`).
   - `PoolConfig`: includes `lan_iface: String`, `default_wans: Vec<WanId>`, `min_class: u16`, `max_class: u16`, `gc_interval: Duration`, `idle_grace: Duration`, and `reconcile_interval: Duration`.
   - `QosPool::start(cfg)` validates `1 <= cfg.min_class`, `cfg.min_class <= cfg.max_class`, and `cfg.max_class <= ClassId::MAX`, returning `Err(PoolError::InvalidConfig)` on violation.
   - `QosPool::allocate` rejects `Some(0)` in `download_kbps` or `upload_kbps` with `Err(PoolError::InvalidRate)`, and maps `Some(kbps)` to `HtbClassSpec { class_id, rate_kbps: kbps, ceil_kbps: kbps, mtu }`.
   - `PoolError`: defines `InvalidConfig(&'static str)`, `InvalidRate`, `Exhausted`, `Netlink(#[from] TcError)`, and `Shutdown`.
   - `PoolMetrics`: snapshots `active_classes`, `idle_classes`, `allocated_total`, `evictions`, `reconcile_runs`, `reconcile_repairs`, and `overruns`.

### Concurrency and State Changes

1. **Synchronous registry lock:** `QosPoolInner` stores `ClassAllocator`, `BucketKey` lookup map, and `InterfaceTable` inside `std::sync::Mutex<PoolState>`. Callers never hold this mutex across `.await`.
2. **Non-blocking `QosToken::drop`:** `Drop` for `QosToken` locks `PoolState` synchronously, decrements `refcount`, sets `idle_since = Some(Instant::now())` when `refcount == 0`, and emits zero syscalls.
3. **FIFO `ClassId` reuse:** `ClassAllocator` seeds `free_list: VecDeque<ClassId>` with `min_class..=max_class`. Allocations call `pop_front()`, and GC reclamation calls `push_back()` to maximize cooldown time against stale `conntrack` marks.
4. **Provisioning and error recovery:**
   - When `allocate` creates a new bucket, it releases `PoolState` before calling `TcSocket::upsert_htb_class` on `UP` target interfaces.
   - If `upsert_htb_class` returns `TcError::is_not_found()` (`ENODEV` or `ENOENT`), `allocate` treats the failure as transient, marks the interface down in `PoolState`, and returns `Ok(QosToken)` so reconciliation restores the class when the interface returns.
   - If `upsert_htb_class` returns any other `TcError`, `allocate` rolls back the newly allocated slot (only if `refcount == 1` and no concurrent caller reused it) and returns `Err(PoolError::Netlink(err))`.
5. **Emergency idle eviction:** When `free_list` is empty during `allocate`, the pool removes the oldest `refcount == 0` slot regardless of `idle_grace`, batches kernel deletion on `UP` interfaces where that class exists, and reuses the `ClassId`. If zero slots have `refcount == 0`, `allocate` returns `Err(PoolError::Exhausted)`.
6. **Background worker (`worker.rs`):** A single spawned Tokio task runs `tokio::select!` over `shutdown_notify.notified()`, `tc_monitor.next_event()`, `gc_interval`, and `reconcile_interval`.

### Integration Changes

1. **Scoped reconciliation (`reconcile_interface`):**
   - Queries `TcSocket::has_htb_root(ifindex)` and calls `ensure_htb_root(ifindex, ClassId::DEFAULT_MINOR)` when absent.
   - Collects every bucket in `PoolState` (active or in `idle_grace`) targeting that interface (`lan_iface` when `download_kbps.is_some()`, or matching WAN name when `upload_kbps.is_some()`), and calls `upsert_htb_class`.
   - Calls `dump_htb_classes(ifindex)` and deletes only `class_id` values inside `min_class..=max_class` that do not belong on that specific interface. Static classes outside `min_class..=max_class` remain untouched.
2. **Overrun and error telemetry:** On `TcError::Overrun` (`ENOBUFS`), the worker increments `PoolMetrics::overruns`, emits `tracing::warn!`, and reconciles every tracked interface.
3. **Graceful shutdown:** `QosPool::shutdown(&self)` notifies the worker loop, awaits the `JoinHandle`, and leaves kernel HTB qdiscs and classes intact.

```mermaid
flowchart TD
    APP[External Caller] -->|allocate / drop| POOL[QosPoolInner]
    POOL -->|std::sync::Mutex| STATE[PoolState: BucketMap, FIFO min_class..max_class, InterfaceTable]
    POOL -->|async TcSocket| SOCK[nlink-tc TcSocket]
    WRK[Background Worker] -->|select! events + timers| MON[nlink-tc TcMonitor]
    WRK -->|reconcile / GC batch| SOCK
    SOCK --> KERN[Linux Kernel sch_htb + fq_codel]
    MON -->|LinkUpdated / QdiscDeleted / Overrun| KERN
```

## 5. Trade-offs

### Benefits
- **Zero-blocking packet hot path:** `QosToken::drop` runs synchronously in memory without `rtnl_lock` contention or async overhead.
- **Coexistence with static `tc` rules:** Configurable `min_class..=max_class` bounds and scoped orphan cleanup preserve manual or system HTB classes outside the pool range.
- **Accurate HTB math on dynamic links:** Parsing `IFLA_MTU` into `LinkInfo` supplies real interface MTUs (PPPoE `1492`, WireGuard `1420`, jumbo `9000`) to `HtbClassSpec`.
- **Zero-downtime restarts:** Leaving HTB classes intact during `shutdown()` keeps traffic shaped until the next daemon instance starts and reconciles.

### Costs and Risks
- **Minor breaking change in `nlink-tc`:** Adding `pub mtu: u32` to `LinkInfo` breaks positional struct literal construction outside `nlink-tc` (none currently exists in the workspace).
- **Narrow range exhaustion:** Configuring a tight `min_class..=max_class` range reduces available slots and triggers `PoolError::Exhausted` earlier under high unique-client load.
- **Lock ordering discipline:** Holding `std::sync::Mutex` across `.await` fails compilation on `Send` futures or risks deadlocks; keeping lock guards strictly inside synchronous helper blocks mitigates this risk.

### Alternatives Considered
- **Keep `LinkInfo` unchanged and hardcode MTU `1500`:** Rejected because non-1500 MTUs skew `calc_cell_log` and `min_burst` in `nlink-tc`, degrading HTB accuracy on PPPoE and WireGuard links.
- **Use `tokio::sync::Mutex` for `PoolState`:** Rejected because `QosToken::drop` runs synchronously and cannot `.await`.
- **Delete all managed HTB classes on `shutdown()`:** Rejected because daemon restarts or upgrades would temporarily drop active rate limits before the replacement process reconciles.

## 6. Implementation Plan

Execute this plan using the Standard change plan workflow in [WORKFLOW.md](agentic/WORKFLOW.md) (`project/PLAN_qos_pool_crate.md`, local-only). This work triggers High-Risk Categories under [WORKFLOW.md](agentic/WORKFLOW.md): concurrency and shared state (`std::sync::Mutex` + background worker) and public API changes (`nlink-tc::LinkInfo` and new `qos-pool` API).

### Phase 1: Extend `nlink-tc` MTU and Class Range
- **Goal:** Add `LinkInfo.mtu` parsed from `IFLA_MTU` and widen `nlink-tc` class ID bounds to `1..=0xFFFE`.
- **Files to touch:**
  - `crates/nlink-tc/src/netlink.rs`
  - `crates/nlink-tc/src/socket.rs`
  - `crates/nlink-tc/src/htb.rs`
  - `crates/nlink-tc/src/error.rs`
  - `crates/nlink-tc/tests/netns_htab.rs`
- **Approach:**
  1. Add `pub const IFLA_MTU: u16 = 4;` in `netlink.rs` and `pub mtu: u32` in `LinkInfo` in `socket.rs`.
  2. Update `parse_link_msg` to initialize `mtu = 1500` and overwrite it when `t == IFLA_MTU` using `read_pod::<u32>(val)`.
  3. Update `1..=0x3FFF` checks to `1..=0xFFFE` in `htb.rs` (`compute_htb_class`) and `socket.rs` (`dump_htb_classes`), and update the error string in `error.rs` (`1..=65534`).
  4. Add unit/integration assertions covering `mtu > 0` and `class_id` above `16383` (e.g., `20000`) in `netns_htab.rs`.
- **Tips and hints:** Run `./run-tests.sh nlink-tc` and `cargo clippy --all-targets --all-features -- -D warnings` before starting Phase 2. `IFLA_MTU` payload is always 4 bytes (`u32`) in host endianness over netlink.
- **References:** `crates/nlink-tc/src/socket.rs` (`parse_link_msg`, `dump_htb_classes`), `crates/nlink-tc/src/htb.rs` (`compute_htb_class`).

### Phase 2: Scaffold `qos-pool`, Types, and Bounded FIFO Allocator
- **Goal:** Create `crates/qos-pool`, wire workspace dependencies, and implement `types.rs`, `error.rs`, and `allocator.rs` with unit tests.
- **Files to touch:**
  - `Cargo.toml`
  - `crates/qos-pool/Cargo.toml`
  - `crates/qos-pool/src/lib.rs`
  - `crates/qos-pool/src/types.rs`
  - `crates/qos-pool/src/error.rs`
  - `crates/qos-pool/src/allocator.rs`
- **Approach:**
  1. Add `"crates/qos-pool"` to `[workspace].members` and `qos-pool` + `tracing = "0.1"` to `[workspace.dependencies]` in `Cargo.toml`.
  2. Implement `Qos`, `WanId` (with `From<&str>`, `From<String>`, `AsRef<str>`, `Display`), `ClientKey`, `ClassId` (`MAX = 0xFFFE`, `DEFAULT_MINOR = 0xFFFF`), `PoolConfig` (`min_class`, `max_class`), `PoolMetrics`, and `PoolError`.
  3. Implement `ClassAllocator` with `VecDeque<ClassId>` seeded from `min_class..=max_class`, `Vec<Option<SlotEntry>>` indexed by `(id.get() - min_class) as usize`, `HashMap<BucketKey<K>, ClassId>`, and normalized `WanScope::Explicit(Box<[WanId]>)` (sorted and deduplicated).
  4. Support emergency eviction by tracking an idle queue or scanning `idle_since` to evict the oldest `refcount == 0` slot first.
- **Tips and hints:** Validate `1 <= min_class <= max_class <= ClassId::MAX` and strictly positive `gc_interval` / `idle_grace` / `reconcile_interval` in `PoolConfig::validate()`. Derive `Clone` on `PoolMetrics` using plain integer fields returned as a snapshot from atomic counters.
- **References:** `docs/QOS_POOL_ARCHITECTURE.md` (§3, §4.1–§4.3), `agentic/rust/RUST_ARCHITECT.md` (§1, §3, §7).

### Phase 3: Implement `InterfaceTable`, `QosPool`, and `QosToken`
- **Goal:** Implement synchronous state transitions, RAII `QosToken` reference counting, dynamic `WanId` registration, and async `TcSocket` provisioning.
- **Files to touch:**
  - `crates/qos-pool/src/iface.rs`
  - `crates/qos-pool/src/pool.rs`
  - `crates/qos-pool/src/lib.rs`
- **Approach:**
  1. Implement `InterfaceTable` holding `lan_iface`, `default_wans`, and `HashMap<String, TrackedIface>` with helper methods returning target `(ifindex, mtu)` pairs for any `(Qos, WanScope)`.
  2. In `QosPool::start(cfg)`, connect `TcSocket` and `TcMonitor`, probe initial interfaces via `get_link_by_name`, call `ensure_htb_root` on `UP` interfaces, and spawn the worker.
  3. In `QosPool::allocate`, acquire `std::sync::Mutex` to normalize `wans`, register any unseen explicit WAN names, check `BucketKey`, and increment `refcount` or pop/evict a `ClassId`. Drop the mutex guard before awaiting `get_link_by_name` / `upsert_htb_class`.
  4. In `QosPool::set_default_wans`, update `default_wans`, probe new WAN interfaces, and reconcile affected interfaces so `WanScope::Default` buckets receive classes on new WANs.
  5. Implement `QosToken::drop` to decrement `refcount` and stamp `idle_since` synchronously.
- **Tips and hints:** Guard concurrent allocations of the same new `BucketKey` either by keeping the slot's `BucketKey` visible immediately with `refcount = 1` (so concurrent callers reuse the same `ClassId` and also call idempotent `upsert_htb_class`) and rolling back only if `refcount` is still `1` on hard netlink error. Never call `.await` while holding `std::sync::MutexGuard`.
- **References:** `docs/QOS_POOL_ARCHITECTURE.md` (§3.2–§3.3, §5.1, §7), `crates/nlink-tc/src/socket.rs`.

### Phase 4: Implement Background Worker, Self-Healing, and Test Harness
- **Goal:** Implement `worker.rs` (`TcMonitor` + GC + reconciliation) and add `crates/qos-pool/run-tests.sh` with rootless netns integration tests.
- **Files to touch:**
  - `crates/qos-pool/src/worker.rs`
  - `crates/qos-pool/run-tests.sh`
  - `crates/qos-pool/tests/netns_pool.rs`
- **Approach:**
  1. In `worker.rs`, drive a `tokio::select!` loop handling `shutdown` notification, `monitor.next_event()`, `gc_interval` ticks, and `reconcile_interval` ticks.
  2. Implement `reconcile_interface(ifindex)`: check `has_htb_root` / `ensure_htb_root`, upsert all active and idle-grace buckets targeting that interface, dump kernel classes via `dump_htb_classes`, and batch-delete orphans strictly inside `min_class..=max_class`.
  3. On `TcError::Overrun`, log `tracing::warn!`, increment `metrics.overruns`, and trigger full reconciliation across all tracked interfaces.
  4. Implement `crates/qos-pool/run-tests.sh` supporting `-u`, `-i`, `-a`, and `-s` (no `--all`), matching [crates/nlink-tc/run-tests.sh](crates/nlink-tc/run-tests.sh).
  5. Write `crates/qos-pool/tests/netns_pool.rs` verifying allocation, deduplication, `QosToken::drop` + GC batch deletion, emergency eviction, `min_class..=max_class` static class preservation, link down/up recovery, and external `tc qdisc del` self-healing.
- **Tips and hints:** Use `tokio::select! { biased; ... }` checking `shutdown` first so `shutdown()` exits promptly even under continuous netlink traffic. In netns tests, create dummy interfaces (`dummy-lan`, `dummy-wan0`, `dummy-wan1`) using an RAII `Drop` guard like [netns_htab.rs](crates/nlink-tc/tests/netns_htab.rs#L6-L30).
- **References:** `crates/nlink-tc/run-tests.sh`, `crates/nlink-tc/tests/netns_htab.rs`, `docs/QOS_POOL_ARCHITECTURE.md` (§5.2–§5.3).

## 7. Implementation Guidance

### Approach Rationale
- **`std::sync::Mutex` for `PoolState`:** Rust's `Drop` trait executes synchronously without async context, so `QosToken::drop` must acquire a non-blocking synchronous mutex to update `refcount` and `idle_since`.
- **Extending `LinkInfo` with `mtu`:** Hardcoding `1500` corrupts HTB `rtab`/`ctab` cell sizes and minimum burst sizes on PPPoE (`1492`), WireGuard (`1420`), and jumbo frames; reading `IFLA_MTU` inside existing netlink link messages costs zero extra syscalls.
- **Bounded `min_class..=max_class` range:** Decoupling `nlink-tc` (`1..=0xFFFE`) from `qos-pool`'s configured sub-range lets callers match any `ct mark` bit budget and keep static HTB classes outside the pool untouched by orphan cleanup.
- **New `ClassId` per rate change:** Issuing a fresh `ClassId` on `Qos` change prevents `tc class change` races against existing flows while old `QosToken`s drain cleanly.

### Prerequisites
- Read [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [QOS_POOL_ARCHITECTURE.md](docs/QOS_POOL_ARCHITECTURE.md) before editing code.
- Understand Linux HTB handles (`1:<minor>`, `TC_H_ROOT = 0xFFFF_FFFF`, `default 0xFFFF`) and why `ensure_htb_root` checks `has_htb_root` before calling `RTM_NEWQDISC` (kernel `sch_htb` lacks `.change()`).
- Understand Tokio cancellation safety and `std::sync::Mutex` `!Send` rules across `.await` points.

### Tips and Hints
- Run workspace verification after every phase:
  - `cargo fmt --all -- --check`
  - `cargo clippy --all-targets --all-features -- -D warnings`
  - `./run-tests.sh`
- Inside `run-tests.sh` integration tests, run test binaries with `--test-threads=1` inside `unshare -Urn` because netns dummy interfaces and `TcMonitor` events share one network namespace per binary run.
- Always pre-clean `ip link del` with suppressed stderr or clean dummy names, and always check `Command::status().success()` when configuring test interfaces.

### Reference Material
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Current workspace components, `nlink-tc` invariants, and known debt.
- [docs/QOS_POOL_ARCHITECTURE.md](docs/QOS_POOL_ARCHITECTURE.md): Target domain model, algorithms, and edge-case matrix for `qos-pool`.
- [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs): Existing `TcSocket`, `TcMonitor`, `LinkInfo`, and `parse_link_msg` implementation.
- [crates/nlink-tc/src/htb.rs](crates/nlink-tc/src/htb.rs): `HtbClassSpec` validation and HTB rate table calculations.
- [crates/nlink-tc/run-tests.sh](crates/nlink-tc/run-tests.sh): Reference netns + `virtme-ng` crate test runner script.
- [agentic/rust/RUST_ARCHITECT.md](agentic/rust/RUST_ARCHITECT.md): Rust architectural rules for state, async, errors, and testing.

## 8. Testing Strategy

`docs/TESTING_NOTES.md` does not exist in the repository. Testing builds directly on the existing rootless `unshare -Urn` and `virtme-ng` (`--safe`) harness in [run-tests.sh](run-tests.sh) and [crates/nlink-tc/run-tests.sh](crates/nlink-tc/run-tests.sh).

- **Unit tests (`cargo test -p qos-pool --lib` / `./run-tests.sh -u qos-pool`):**
  - `PoolConfig` range validation (`min_class == 0`, `min_class > max_class`, `max_class > 0xFFFE`).
  - `Qos::is_unlimited()` and `Some(0)` rejection (`PoolError::InvalidRate`).
  - `WanScope::Explicit` sorting and deduplication (`["eth1", "eth0", "eth1"]` matches `["eth0", "eth1"]`).
  - FIFO `ClassAllocator` cooldown order (`pop_front` on alloc, `push_back` on GC), `refcount` transitions, `idle_grace` expiration, and emergency eviction of the oldest `refcount == 0` slot before returning `PoolError::Exhausted`.
- **Integration tests (`./crates/qos-pool/run-tests.sh -i`):**
  - Full lifecycle on dummy interfaces (`dummy-lan`, `dummy-wan0`, `dummy-wan1`): `start`, `allocate` shared (`client: None`) and per-client (`client: Some(ip)`), kernel verification via `TcSocket::dump_htb_classes`, token `Drop`, and GC batch cleanup after `idle_grace`.
  - Dynamic `set_default_wans` failover provisioning missing classes onto new WAN interfaces and cleaning removed WAN orphans.
  - Scoped orphan cleanup verifying static HTB classes outside `min_class..=max_class` survive `reconcile_interface` while orphans inside `min_class..=max_class` are removed.
  - Self-healing tests: external `tc qdisc del` root reset and `ip link set down/up` recreation restore root `htb 1:` and all active classes.
  - Updated `nlink-tc` netns tests verifying `LinkInfo.mtu` and `class_id > 16383`.
- **End-to-end verification:**
  - `./run-tests.sh` runs unit and integration tests across `maxwell-core`, `wildcard-dns`, `nlink-tc`, and `qos-pool`.
  - `./run-tests.sh --all` executes both `crates/nlink-tc/run-tests.sh` and `crates/qos-pool/run-tests.sh`.
- **Invariant checks:**
  - `1 <= min_class <= class_id <= max_class <= 0xFFFE` holds for every allocated `ClassId`.
  - `QosToken::drop` performs zero netlink syscalls and never blocks on I/O.
  - `reconcile_interface` never deletes HTB classes outside `min_class..=max_class`.
  - `PoolState` mutex is never held across `.await`.
- **Migration or rollback tests:** Not applicable (no persisted database or schema; `nlink-tc::LinkInfo` compilation across workspace is verified by `cargo clippy --all-targets --all-features -- -D warnings`).

Transfer these tests and invariant checks into Acceptance Criteria in `project/PLAN_qos_pool_crate.md` (local-only file).

## 9. Open Questions

- *(non-blocking)* Should `WanId` implement `Borrow<str>` and `Ord` conveniences in addition to `From<&str>` and `From<String>` for ergonomic caller lookups?
- *(non-blocking)* Should `PoolConfig` expose `Default` with conventional OpenWrt values (`lan_iface = "br-lan"`, `min_class = 1`, `max_class = 0x3FFF`, `gc_interval = 2s`, `idle_grace = 20s`, `reconcile_interval = 30s`), or require explicit struct construction?
