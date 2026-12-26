# Architecture Proposal: Async `nlink-nft` via `spawn_blocking` and Detached `NftBatch`
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Antigravity (agent session)
- **Created:** 2026-12-25
- **Status:** implemented
- **Implemented:** 2026-12-25

## 1. Summary

This proposal converts `nlink-nft` into a Tokio-async crate with a detached, owned `NftBatch` builder and a `Send + Sync` `NftSocket`. `NftSocket::commit` serializes access with `tokio::sync::Mutex` and executes blocking `NETLINK_NETFILTER` `send` and `recv` calls on Tokio's blocking thread pool via `tokio::task::spawn_blocking`. This design prevents synchronous kernel `nf_tables_commit` work from stalling Tokio reactor threads and guarantees cancellation safety through `OwnedMutexGuard`. In parallel, `nlink-core` makes `tokio` a required dependency, removes its `tokio` feature flag, retains both `NetlinkSocket` and `AsyncNetlinkSocket`, and adds sequence-patching helpers.

## 2. Motivation

`nlink-nft` is the only synchronous Netlink crate in the workspace. Its current API creates three concrete problems for an asynchronous daemon like Maxwell:

- **Blocking Tokio worker threads:** In Linux, `sendto()` on `NETLINK_NETFILTER` executes `nfnetlink_rcv_batch` and `nf_tables_commit` synchronously inside the kernel, even on a `SOCK_NONBLOCK` descriptor. Under `commit_mutex` contention or `synchronize_rcu()`, a single batch commit can block the calling OS thread for several milliseconds. Calling `NftSocket` directly or wrapping `NETLINK_NETFILTER` in `AsyncFd::try_io` stalls the Tokio reactor thread that runs DNS, QoS, and DPI tasks.
- **Exclusive socket borrowing during batch construction:** [NftSocket::batch](crates/nlink-nft/src/lib.rs#L254) takes `&mut self` and returns `NftBatch<'a>`. Callers cannot share one `NftSocket` across concurrent Tokio tasks without an external mutex, and holding that mutex while assembling rules serializes CPU work unnecessarily.
- **Unused conditional compilation in `nlink-core`:** [crates/nlink-core/Cargo.toml](crates/nlink-core/Cargo.toml) gates `AsyncNetlinkSocket` behind an optional `tokio` feature solely because `nlink-nft` previously avoided `tokio`. Every Netlink crate in the workspace (`nlink-tc`, `nlink-nft`, `qos-pool`) now targets Tokio. Maintaining a two-branch feature matrix adds test overhead without an in-workspace consumer.

## 3. Current Architecture

The workspace manifest [Cargo.toml](Cargo.toml) defines six crates on Rust edition 2024: `maxwell-core`, `wildcard-dns`, `nlink-core`, `nlink-tc`, `nlink-nft`, and `qos-pool`.

- `nlink-core` ([crates/nlink-core/Cargo.toml](crates/nlink-core/Cargo.toml)) declares `tokio` as an optional dependency under `[features] tokio = ["dep:tokio"]`. [crates/nlink-core/src/socket.rs](crates/nlink-core/src/socket.rs) provides a synchronous `NetlinkSocket` and a feature-gated `AsyncNetlinkSocket`.
- `nlink-tc` ([crates/nlink-tc/Cargo.toml](crates/nlink-tc/Cargo.toml)) enables `nlink-core` with `features = ["tokio"]`. [TcSocket](crates/nlink-tc/src/socket.rs#L65-L70) is `Send + Sync` and guards request/response exchanges with `tokio::sync::Mutex<()>`.
- `nlink-nft` ([crates/nlink-nft/Cargo.toml](crates/nlink-nft/Cargo.toml)) depends on `nlink-core` with default features (no `tokio`). [NftSocket](crates/nlink-nft/src/socket.rs#L33-L35) wraps `NetlinkSocket` directly. [NftBatch](crates/nlink-nft/src/lib.rs#L277-L283) borrows `&'a mut NftSocket` to call `self.sock.next_seq()` during message construction and calls `sock.send_and_recv_acks()` synchronously in [NftBatch::commit](crates/nlink-nft/src/lib.rs#L742-L749).

```mermaid
flowchart TD
    CORE["nlink-core (feature tokio optional)"]
    CORE --> SYNC_SOCK["NetlinkSocket (blocking)"]
    CORE -. "cfg(feature = tokio)" .-> ASYNC_SOCK["AsyncNetlinkSocket (AsyncFd)"]

    NFT["nlink-nft (sync)"] --> NFT_SOCK["NftSocket (&mut self)"]
    NFT_SOCK --> SYNC_SOCK
    NFT_BATCH["NftBatch<'a> (borrows &mut NftSocket)"] --> NFT_SOCK

    TC["nlink-tc (async)"] --> TC_SOCK["TcSocket / TcMonitor"]
    TC_SOCK --> ASYNC_SOCK
```

## 4. Proposed Changes

This proposal shifts `nlink-nft` to an async-only public API backed by `tokio::task::spawn_blocking`, decouples `NftBatch` from `NftSocket`, and removes the optional `tokio` feature flag from `nlink-core`.

### Structural Changes

1. **`crates/nlink-core`:**
   - Remove `[features]` from [crates/nlink-core/Cargo.toml](crates/nlink-core/Cargo.toml) and make `tokio = { workspace = true }` a required dependency.
   - Remove all `#[cfg(feature = "tokio")]` attributes in [crates/nlink-core/src/lib.rs](crates/nlink-core/src/lib.rs) and [crates/nlink-core/src/socket.rs](crates/nlink-core/src/socket.rs).
   - Keep both `NetlinkSocket` (blocking `SOCK_RAW | SOCK_CLOEXEC`, used inside `spawn_blocking` by `nlink-nft`) and `AsyncNetlinkSocket` (non-blocking `AsyncFd`, used by `nlink-tc` and future monitors).
   - Update [crates/nlink-core/README.md](crates/nlink-core/README.md) to document both socket roles without feature flags.
2. **`crates/nlink-tc`:**
   - Update [crates/nlink-tc/Cargo.toml](crates/nlink-tc/Cargo.toml) to depend on `nlink-core = { workspace = true }` without `features = ["tokio"]`.
   - Leave all files under `crates/nlink-tc/src/` unchanged.
3. **`crates/nlink-nft`:**
   - Add `tokio = { workspace = true }` to `[dependencies]` in [crates/nlink-nft/Cargo.toml](crates/nlink-nft/Cargo.toml) and `tokio = { workspace = true, features = ["full"] }` to `[dev-dependencies]`.
   - Update package description in [crates/nlink-nft/Cargo.toml](crates/nlink-nft/Cargo.toml) and documentation in [crates/nlink-nft/README.md](crates/nlink-nft/README.md) to describe the async API.
   - Keep zero `unsafe` blocks in `crates/nlink-nft`.
4. **Documentation:**
   - Update [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) to remove `--no-default-features` from the `nlink-core` inventory row.

### Data and Type Changes

1. **`nlink_core::NlMsgBuilder` ([crates/nlink-core/src/msg.rs](crates/nlink-core/src/msg.rs)):**
   - Add `pub fn set_seq(&mut self, start: usize, seq: u32)` next to `set_flags`.
   - Write `seq.to_ne_bytes()` into `self.buf[start + 8..start + 12]` (`nlmsghdr.nlmsg_seq` offset).
2. **`nlink_core::NetlinkSocket` ([crates/nlink-core/src/socket.rs](crates/nlink-core/src/socket.rs)):**
   - Add `pub fn alloc_seq_range(&mut self, count: u32) -> u32`.
   - Return the current `self.seq` and advance `self.seq = self.seq.wrapping_add(count)`.
3. **`nlink_nft::nlmsg::MsgBuilder` ([crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs)):**
   - Expose `pub(crate) fn set_seq(&mut self, start: usize, seq: u32)` delegating to `NlMsgBuilder::set_seq`.
4. **`nlink_nft::NftBatch` ([crates/nlink-nft/src/lib.rs](crates/nlink-nft/src/lib.rs)):**
   - Remove the `'a` lifetime and the `sock: &'a mut NftSocket` field.
   - Add `pub fn new() -> Self` and `impl Default for NftBatch`.
   - Add `pub fn is_empty(&self) -> bool` returning `self.last_inner_msg.is_none()`.
   - Track header byte offsets in `msg_offsets: Vec<usize>` (starting with offset `0` for `NFNL_MSG_BATCH_BEGIN`) and store `last_inner_msg: Option<(usize, u32)>` as `(byte_offset, relative_index)`.
   - Pass `0` as `seq` to every `begin_nfmsg` call during batch construction.
   - Provide `pub(crate) fn seq_count(&self) -> u32` returning `(self.msg_offsets.len() + 1) as u32` (accounting for `NFNL_MSG_BATCH_END`).
   - Change `finish_bytes(mut self, base_seq: u32) -> (Vec<u8>, u32, Option<u32>)`:
     - Patch `nlmsg_seq` for each `(idx, &offset)` in `self.msg_offsets` to `base_seq.wrapping_add(idx as u32)`.
     - Set `NLM_F_ACK` on `last_inner_msg` and compute `ack_seq = base_seq.wrapping_add(rel_idx)`.
     - Append `NFNL_MSG_BATCH_END` with `base_seq.wrapping_add(self.msg_offsets.len() as u32)`.
     - Return `(bytes, base_seq, ack_seq)`.
   - Remove `NftBatch::commit` and `NftSocket::batch`.
5. **`nlink_nft::NftSocket` ([crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs)):**
   - Wrap `NetlinkSocket` in `Arc<tokio::sync::Mutex<NetlinkSocket>>`.
   - Keep `pub fn open() -> Result<Self, NftError>`.
   - Add `pub async fn commit(&self, batch: NftBatch) -> Result<(), NftError>`.
   - Map `tokio::task::JoinError` into `NftError::Io(io::Error::other(err))`.

### Concurrency and State Changes

- **`Send + Sync` socket sharing:** `NftSocket` is `Send + Sync` and exposes `commit(&self, batch: NftBatch)` by shared reference. Multiple Tokio tasks share one `Arc<NftSocket>` and construct `NftBatch` values concurrently without locking.
- **Zero-cost empty commit:** `NftSocket::commit` checks `batch.is_empty()` before locking. An empty batch returns `Ok(())` without acquiring the mutex or calling `spawn_blocking`.
- **Non-blocking reactor, blocking pool I/O:** For a non-empty batch, `NftSocket::commit` awaits `self.sock.clone().lock_owned().await` asynchronously on the Tokio reactor. Once it owns `OwnedMutexGuard<NetlinkSocket>`, it moves the guard and `batch` into `tokio::task::spawn_blocking`, allocates `base_seq`, finalizes the buffer, sends the datagram, and loops on blocking `recv()` until the matching `NLMSG_ERROR` ACK or `NLMSG_DONE` arrives.
- **Structural cancellation safety:** If the caller drops the `commit` future (for example inside `tokio::time::timeout` or `tokio::select!`), the `spawn_blocking` closure retains ownership of `OwnedMutexGuard<NetlinkSocket>` until `send_and_recv_acks` finishes draining the kernel ACK. No subsequent caller can acquire the socket while an unread ACK remains in the kernel receive queue.

### Integration Changes

- **Kernel boundary:** `NETLINK_NETFILTER` wire encoding, `NETLINK_EXT_ACK`, `NETLINK_CAP_ACK`, and `NFNL_MSG_BATCH_BEGIN`/`END` semantics stay identical.
- **No `NftMonitor` in this proposal:** Multicast `NFNLGRP_NFTABLES` monitoring stays out of scope and belongs to a future proposal.

```mermaid
sequenceDiagram
    participant Task as Tokio Task (Worker Thread)
    participant Sock as NftSocket (Arc<Mutex<NetlinkSocket>>)
    participant Pool as Tokio Blocking Pool
    participant Kernel as Linux nf_tables

    Task->>Task: NftBatch::new() + add_table / add_rule (no lock)
    Task->>Sock: commit(batch).await
    Sock->>Sock: sock.clone().lock_owned().await
    Sock->>Pool: spawn_blocking(move || ...)
    Pool->>Pool: base_seq = guard.alloc_seq_range(count)
    Pool->>Pool: batch.finish_bytes(base_seq)
    Pool->>Kernel: blocking send(batch_bytes)
    Kernel-->>Pool: nf_tables_commit + NLMSG_ERROR ACK
    Pool->>Kernel: blocking recv() until ack_seq
    Pool-->>Sock: drop OwnedMutexGuard + return Result
    Sock-->>Task: Ok(()) or Err(NftError)
```

## 5. Trade-offs

### Benefits
- **Reactor responsiveness:** Synchronous kernel `nf_tables_commit` and `synchronize_rcu()` waits execute on Tokio's blocking thread pool and never stall reactor worker threads.
- **Cancellation safety:** Moving `OwnedMutexGuard<NetlinkSocket>` into `spawn_blocking` guarantees the socket drains every kernel ACK before the next caller acquires it.
- **Parallel batch assembly:** Detached `NftBatch` instances build Netlink payloads concurrently without holding the socket mutex.
- **Simpler `nlink-core`:** Removing `#[cfg(feature = "tokio")]` eliminates conditional compilation branches and duplicate feature-matrix testing.
- **Offline unit testing:** Unit tests construct `NftBatch::new()` and call `finish_bytes(1)` without opening a kernel socket or starting a Tokio runtime.

### Costs and Risks
- **Breaking public API change:** Both `nlink-core` (feature removal) and `nlink-nft` (`NftBatch::new()` + `sock.commit(batch).await`) break prior callers. *Mitigation:* Backward compatibility is not required; bump the workspace version before publishing to crates.io.
- **`spawn_blocking` dispatch latency:** Each non-empty `commit` incurs ~1–2 µs of thread-pool scheduling overhead. *Mitigation:* This cost is negligible compared to `nf_tables_commit` kernel latency (tens of microseconds to milliseconds).
- **Cancelled commits still complete in kernel:** Dropping `commit().await` does not abort an in-flight kernel batch. *Mitigation:* Document this behavior explicitly on `NftSocket::commit`; atomic batch rollback only happens on kernel validation errors.
- **No runtime-free mode:** `nlink-core` and `nlink-nft` require `tokio`. *Mitigation:* All workspace consumers already depend on `tokio`.

### Alternatives Considered
- **Wrap `NETLINK_NETFILTER` in `AsyncNetlinkSocket` (`AsyncFd`):** Rejected because `libc::send()` on `NETLINK_NETFILTER` runs `nf_tables_commit` synchronously inside the kernel even with `SOCK_NONBLOCK`, stalling the Tokio worker thread. In addition, dropping `commit().await` between `send().await` and `recv().await` would leave unread ACKs in the socket receive queue.
- **Dedicated OS actor thread with `mpsc` + `oneshot` channels:** Rejected because a dedicated thread holds an OS thread stack while idle on memory-constrained OpenWrt routers and adds shutdown lifecycle code. Tokio's `spawn_blocking` reuses the shared blocking pool and scales down to zero idle threads.
- **Keep sync API behind `default = ["tokio"]`:** Rejected because no consumer in the workspace needs a synchronous `nlink-nft` API, and maintaining two socket wrappers doubles API surface and test combinations.

## 6. Implementation Plan

Execute this proposal through the Planning and Execution Workflow in [agentic/WORKFLOW.md](agentic/WORKFLOW.md). Because this change modifies public APIs and concurrency primitives, it triggers High-Risk Categories (`public_api`, `concurrency`) and requires the Standard plan tier in `project/PLAN_async_nlink_nft.md`.

### Phase 1: Simplify `nlink-core` and add sequence helpers
- **Goal:** Make `tokio` unconditional in `nlink-core`, add `NlMsgBuilder::set_seq` and `NetlinkSocket::alloc_seq_range`, and update `nlink-tc/Cargo.toml`.
- **Files to touch:**
  - [crates/nlink-core/Cargo.toml](crates/nlink-core/Cargo.toml)
  - [crates/nlink-core/src/lib.rs](crates/nlink-core/src/lib.rs)
  - [crates/nlink-core/src/msg.rs](crates/nlink-core/src/msg.rs)
  - [crates/nlink-core/src/socket.rs](crates/nlink-core/src/socket.rs)
  - [crates/nlink-core/README.md](crates/nlink-core/README.md)
  - [crates/nlink-tc/Cargo.toml](crates/nlink-tc/Cargo.toml)
- **Approach:**
  1. Remove `[features]` in `crates/nlink-core/Cargo.toml` and change `tokio = { workspace = true, optional = true }` to `tokio = { workspace = true }`.
  2. Remove all `#[cfg(feature = "tokio")]` attributes in `crates/nlink-core/src/lib.rs` and `crates/nlink-core/src/socket.rs`. Keep both `NetlinkSocket` and `AsyncNetlinkSocket` exported.
  3. Add `pub fn set_seq(&mut self, start: usize, seq: u32)` to `NlMsgBuilder` in `crates/nlink-core/src/msg.rs` writing `seq.to_ne_bytes()` at `start + 8..start + 12`. Add unit tests covering offset `0`, a second chained message, and `u32::MAX` wrap values.
  4. Add `pub fn alloc_seq_range(&mut self, count: u32) -> u32` to `NetlinkSocket` in `crates/nlink-core/src/socket.rs` using `wrapping_add`. Add unit tests covering `count = 0`, `count = 3`, and `u32::MAX` wrap-around.
  5. Change `nlink-core = { workspace = true, features = ["tokio"] }` to `nlink-core = { workspace = true }` in `crates/nlink-tc/Cargo.toml`.
  6. Update `crates/nlink-core/README.md` to explain when to use `NetlinkSocket` (blocking RPC / `spawn_blocking`) versus `AsyncNetlinkSocket` (`AsyncFd` monitors).
- **Tips and hints:**
  - Verify `cargo test -p nlink-core`, `cargo test -p nlink-tc --lib`, and `cargo clippy -p nlink-core -p nlink-tc --all-targets -- -D warnings`.
  - Do not remove `NetlinkSocket` or `nonblock: bool` in `open_netlink_socket`; `nlink-nft` requires a blocking descriptor inside `spawn_blocking`.
- **References:**
  - [crates/nlink-core/src/msg.rs](crates/nlink-core/src/msg.rs) (`NlMsgBuilder::set_flags`)
  - [crates/nlink-core/src/socket.rs](crates/nlink-core/src/socket.rs) (`NetlinkSocket`, `AsyncNetlinkSocket`)

### Phase 2: Decouple `NftBatch` and make `NftSocket` async via `spawn_blocking`
- **Goal:** Convert `NftBatch` into an owned `Send + 'static` builder and implement `NftSocket::commit(&self, batch: NftBatch).await` using `Arc<tokio::sync::Mutex<NetlinkSocket>>` and `tokio::task::spawn_blocking`.
- **Files to touch:**
  - [crates/nlink-nft/Cargo.toml](crates/nlink-nft/Cargo.toml)
  - [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs)
  - [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs)
  - [crates/nlink-nft/src/lib.rs](crates/nlink-nft/src/lib.rs)
- **Approach:**
  1. Add `tokio = { workspace = true }` to `[dependencies]` and `tokio = { workspace = true, features = ["full"] }` to `[dev-dependencies]` in `crates/nlink-nft/Cargo.toml`. Update the crate `description`.
  2. Add `pub(crate) fn set_seq(&mut self, start: usize, seq: u32)` to `MsgBuilder` in `crates/nlink-nft/src/nlmsg.rs`.
  3. Refactor `NftBatch` in `crates/nlink-nft/src/lib.rs`:
     - Remove `'a` and `sock: &'a mut NftSocket`.
     - Store `msg: MsgBuilder`, `msg_offsets: Vec<usize>`, `set_id_counter: u32`, and `last_inner_msg: Option<(usize, u32)>`.
     - Implement `NftBatch::new()`, `Default`, `is_empty(&self) -> bool`, `seq_count(&self) -> u32`, and `finish_bytes(mut self, base_seq: u32) -> (Vec<u8>, u32, Option<u32>)`.
     - Create a private helper `begin_inner_msg` (or record every `begin_nfmsg` offset in `msg_offsets`) so every message—including anonymous protocol sets created inside `add_rule` and interval end markers in `add_interval_elems`—gets a sequential `nlmsg_seq`.
     - Verify `last_inner_msg` stores `(start, rel_idx)` where `rel_idx` is the exact index of that message in `msg_offsets`.
  4. Refactor `NftSocket` in `crates/nlink-nft/src/socket.rs`:
     - Store `sock: Arc<tokio::sync::Mutex<NetlinkSocket>>`.
     - Implement `pub async fn commit(&self, batch: NftBatch) -> Result<(), NftError>`:
       - Return `Ok(())` immediately if `batch.is_empty()`.
       - Acquire `let mut guard = self.sock.clone().lock_owned().await;`.
       - Run `tokio::task::spawn_blocking(move || { ... }).await.map_err(|e| NftError::Io(io::Error::other(e)))?`.
       - Inside the closure, call `let base_seq = guard.alloc_seq_range(batch.seq_count());`, call `let (bytes, min_seq, ack_seq) = batch.finish_bytes(base_seq);`, handle `let Some(ack_seq) = ack_seq else { return Ok(()); };`, and call `send_and_recv_acks(&guard, &bytes, min_seq, ack_seq)`.
     - Check `send_and_recv_acks` wrap-around safety: compare `hdr.nlmsg_seq == ack_seq` for `NLMSG_ERROR` and check `hdr.nlmsg_seq.wrapping_sub(min_seq) <= ack_seq.wrapping_sub(min_seq)` for `NLMSG_DONE` so sequence wrap-around at `u32::MAX` never misbehaves.
  5. Update the 6 inline unit tests in `crates/nlink-nft/src/lib.rs` (lines 1356, 1505, 1541, 1559, 1734, 1778): use `NftBatch::new()` + `finish_bytes(1)` offline for the 5 serialization tests, and either extract line 1505 (inside `edge_stmt_boundaries_shift_zero_full_mask_and_zero_mask`) into a dedicated `#[tokio::test]` for empty-batch commit or convert that test to `#[tokio::test]`.
- **Tips and hints:**
  - Watch out for helper methods that emit more than one Netlink message per public call: `add_interval_elems` emits one `NFT_MSG_NEWSETELEM` message per 256-element chunk (`encoded.chunks(256)`), `add_anon_proto_set` emits `NFT_MSG_NEWSET` plus `NFT_MSG_NEWSETELEM`, and `add_rule` calls `add_anon_proto_set` before emitting `NFT_MSG_NEWRULE`. Every single `begin_nfmsg` call must push its offset into `msg_offsets` in emission order.
  - Assert `Send + Sync` on `NftSocket` and `Send + 'static` on `NftBatch` in unit tests.
- **References:**
  - [crates/nlink-nft/src/lib.rs](crates/nlink-nft/src/lib.rs#L252-L750) (`NftBatch` methods and `finish_bytes`)
  - [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs) (`NftSocket`, `send_and_recv_acks`)

### Phase 3: Migrate E2E tests and update documentation
- **Goal:** Migrate all integration tests in `netns_e2e.rs` to the async API, add concurrency and cancellation-safety tests, and update docs.
- **Files to touch:**
  - [crates/nlink-nft/tests/netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs)
  - [crates/nlink-nft/README.md](crates/nlink-nft/README.md)
  - [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md)
- **Approach:**
  1. Convert every `#[test]` in `crates/nlink-nft/tests/netns_e2e.rs` to `#[tokio::test]`, replace `let mut sock = NftSocket::open()?` + `sock.batch()` + `batch.commit()` with `let sock = NftSocket::open()?`, `NftBatch::new()`, and `sock.commit(batch).await`.
  2. Add an E2E test using `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]` that wraps `NftSocket` in `Arc` and runs concurrent `tokio::spawn` tasks inserting distinct elements into a set on the same socket, then verifies all elements exist via `nft list set`.
  3. Add an E2E test verifying cancellation safety: spawn or race a `commit` with immediate drop/timeout, then execute a second `commit` on the same `NftSocket` and verify the second commit receives its own ACK cleanly with no sequence desynchronization.
  4. Update [crates/nlink-nft/README.md](crates/nlink-nft/README.md) code examples and feature bullets to match the async API.
  5. Update [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) inventory row for `nlink-core` (remove `--no-default-features`).
- **Tips and hints:**
  - `netns_e2e.rs` tests carry `#[ignore = "requires netns"]`. Run them explicitly inside `unshare -Urn` with `--ignored --nocapture --test-threads=1` in addition to `just test`.
  - Run `just fmt-check`, `just lint`, `just test`, and `just check` before finishing.
- **References:**
  - [crates/nlink-nft/tests/netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs)
  - [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md)

## 7. Implementation Guidance

### Approach Rationale
Linux processes `NETLINK_NETFILTER` batches inside the `send()` syscall, holding `nft_net->commit_mutex` and sometimes calling `synchronize_rcu()`. Wrapping a netfilter socket in `AsyncFd` does not offload that work from Tokio worker threads. Running the blocking `NetlinkSocket` inside `tokio::task::spawn_blocking` moves the kernel wait onto Tokio's blocking pool while keeping the public API ergonomic and `async`. Moving `OwnedMutexGuard<NetlinkSocket>` into the blocking closure prevents a classic Netlink cancellation bug where dropping a future after `send()` leaves an unread ACK in the socket buffer for the next caller. Decoupling `NftBatch` from `NftSocket` removes `&mut self` contention so tasks build batches in parallel and patch `nlmsg_seq` in-place under the lock.

### Prerequisites
- **Linux Netlink framing:** Read [crates/nlink-core/src/msg.rs](crates/nlink-core/src/msg.rs) to see `nlmsghdr` layout (`nlmsg_len` at `0..4`, `nlmsg_type` at `4..6`, `nlmsg_flags` at `6..8`, `nlmsg_seq` at `8..12`, `nlmsg_pid` at `12..16`).
- **Tokio `OwnedMutexGuard` and `spawn_blocking`:** `Arc::clone(&self.sock).lock_owned().await` yields an `'static` guard that moves cleanly into `tokio::task::spawn_blocking`. Both APIs are already enabled by `rt` and `sync` in workspace `tokio`.
- **`nf_tables` batch sequencing:** `NFNL_MSG_BATCH_BEGIN` gets `base_seq`, each inner message gets `base_seq + 1 .. base_seq + N`, the last inner message carries `NLM_F_ACK`, and `NFNL_MSG_BATCH_END` gets `base_seq + N + 1`.

### Tips and Hints
- Keep `crates/nlink-nft` completely free of `unsafe` blocks.
- Keep `NetlinkSocket` blocking (`nonblock = false`) in `nlink-core`; never pass a `SOCK_NONBLOCK` socket into `spawn_blocking` `recv()`.
- Remember that `crates/nlink-nft/run-tests.sh` runs unit tests and non-ignored integration tests, while `netns_e2e.rs` tests have `#[ignore = "requires netns"]` and require explicit `unshare -Urn` invocation with `--ignored`.
- Use `wrapping_add` and `wrapping_sub` for all sequence-number arithmetic.

### Reference Material
- [crates/nlink-core/src/socket.rs](crates/nlink-core/src/socket.rs) — existing `NetlinkSocket` and `AsyncNetlinkSocket` implementations.
- [crates/nlink-core/src/msg.rs](crates/nlink-core/src/msg.rs) — `NlMsgBuilder::set_flags`, the direct pattern for `set_seq`.
- [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs) — workspace convention for `Send + Sync` async Netlink sockets.
- [crates/nlink-nft/src/lib.rs](crates/nlink-nft/src/lib.rs) — `NftBatch` message construction and existing serialization unit tests.
- [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) — rootless netns test execution and verification commands.

## 8. Testing Strategy

Testing follows the workspace infrastructure documented in [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md).

- **Unit tests:**
  - `nlink-core`: test `NlMsgBuilder::set_seq` (first message, subsequent message, `u32::MAX`) and `NetlinkSocket::alloc_seq_range` (`count = 0`, multi-message increment, `u32::MAX` wrap-around).
  - `nlink-nft`: compile-time `Send + Sync` check on `NftSocket` and `Send + 'static` check on `NftBatch`; offline `NftBatch::new()` + `finish_bytes(base_seq)` tests verifying consecutive `nlmsg_seq` patching across `BATCH_BEGIN`, inner messages (including multi-message `add_rule` with anonymous sets and `add_interval_elems`), `NLM_F_ACK` on the last inner message, and `BATCH_END`; async `#[tokio::test]` verifying `NftSocket::commit(NftBatch::new()).await` returns `Ok(())` without kernel I/O.
- **Integration tests:**
  - Verify `nlink-tc` and `qos-pool` compile and pass all tests unchanged after removing `features = ["tokio"]` from `nlink-core`.
- **End-to-end tests:**
  - Extend [crates/nlink-nft/tests/netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs) (run via `unshare -Urn` with `cargo test -p nlink-nft --test netns_e2e -- --ignored --nocapture --test-threads=1`):
    - Migrate all 10 existing E2E tests to `#[tokio::test]` and `sock.commit(batch).await`.
    - Add a concurrent multi-task E2E test (`#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`) sharing `Arc<NftSocket>` across parallel `tokio::spawn` tasks.
    - Add a cancellation-safety E2E test confirming subsequent commits succeed cleanly after an earlier `commit` future is dropped.
  - Run `./run-tests.sh` (`just test`) across all six workspace crates.
- **Invariant checks:**
  1. `NftSocket` implements `Send + Sync`; `NftBatch` implements `Send + 'static`.
  2. `crates/nlink-nft` contains zero `unsafe` blocks.
  3. `crates/nlink-core` has zero `#[cfg(feature = "tokio")]` directives and zero `[features]` entries.
  4. `just fmt-check`, `just lint`, `just test`, `netns_e2e --ignored`, and `just check` exit with code `0`.
- **Migration or rollback tests:**
  - Not applicable (no persistent storage or wire-format migration; breaking Rust API change is validated at compile time across the workspace).

These checks become the Acceptance Criteria in `project/PLAN_async_nlink_nft.md`.

## 9. Open Questions

- *(non-blocking)* Should `NftSocket::open()` configure a larger receive buffer (such as `SocketConfig::request().with_rcvbuf(1024 * 1024)`, matching `TcSocket`) or keep the kernel default (`SocketConfig::request()`)? Keeping `SocketConfig::request()` preserves current behavior and suffices for single-batch ACK responses.

## Validation Record

- **Validated:** 2026-12-25
- **Findings:** `0 critical`, `2 warning`, `2 note`
- **Resolved:** All 4 findings amended in place (corrected `add_interval_elems` chunking note, replaced refutable `let` pattern in Phase 2 step 4, clarified line 1505 test location inside `edge_stmt_boundaries_shift_zero_full_mask_and_zero_mask`, and specified `flavor = "multi_thread", worker_threads = 2` for the concurrent E2E test).
- **Remaining open:** 1 non-blocking open question in Section 9.
