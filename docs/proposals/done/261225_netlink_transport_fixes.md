# Architecture Proposal: Netlink Transport Fixes
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Claude Code
- **Created:** 2026-12-25
- **Status:** implemented
- **Implemented:** 2026-12-25

## 1. Summary

This proposal fixes 8 defects in `nlink-core`, `nlink-nft`, `nlink-tc` and the `nlink-nft` test runner. `NftSocket::commit` can report a failure for an applied batch. A second anonymous protocol set in one table fails. A large batch does not leave the process. `TcSocket` can accept replies of an earlier request. A failed dump can look complete. Safe code can read padding bytes through `put_pod`. The runner skips every `nlink-nft` E2E test. A large class delete batch reports a failure although the kernel applies it. The user permits breaking changes of the public API.

## 2. Motivation

All line numbers refer to commit `70ad504`. The "Reproduced" rows come from probes on Linux 6.8. The other rows come from code reading.

| # | Defect | Location | Evidence |
|---|---|---|---|
| 1 | A batch with 2 invalid operations leaves 1 error in the queue. The next valid batch returns that error, but the kernel applies it. | `crates/nlink-nft/src/socket.rs:92` | Reproduced |
| 2 | The second batch with `Stmt::MatchL4ProtoSet` in one table returns `EOPNOTSUPP`. The set name is `__set{id}`, and `id` restarts at 1 in each batch. | `crates/nlink-nft/src/lib.rs:613` | Reproduced |
| 3 | A batch with 8000 IPv4 intervals returns `EMSGSIZE`. A batch with 4000 intervals succeeds. | `crates/nlink-nft/src/socket.rs:83` | Reproduced |
| 4 | `TcSocket` reply loops do not check `nlmsg_seq`. A cancelled future or `ENOBUFS` leaves replies in the queue. | `crates/nlink-tc/src/socket.rs:101` | Reproduced |
| 5 | Dump loops ignore the error code in `NLMSG_DONE`. A partial dump looks complete. | `crates/nlink-tc/src/socket.rs:223`, `:425` | Code reading |
| 6 | `put_pod` and `put_attr_pod` accept any `T: Copy`. A type with implicit padding causes undefined behavior. | `crates/nlink-core/src/msg.rs:77`, `:101` | Code reading |
| 7 | `run-tests.sh` never passes `--ignored`. It reports success and skips all 12 E2E tests. | `crates/nlink-nft/run-tests.sh` | Reproduced |
| 8 | `delete_htb_classes_batch` returns `ENOBUFS` for 500 classes, although the kernel deletes all of them. | `crates/nlink-tc/src/socket.rs:362` | Reproduced |

`add_set` shares the set counter, so the name is `__set1` only when no earlier set is in the batch. The probe for defect 4 starts with defect 8. The next dump returns an empty list, but the kernel holds 1 class. A later `upsert_htb_class` hangs and holds `io_lock`.

Defect 8 reaches `qos-pool`. Reconciliation returns the error before it restores classes (`crates/qos-pool/src/pool.rs:232`). GC logs a failed delete that succeeded (`crates/qos-pool/src/worker.rs:97`).

Defects 1 to 4 and 8 exist in tag `0.1.7` or in code that predates the `nlink-core` migration. `NftSocket` now accepts `&self`, so tasks share 1 socket. Defect 1 therefore reaches unrelated callers. [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) states that the E2E suite runs with `--ignored`, which defect 7 contradicts.

## 3. Current Architecture

- `nlink-core` owns message framing (`msg.rs`), parsing (`parse.rs`) and 2 socket types (`socket.rs`).
- `NetlinkSocket` is blocking and allocates sequence numbers through `&mut self`.
- `AsyncNetlinkSocket` is non-blocking and allocates 1 sequence number per `next_seq` call.
- `NftSocket` holds `Arc<Mutex<NetlinkSocket>>`. `commit` runs `send` and `recv` inside `spawn_blocking`.
- `NftBatch::finish_bytes` sets `NLM_F_ACK` on the last inner message only.
- `send_and_recv_acks` returns on the first non-zero `NLMSG_ERROR`. It does not check `nlmsg_seq` for errors.
- `TcSocket` holds `AsyncNetlinkSocket` and `io_lock: Mutex<()>`. `io_lock` serializes exchanges but does not remove stale replies.
- `upsert_htb_class` and `delete_htb_classes_batch` call `next_seq` once per message, before they take `io_lock`.
- `delete_htb_classes_batch` sends all deletions in 1 datagram, then counts 1 reply per class.
- `qos-pool` is the workspace consumer of `TcSocket`. Its reconciliation and GC hold `netlink_op_lock`.

```mermaid
flowchart LR
    A[Task A: invalid batch] -->|send| Q[(Socket receive queue)]
    Q -->|error 1| A
    Q -.->|error 2 stays| B[Task B: valid batch]
    B --> F[B reports a failure for an applied batch]
```

## 4. Proposed Changes

### 4.1 Structural changes

Add these items to `nlink-core`. No module is new.

| Item | Location | Contract |
|---|---|---|
| `NetlinkSocket::try_recv(&self, buf: &mut [u8])` | `socket.rs` | Returns `Result<Option<usize>, NlError>`. Calls `recv` with `MSG_DONTWAIT`. `EAGAIN` gives `Ok(None)`, and `ENOBUFS` gives `NlError::Overrun`. |
| `AsyncNetlinkSocket::try_recv(&self, buf: &mut [u8])` | `socket.rs` | Same contract. It does not wait for readiness. |
| `AsyncNetlinkSocket::alloc_seq_range(&self, count: u32) -> u32` | `socket.rs` | Atomically reserves `count` contiguous numbers and returns the first. |
| `NetlinkSocket::reserve_sndbuf(&self, len: usize)` | `socket.rs` | Best effort, returns nothing. See section 4.4. |
| `seq_in_range(seq, base, count) -> bool` | `parse.rs` | Returns `seq.wrapping_sub(base) < count`. |
| `replies_in_range(buf, base, count)` | `parse.rs` | Iterates like `NlMsgIter` and skips messages outside the range. It passes parse errors through. |
| `parse_nlmsg_done(hdr, payload)` | `parse.rs` | Returns `Result<Option<ExtAck>, NlError>`. |
| `unsafe trait NetlinkPod: Copy + 'static` | `msg.rs` | Marks a type that has no implicit padding. |

### 4.2 Defect 1: drain every reply in `nlink-nft`

The kernel processes a nfnetlink batch inside `send`. All replies therefore wait in the queue when `send` returns. `send_and_recv_acks` reads them with `try_recv` until `Ok(None)`. It never blocks.

A private `BatchReplies` type in `socket.rs` holds `base_seq`, `seq_count` and `ack_seq`. Its `push(datagram)` method applies rules 1 to 3. Its `finish()` method selects the result. Both work without a socket, so unit tests feed synthetic datagrams.

1. Read the messages with `replies_in_range(datagram, base_seq, seq_count)`.
2. Keep the first non-zero `NLMSG_ERROR`, and continue to read.
3. Record that the zero `NLMSG_ERROR` for `ack_seq` arrives.
4. On `NlError::Overrun`, `send_and_recv_acks` records the overrun, and continues to read.

After the queue is empty, `finish` selects the result in this order:

| Condition | Result |
|---|---|
| A kernel error exists | `NftError::Kernel`. The batch is atomic, so the kernel applies nothing. |
| An overrun exists | `NftError::Io` with `ENOBUFS`. The outcome is unknown. |
| The `ack_seq` reply exists | `Ok(())` |
| None of the above | `NftError::Io` with `ErrorKind::UnexpectedEof`. |

Remove the `NLMSG_DONE` branch. A batch never produces a dump.

```mermaid
flowchart TD
    S[send batch] --> R{try_recv}
    R -->|datagram| F[skip foreign seq, record error or ACK]
    F --> R
    R -->|ENOBUFS| O[record overrun]
    O --> R
    R -->|empty| D[select result]
```

### 4.3 Defect 2: kernel-allocated anonymous set names

Send the literal name `__set%d` with a batch-local set ID. The kernel expands the name. Later messages find the set through the ID.

| Message or expression | Name attribute | ID attribute |
|---|---|---|
| `NFT_MSG_NEWSET` | `NFTA_SET_NAME` = `__set%d` | `NFTA_SET_ID` (exists) |
| `NFT_MSG_NEWSETELEM` | `NFTA_SET_ELEM_LIST_SET` = `__set%d` | `NFTA_SET_ELEM_LIST_SET_ID` (exists) |
| `lookup` expression | `NFTA_LOOKUP_SET` = `__set%d` | `NFTA_LOOKUP_SET_ID` = 4 (new in `proto.rs`, big-endian `u32`) |

`add_anon_proto_set` returns the set ID instead of the name. The `anon_sets` iterator of `emit_stmt` yields `u32`. `Stmt::LookupSet` does not change.

### 4.4 Defect 3: size the send buffer

`netlink_sendmsg` rejects a datagram when `len > sk_sndbuf - 32`. `reserve_sndbuf` reads `SO_SNDBUF` first. It returns when `len + 32` fits. Otherwise it sets `SO_SNDBUFFORCE` to `len`. On failure it sets `SO_SNDBUF` to `len`. The kernel doubles the requested value. `commit` calls `reserve_sndbuf` before `send`.

`reserve_sndbuf` ignores `setsockopt` errors. `send` reports `EMSGSIZE` when the buffer stays too small.

`SO_SNDBUFFORCE` needs `CAP_NET_ADMIN` in the initial user namespace. A rootless namespace therefore falls back to `SO_SNDBUF`. `wmem_max` caps that value. With `wmem_max = 212992`, the datagram limit is about 416 KB. A larger batch still returns `EMSGSIZE`.

The fallback has 1 limit. It shrinks the buffer when `wmem_default` exceeds 2 x `wmem_max`.

Do not split a batch into several datagrams. A split breaks the atomicity of the batch.

### 4.5 Defect 4: match replies in `nlink-tc`

`nlink-tc` needs 2 measures.

**Drain before send.** Each operation takes `io_lock`, then reads with `try_recv` until `Ok(None)`, then sends. It discards all data and ignores `NlError::Overrun`. Any other error returns from the operation. The drain also finishes an abandoned dump. The kernel produces the next dump part on each `recv`. A new dump request returns `EBUSY` while an old dump runs.

**Sequence filter.** Each reply loop reads messages with `replies_in_range`. This applies to `execute_ack_batch`, `get_link_by_name`, `has_htb_root` and `dump_htb_classes_with_parent`. A loop for 1 request passes a count of 1.

`execute_ack_batch` receives `base_seq` and `count`, and counts 1 reply per message. `upsert_htb_class` and `delete_htb_classes_batch` use `alloc_seq_range`. Separate `next_seq` calls do not guarantee contiguous numbers under concurrency.

On `NlError::Overrun`, `execute_ack_batch` returns `TcError::Overrun` at once. It never continues to count, because dropped replies do not arrive.

`TcMonitor` does not change. It reads multicast events, which answer no request.

### 4.6 Defect 5: read the `NLMSG_DONE` error code

The `NLMSG_DONE` payload starts with an `i32`. A negative value is `-errno`. Extended ACK attributes follow the `i32` directly when `NLM_F_ACK_TLVS` is set. No echoed request header precedes them. `parse_ext_ack` skips a header, so `parse_nlmsg_done` must not call it.

`parse_nlmsg_done` returns `Ok(None)` for a payload shorter than 4 bytes or a value of 0. Both dump loops return `TcError::Kernel` for `Some`. They discard the partial result.

### 4.7 Defect 6: restrict POD serialization

```rust
/// # Safety
/// The type has no implicit padding, and every byte is initialized.
pub unsafe trait NetlinkPod: Copy + 'static {}

pub fn put_pod<T: NetlinkPod>(&mut self, val: &T);
pub fn put_attr_pod<T: NetlinkPod>(&mut self, attr_type: u16, val: &T);
```

| Implementing crate | Types |
|---|---|
| `nlink-core` | `u8`, `u16`, `u32`, `u64`, `i32`, `[T; N]` where `T: NetlinkPod`, `libc::nlmsghdr`, `libc::nlattr`, `libc::ifinfomsg` |
| `nlink-tc` | `TcMsg`, `TcRatespec`, `TcHtbGlob`, `TcHtbOpt` |

Add a compile-time size assertion next to each `nlink-tc` implementation. The sizes are 20, 12, 20 and 44 bytes. `read_pod` does not change.

### 4.8 Defect 7: run the E2E tests

Add `--include-ignored` to the test arguments in `crates/nlink-nft/run-tests.sh`. Change both the `unshare` command and the `virtme-ng` guest command. Do not use `--ignored`, because it filters out the unit tests.

### 4.9 Defect 8: split the delete batch

The kernel queues 1 reply per deletion before the first `recv`. `TcSocket` requests a 1 MiB receive buffer, but `rmem_max` caps it. With `rmem_max = 212992`, 300 deletions succeed and 500 deletions overflow the buffer.

`delete_htb_classes_batch` splits `class_ids` into chunks of at most `DELETE_CHUNK = 128`. The public signature does not change.

| Topic | Rule |
|---|---|
| Order | Keep the order of `class_ids`. `qos-pool` passes children before parents. |
| Datagram | Each chunk has its own datagram, sequence range and `execute_ack_batch` call. |
| `TcError::Kernel` | Keep the first one, and continue with the next chunk. Return it after the last chunk. |
| Any other error | Return at once. Do not send later chunks. |

The kernel rule keeps the current behavior: the kernel processes every message of a datagram. A delete datagram is not atomic today, so the split removes no guarantee of the kernel.

### 4.10 Data, concurrency and integration changes

- **Data and types:** `NetlinkPod` is new. `put_pod` and `put_attr_pod` narrow their bound. Error enums do not change.
- **Concurrency:** `NftSocket::commit` no longer blocks in `recv`. `delete_htb_classes_batch` releases `io_lock` between chunks.
- **Integration:** The kernel protocol gains `NFTA_LOOKUP_SET_ID`, `MSG_DONTWAIT`, `SO_SNDBUF` and `SO_SNDBUFFORCE`.

## 5. Trade-offs

### Benefits
- **Correct results:** `commit` and `TcSocket` operations report only their own replies.
- **Repeatable rules:** A caller can add `MatchL4ProtoSet` rules in any number of batches.
- **Larger batches:** A root daemon is not limited by `wmem_max`.
- **Large delete batches:** A delete of 2000 classes succeeds.
- **Real test signal:** The runner executes the 12 E2E tests.

### Costs and Risks
- **Public API break:** External `put_pod` callers must implement `NetlinkPod`. The workspace has no such caller outside `nlink-tc`.
- **Extra syscall:** Each `TcSocket` operation performs at least 1 `recv` that returns `EAGAIN`. The cost is small for a control path.
- **Kernel assumption:** Defect 1 relies on synchronous batch processing. The `UnexpectedEof` result exposes a violation instead of a hang.
- **Unchanged limit:** A rootless process keeps the `wmem_max` limit.
- **Shrinking fallback:** An unusual `wmem_default` setting lets `SO_SNDBUF` shrink the buffer. This proposal accepts that risk.
- **Unknown outcome:** An overrun without a kernel error does not show whether the batch is applied. The caller must reconcile.
- **Partial delete:** An error or a dropped future between chunks leaves later classes in place. `qos-pool` reconciliation removes them.
- **Interleaving:** Another task can run a `TcSocket` operation between 2 chunks.

### Alternatives Considered
- **Reopen the socket after an error:** It does not cover a cancelled `tc` future, and it adds a failure point.
- **Sequence filter only in `nlink-nft`:** Foreign replies no longer count, but they stay queued and fill the buffer.
- **Drain instead of filter in `nlink-tc`:** A complete drain under `io_lock` removes all earlier replies. The filter stays as a second guard against an incomplete drain.
- **Count set IDs in `NftSocket`:** Batches are detached from the socket, and other processes use the same table.
- **Make `put_pod` an `unsafe fn`:** Every call site then repeats the same safety argument.
- **Raise the receive buffer:** `rmem_max` caps `SO_RCVBUF`, and `SO_RCVBUFFORCE` needs initial-namespace privileges.
- **Treat `ENOBUFS` as success:** The dropped replies can carry kernel errors.

## 6. Implementation Plan

Follow [WORKFLOW.md](agentic/WORKFLOW.md). The changes match 3 High-Risk Categories: concurrency, public API and security controls. `nlink-nft` installs firewall rules, so the security category applies. Record all 3 in the plan. Use the Standard plan tier in `project/PLAN_netlink_transport_fixes.md`. Write each regression test first, and confirm that it fails.

### Phase 1: Run the E2E tests (defect 7)
- **Goal:** The runner executes all `nlink-nft` tests.
- **Files to touch:** `crates/nlink-nft/run-tests.sh`, `docs/TESTING_NOTES.md`.
- **Approach:** Apply section 4.8. Replace `--ignored` with `--include-ignored` in the test inventory table.
- **Tips and hints:** The script must report 12 passed E2E tests. All 12 tests pass at `70ad504`.
- **References:** Section 4 of [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md).

### Phase 2: Add the shared helpers
- **Goal:** `nlink-core` offers the items of section 4.1, except `NetlinkPod`.
- **Files to touch:** `crates/nlink-core/src/socket.rs`, `parse.rs`, `lib.rs`.
- **Approach:** Add unit tests for `try_recv`, `replies_in_range` and `parse_nlmsg_done`.
- **Tips and hints:** `NETLINK_ROUTE` sockets open without root. Use them in unit tests.
- **References:** `sync_socket_opens_and_increments_seq` in `socket.rs`.

### Phase 3: Fix the `nft` reply handling (defect 1)
- **Goal:** `commit` reports only replies of its own batch.
- **Files to touch:** `crates/nlink-nft/src/socket.rs`, `tests/netns_e2e.rs`.
- **Approach:** Apply section 4.2. Pass `batch.seq_count()` into `send_and_recv_acks`. Add the `BatchReplies` unit tests.
- **Tips and hints:** Read `seq_count` before `finish_bytes`, because `finish_bytes` consumes the batch.
- **References:** `NftBatch::finish_bytes` in `lib.rs`.

### Phase 4: Fix anonymous sets and large batches (defects 2 and 3)
- **Goal:** Repeated protocol set rules and large batches succeed.
- **Files to touch:** `crates/nlink-nft/src/lib.rs`, `proto.rs`, `socket.rs`, `tests/netns_e2e.rs`, `crates/nlink-core/src/socket.rs`.
- **Approach:** Apply sections 4.3 and 4.4.
- **Tips and hints:** Verify rules with `nft list ruleset`. Each rule must show `{ tcp, udp }`. Run the script with `--safe` for the `SO_SNDBUFFORCE` path.
- **References:** `add_anon_proto_set` and `emit_stmt` in `lib.rs`. `/usr/include/linux/netfilter/nf_tables.h`.

### Phase 5: Fix the `tc` reply handling (defects 4 and 5)
- **Goal:** `TcSocket` ignores stale replies and reports dump errors.
- **Files to touch:** `crates/nlink-tc/src/socket.rs`.
- **Approach:** Apply sections 4.5 and 4.6. Add 1 private drain function, and call it after each `io_lock` acquisition.
- **Tips and hints:** `ensure_htb_root` calls methods that take `io_lock`. Do not hold the lock across those calls. Run `./run-tests.sh nlink-tc qos-pool`.
- **References:** `execute_ack_batch` in `socket.rs`.

### Phase 6: Split the delete batch (defect 8)
- **Goal:** Large delete batches succeed.
- **Files to touch:** `crates/nlink-tc/src/socket.rs`, `tests/netns_htab.rs`.
- **Approach:** Apply section 4.9. Move the current body into a private function that handles 1 chunk.
- **Tips and hints:** The test creates 1000 classes in less than 1 second. Run `./run-tests.sh nlink-tc qos-pool`.
- **References:** `delete_htb_classes_batch` in `socket.rs`. Callers: `reconcile_interface_locked` in `pool.rs`, `run_gc_pass` in `worker.rs`.

### Phase 7: Restrict POD serialization (defect 6)
- **Goal:** Only marked types reach `put_pod`.
- **Files to touch:** `crates/nlink-core/src/msg.rs`, `lib.rs`, `crates/nlink-tc/src/socket.rs`, `htb.rs`.
- **Approach:** Apply section 4.7.
- **Tips and hints:** `libc::ifinfomsg` has an explicit private padding field, so `zeroed` initializes it.
- **References:** `put_pod` call sites in `crates/nlink-tc/src/socket.rs`.

### Phase 8: Update documentation
- **Goal:** Documentation matches the code.
- **Files to touch:** `crates/nlink-core/README.md`, `crates/nlink-nft/README.md`, `crates/nlink-tc/README.md`, `docs/ARCHITECTURE.md`.
- **Approach:** Describe the reply rules, the size limit and the chunked delete. Remove the fixed defects from the debt section.
- **Tips and hints:** Do not link to this proposal. Refer to commit hashes, per [STYLE.md](agentic/STYLE.md).
- **References:** Section 4 of this proposal.

## 7. Implementation Guidance

### Approach rationale
Netlink is a datagram protocol with 1 receive queue per socket. A reply stays in the queue until a `recv` call takes it. An early return therefore affects the next operation. `nlink-nft` empties the queue after each batch. `nlink-tc` cannot rely on this, because a cancelled future skips the cleanup. It empties the queue before the next request.

The kernel also queues every reply before the sender reads the first one. A long delete batch therefore overflows the receive buffer. Short chunks keep the replies inside it.

### Prerequisites
- **Netlink framing:** `nlmsghdr`, `nlmsg_seq` and `NLMSG_ERROR`. See `crates/nlink-core/src/parse.rs`.
- **nftables batches:** `NFNL_MSG_BATCH_BEGIN` and `NFNL_MSG_BATCH_END` frame 1 atomic transaction.
- **Cancellation:** Tokio drops a future at any `await`. `spawn_blocking` work continues after the drop.

### Tips and hints
- `SO_SNDBUF` and `SO_RCVBUF` reads return the doubled value.
- Do not apply rule 4 of section 4.2 to a loop that counts replies. The loop then hangs.
- `strace -f -e trace=sendto,recvfrom,setsockopt` shows the exchange.
- Run `just lint` and `just fmt-check` before each commit.

### Reference material
- [netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs): E2E patterns for `nft`.
- [netns_htab.rs](crates/nlink-tc/tests/netns_htab.rs): E2E patterns for `tc`.
- Linux `net/netfilter/nfnetlink.c`: batch processing and error delivery.
- Linux `net/netlink/af_netlink.c`: send size limit, overrun and dump state.
- Linux `net/netfilter/nf_tables_api.c`: set lookup by name and by ID.

## 8. Testing Strategy

The E2E tests extend the suites that [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) describes.

### Unit tests
| Test | Location | Expectation |
|---|---|---|
| `try_recv` on an empty queue | `nlink-core/socket.rs` | `Ok(None)` |
| `replies_in_range` with foreign numbers, also across `u32::MAX` | `nlink-core/parse.rs` | Only own messages |
| `parse_nlmsg_done` with 0, negative, short and TLV payloads | `nlink-core/parse.rs` | Section 4.6 |
| `BatchReplies`: overrun without an error | `nlink-nft/socket.rs` | `ENOBUFS` |
| `BatchReplies`: error with overrun, and error with ACK | `nlink-nft/socket.rs` | `NftError::Kernel` |
| `BatchReplies`: no reply, and foreign replies only | `nlink-nft/socket.rs` | `UnexpectedEof` |
| `BatchReplies`: ACK for `ack_seq` | `nlink-nft/socket.rs` | `Ok` |
| Stale error reply, then `get_link_by_name("lo")` | `nlink-tc/socket.rs` | Returns the link |
| Unread link dump, then `has_htb_root(1)` | `nlink-tc/socket.rs` | `Ok`, no `EBUSY` |
| Doctest pair for `put_pod` | `nlink-core/msg.rs` | Marked struct compiles, unmarked struct does not |

For the stale reply test, send a raw `RTM_DELTCLASS` request through the private `sock` field, and do not read. Both doctests share 1 `#[repr(C)]` struct. Only the passing one adds `unsafe impl NetlinkPod`. The other one has the `compile_fail` attribute. Run doctests with `cargo test -p nlink-core --doc`, because unit mode skips them.

### E2E tests
| Test | Suite | Acceptance criterion |
|---|---|---|
| Batch with 2 invalid elements, then a valid batch | `netns_e2e.rs` | The first returns `ENOENT`. The second returns `Ok`. |
| Batch with 3000 invalid elements, then a valid batch | `netns_e2e.rs` | The same results, although the receive buffer overflows. |
| 2 batches with `MatchL4ProtoSet` in 1 table | `netns_e2e.rs` | Both return `Ok`, and 2 rules exist. |
| 1 batch with 2 `MatchL4ProtoSet` rules | `netns_e2e.rs` | Both rules refer to distinct sets. |
| Batch with 8000 disjoint IPv4 intervals | `netns_e2e.rs` | Returns `Ok`. |
| Batch with 16000 disjoint IPv4 intervals | `netns_e2e.rs` | `EMSGSIZE` in a rootless namespace. `Ok` as root in the initial user namespace. |
| Delete batch of 1000 classes | `netns_htab.rs` | Returns `Ok`, and the dump is empty. |
| Delete batch of 300 classes and 1 missing class | `netns_htab.rs` | `is_missing_object()` is true, and the dump is empty. |
| Existing suite | `netns_pool.rs` | `./run-tests.sh qos-pool` passes without test changes. |

The 8000 interval batch is about 320 KB. It needs `wmem_max` of at least 212992 in a rootless namespace.

The 16000 interval batch is about 646 KB. The test detects the initial user namespace by the `/proc/self/uid_map` line `0 0 4294967295` and `euid` 0. It skips the rootless assertion when `wmem_max` exceeds 300000. Run `crates/nlink-nft/run-tests.sh --safe` to cover the root branch.

### Invariant checks
- A `commit` result depends only on replies inside its own sequence range.
- A `TcSocket` operation accepts only replies with its own sequence numbers.
- A dump returns a complete list or an error.
- One `commit` sends exactly 1 datagram.
- One delete datagram holds at most 128 messages.

### Migration or rollback tests
No stored data changes. `cargo clippy --workspace --all-targets` proves that all workspace callers, tests included, satisfy `NetlinkPod`.

## 9. Open Questions

- **non-blocking:** The chunk size of 128 rests on `x86_64` measurements with `rmem_max = 212992`. The `aarch64` router has no measurement.
- **non-blocking:** The API break suggests version `0.3.0`. The user decides the version at release time.
- **non-blocking:** `NLM_F_DUMP_INTR` handling, `recv` timeouts and new nftables operations stay out of scope.

## Validation Note: 2026-12-25

The validation follows [VALIDATE.md](agentic/VALIDATE.md) at commit `7b88204`. It found 1 `critical`, 3 `warning` and 6 `note` findings. The user approves all amendments, and no finding stays open. A prototype outside the repository covers sections 4.2 to 4.6 and 4.9.

### Confirmed assumptions

| Assumption | Result |
|---|---|
| A drain after `send` removes the stale `nft` error, also after `ENOBUFS` | Confirmed |
| `__set%d` with `NFTA_LOOKUP_SET_ID` accepts repeated rules | Confirmed |
| Rootless `SO_SNDBUF` accepts 10000 intervals and rejects 12000 | Confirmed |
| `SO_SNDBUFFORCE` accepts 16000 intervals as root in a `vng` guest | Confirmed |
| An abandoned dump causes `EBUSY`, and a drain removes it | Confirmed |
| `NLMSG_DONE` carries an `i32` code, then extended ACK attributes | Confirmed |
| The design of section 4.5 removes the stale dump result and the hang | Confirmed |
| Chunks of 128 delete 1000 classes and report a missing class as `ENOENT` | Confirmed |
| The prototype passes the `nlink-nft`, `nlink-tc` and `qos-pool` tests | Confirmed |

### Findings

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| C1 | critical | A large delete batch returns `ENOBUFS`, and section 4.5 does not define the overrun case. | Added defect 8, sections 4.5 and 4.9, and phase 6. |
| W1 | warning | No section names `qos-pool`, which consumes `TcSocket`. | Added it to sections 2, 3, 6 and 8. |
| W2 | warning | No planned test verifies the sequence filter, the overrun result or the size limits. | Added `replies_in_range`, `BatchReplies` and the missing tests. |
| W3 | warning | The "Security controls" High-Risk Category is missing. | Added it to section 6. |
| N1 | note | Section 2 stated that each batch names the set `__set1`. | Corrected the wording. |
| N2 | note | Section 8 relied on `cargo build`, which does not compile tests. | Replaced the command. |
| N3 | note | Section 5 gave a wrong reason against a drain without a filter. | Corrected the reason. |
| N4 | note | `reserve_sndbuf` has no signature, and its fallback can shrink the buffer. | Added both to sections 4.1 and 4.4, and the risk to section 5. |
| N5 | note | A `compile_fail` doctest also passes for an unrelated error. | Added a passing doctest to section 8. |
| N6 | note | The drain loop does not define errors other than `Overrun`. | Added the rule to section 4.5. |
