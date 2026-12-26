# Architecture Proposal: Netlink Input Guards
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Claude Code
- **Created:** 2026-12-25
- **Status:** implemented
- **Implemented:** 2026-12-26

## 1. Summary

This proposal fixes 2 defects. `nlink-nft` silently changes an invalid interface name, so a firewall rule matches the wrong interface. `NftBatch::add_rule` must reject such a name with `NftError::InvalidSpec`. `NetlinkSocket::reserve_sndbuf` in `nlink-core` can shrink the send buffer, so later batches fail. It must change the buffer only when the buffer grows. The user permits the breaking change of the `add_rule` signature.

## 2. Motivation

All line numbers refer to commit `1bd5af1`.

| # | Defect | Location | Evidence |
|---|---|---|---|
| 1 | `put_ifname` and `put_ifname_pattern` cut a name to 15 bytes. A bare `*` becomes a literal name. | `crates/nlink-nft/src/nlmsg.rs:72`, `:84` | Code reading |
| 2 | The `SO_SNDBUF` fallback can shrink a buffer that exceeds 2 x `net.core.wmem_max`. | `crates/nlink-core/src/socket.rs:190` | Reproduced in a `vng` guest on Linux 6.8 |

**Defect 1** is a security defect. A caller adds a drop rule for `enterprise-wan-uplink`. The kernel receives `enterprise-wan-`. `commit` returns `Ok`, but the rule never drops traffic of the intended interface.

**Defect 2** needs a process without `CAP_NET_ADMIN` in the initial user namespace, and a buffer above 2 x `wmem_max`. For example, `wmem_default` is 4 MiB and `wmem_max` is 212992. A 5 MiB batch reduces the buffer to 425984 bytes and fails with `EMSGSIZE`. A later 1 MiB batch on the same `NftSocket` also fails, although it fitted before.

## 3. Current Architecture

- `Stmt::MatchIifName` and `Stmt::MatchOifName` hold a `String` name. A trailing `*` requests a prefix match.
- `NftBatch::add_rule` returns `&mut Self` and cannot report an error.
- `add_rule` writes anonymous protocol sets first. It then writes the rule and calls `emit_stmt` for each statement.
- `emit_stmt` calls `put_ifname_pattern`, which cuts the name.
- `NftBatch::add_interval_elems` already returns `Result<&mut Self, NftError>`. It validates before it writes.
- `NftSocket::commit` calls `reserve_sndbuf` before `send`.
- `reserve_sndbuf` returns when the datagram fits. Otherwise it tries `SO_SNDBUFFORCE`, then `SO_SNDBUF`.

```mermaid
flowchart LR
    A[add_rule] --> B[put_ifname_pattern cuts the name]
    B --> C[commit returns Ok]
    C --> D[Rule matches another name]
```

## 4. Proposed Changes

### 4.1 Structural changes

No module or crate is new.

| Item | Location | Contract |
|---|---|---|
| `validate_ifname_pattern(pattern: &str) -> Result<(), NftError>` | `crates/nlink-nft/src/nlmsg.rs`, `pub(crate)` | Applies the rules of section 4.2. |
| `NetlinkSocket::grow_sndbuf_capped(&self, requested: libc::c_int)` | `crates/nlink-core/src/socket.rs`, private | Applies section 4.3. |

### 4.2 Defect 1: reject invalid interface names

`validate_ifname_pattern` returns `NftError::InvalidSpec` in these cases:

| Case | Reason |
|---|---|
| The pattern is empty. | No interface has an empty name. |
| The pattern contains a NUL byte. | No interface name contains NUL, so the rule never matches. |
| The pattern is a bare `*`. | The prefix is empty. A caller omits the statement to match every interface. |
| The name, or the prefix before a trailing `*`, exceeds 15 bytes. | `IFNAMSIZ` is 16 and includes the final NUL. |
| The name or prefix contains `/`, `:`, a space, or a byte from `0x09` to `0x0D`. | The kernel forbids these bytes in interface names. |
| The name is exactly `.` or `..`. | The kernel forbids these names. The prefixes `.` and `..` with a trailing `*` stay valid. |

A 15-byte prefix with a trailing `*` stays valid. The limit counts bytes, not characters.

Do not use `u8::is_ascii_whitespace` for the whitespace rule, because it omits the byte `0x0B`.

`add_rule` changes its signature:

```rust
pub fn add_rule(
    &mut self,
    family: Family,
    table: &str,
    chain: &str,
    rule: &RuleSpec,
) -> Result<&mut Self, NftError>;
```

`add_rule` validates every statement before it writes the first byte. An error therefore leaves the batch unchanged. A check inside `emit_stmt` is too late, because the batch then holds an anonymous set and a partial rule.

The batch stays usable after an error, like after an error of `add_interval_elems`. It does not contain the rejected rule. The documentation of `add_rule` must tell the caller to discard the batch, unless the ruleset is correct without that rule.

`put_ifname` and `put_ifname_pattern` no longer cut names. They rely on the earlier validation. Both functions use `assert!` to require at most 15 bytes. A violation is a bug in the crate, so they panic in debug and release builds.

The kernel compares the primary interface name. An altname of at most 15 bytes passes the validation but never matches. The documentation of both statements must state this limit.

### 4.3 Defect 2: never shrink the send buffer

`reserve_sndbuf` keeps its signature, its early return and its `SO_SNDBUFFORCE` attempt. Only the fallback changes. `grow_sndbuf_capped` performs these actions:

1. Open a temporary `AF_UNIX` `SOCK_DGRAM` socket with `SOCK_CLOEXEC`.
2. Set `SO_SNDBUF` on the temporary socket to `requested`.
3. Read the resulting `SO_SNDBUF` value.
4. Set `SO_SNDBUF` on the Netlink socket only when that value exceeds its current size.

If an action fails, the function leaves the Netlink socket unchanged. The function stays best effort, and `send` still reports `EMSGSIZE`.

The temporary socket reveals the cap without `/proc`. The file `/proc/sys/net/core/wmem_max` does not exist in a child network namespace on Linux 6.8. The fallback runs mostly in such namespaces. The kernel handles `SO_SNDBUF` in the generic socket layer, so both socket families get the same result.

```mermaid
flowchart TD
    R[reserve_sndbuf] --> F{Datagram fits?}
    F -->|yes| X[return]
    F -->|no| O{SO_SNDBUFFORCE works?}
    O -->|yes| X
    O -->|no| P[Probe SO_SNDBUF on a temporary socket]
    P --> G{Result exceeds the current size?}
    G -->|yes| S[Set SO_SNDBUF on the Netlink socket]
    G -->|no| X
```

### 4.4 Data, concurrency and integration changes

- **Data and types:** Only `add_rule` changes its public signature. `NftError` and `Stmt` do not change.
- **Concurrency:** No change. `commit` still holds the socket lock while it calls `reserve_sndbuf`.
- **Integration:** The fallback opens and closes 1 temporary socket. The wire format of valid rules does not change.

## 5. Trade-offs

### Benefits
- **Correct rules:** A rule never matches an interface name that the caller did not write.
- **Early error:** The caller gets the error at the invalid rule, before any kernel call.
- **Stable socket:** 1 oversized batch does not affect later batches.

### Costs and Risks
- **Public API break:** Callers of `add_rule` must handle a `Result`. The workspace has 35 calls, all inside `crates/nlink-nft`.
- **Rejected input:** A caller that passes a long name now gets an error instead of a wrong rule. This is the purpose of the change.
- **Ignored error:** A caller that ignores the `Result` still compiles, with an `unused_must_use` warning. `commit` then installs the other rules without the rejected one. `just lint` rejects such a call in the workspace. The documentation of `add_rule` warns external callers.
- **Extra syscalls:** The fallback adds a short sequence of syscalls. It runs only when the batch does not fit and `SO_SNDBUFFORCE` fails.
- **Descriptor limit:** The fallback needs 1 free file descriptor. Without it the buffer does not grow, and `send` returns `EMSGSIZE`. The current code grows the buffer in that case.
- **Unchanged limit:** A rootless process still gets `EMSGSIZE` for a batch above its limit.

### Alternatives Considered
- **Reject `commit` after a failed `add_rule`:** It protects a caller that ignores the error. `add_interval_elems` behaves differently, so the API becomes inconsistent.
- **Store the error and return it from `commit`:** It keeps the signature. The error then appears far from its cause.
- **A validated `IfName` type in `Stmt`:** It gives a compile-time guarantee. It changes the `Stmt` API and every literal name.
- **Read `net.core.wmem_max`:** The file is absent in a child network namespace on Linux 6.8.
- **Set `SO_SNDBUF`, then restore the old value:** The kernel caps the restore too.
- **Remove the `SO_SNDBUF` fallback:** Rootless batches between `wmem_default` and 2 x `wmem_max` then fail.

## 6. Implementation Plan

Follow [WORKFLOW.md](agentic/WORKFLOW.md). The changes match 2 High-Risk Categories: public API and security controls. Use the Standard plan tier in `project/PLAN_netlink_input_guards.md`. Write each regression test first, and confirm that it fails.

### Phase 1: Reject invalid interface names (defect 1)
- **Goal:** `add_rule` returns `InvalidSpec` and leaves the batch unchanged.
- **Files to touch:** `crates/nlink-nft/src/nlmsg.rs`, `crates/nlink-nft/src/lib.rs`, `crates/nlink-nft/tests/netns_e2e.rs`, `crates/nlink-nft/README.md`.
- **Approach:** Apply section 4.2. Validate in a loop at the start of `add_rule`. Document the errors of `add_rule` in an `# Errors` section. Update the 35 calls in the same commit.
- **Tips and hints:** `test_put_ifname_pattern_triad` asserts the old bare `*` behavior. Replace only that assertion with a rejection test. Use `?` in the README example.
- **References:** `add_interval_elems` and `encode_interval_elems` in `lib.rs` show the validation pattern.

### Phase 2: Guard the send buffer (defect 2)
- **Goal:** `reserve_sndbuf` never shrinks the buffer.
- **Files to touch:** `crates/nlink-core/src/socket.rs`.
- **Approach:** Apply section 4.3. Share the `getsockopt` and `setsockopt` code between both sockets through private functions that take `&OwnedFd`.
- **Tips and hints:** `getsockopt` returns the doubled value. Compare 2 `getsockopt` results, never a result with a requested value. Each `unsafe` block needs a `// SAFETY:` comment.
- **References:** `reserve_sndbuf`, `sndbuf` and `open_netlink_socket` in `socket.rs`.

### Phase 3: Update documentation
- **Goal:** Documentation matches the code.
- **Files to touch:** `crates/nlink-nft/README.md`, `docs/ARCHITECTURE.md`.
- **Approach:** Describe the name rules, the altname limit, the discard rule for a failed `add_rule`, and the buffer rule. Add the invariants of section 8 to the invariant table.
- **Tips and hints:** Do not link to this proposal. Refer to commit hashes, per [STYLE.md](agentic/STYLE.md). Git does not track `docs/ARCHITECTURE.md` at `1bd5af1`. Ask the user before you commit it.
- **References:** Sections 4 and 6 of `docs/ARCHITECTURE.md`.

## 7. Implementation Guidance

### Approach rationale
A firewall library must not guess. A changed name gives a valid rule with the wrong meaning, and the kernel cannot detect it. The builder is the last place that knows the original name. It must therefore reject the name.

The kernel applies a cap to `SO_SNDBUF` and reports no error. The only reliable way to learn the result is to try. The temporary socket takes that risk instead of the shared Netlink socket.

### Prerequisites
- **Interface names:** `IFNAMSIZ` in `/usr/include/linux/if.h`.
- **Prefix match:** `nf_tables` `cmp` compares only the bytes that the attribute holds. See `put_ifname_pattern`.
- **Socket buffers:** `SO_SNDBUF` and `SO_SNDBUFFORCE` in the `socket(7)` manual page.

### Tips and hints
- Validate all statements before the anonymous set loop in `add_rule`.
- Do not split a name at a byte offset with `str` slicing. It panics inside a UTF-8 character.
- Run `just lint` and `just fmt-check` before each commit.

### Reference material
- [nlmsg.rs](crates/nlink-nft/src/nlmsg.rs): name encoding.
- [lib.rs](crates/nlink-nft/src/lib.rs): `add_rule`, `emit_stmt` and the validation pattern.
- [socket.rs](crates/nlink-core/src/socket.rs): send buffer handling.
- [TESTING_NOTES.md](docs/TESTING_NOTES.md): test runners.
- Linux `net/core/sock.c`: `SO_SNDBUF` cap and doubling.

## 8. Testing Strategy

The tests extend the suites that [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) describes.

### Unit tests
| Test | Location | Expectation |
|---|---|---|
| Names of 1 and 15 bytes, and a 15-byte prefix with `*` | `nlink-nft/nlmsg.rs` | `Ok`, and the bytes do not change |
| Name of 16 bytes, and a 16-byte prefix with `*` | `nlink-nft/nlmsg.rs` | `InvalidSpec` |
| Empty name, bare `*`, and a name with NUL | `nlink-nft/nlmsg.rs` | `InvalidSpec` |
| `eth0\n`, `a b`, `a/b`, `a:b`, a name with `0x0B`, `.` and `..` | `nlink-nft/nlmsg.rs` | `InvalidSpec` |
| Prefixes `a b*`, `a/b*` and `a:b*` | `nlink-nft/nlmsg.rs` | `InvalidSpec` |
| Prefixes `.*` and `..*`, and the name `a.b` | `nlink-nft/nlmsg.rs` | `Ok` |
| `put_ifname` with a 16-byte name | `nlink-nft/nlmsg.rs` | Panics (`#[should_panic]`) |
| Multi-byte UTF-8 name above 15 bytes | `nlink-nft/nlmsg.rs` | `InvalidSpec`, no panic |
| `add_rule` with `MatchL4ProtoSet`, then an invalid name | `nlink-nft/lib.rs` | `InvalidSpec`, and the batch bytes equal those of an untouched batch |
| Invalid name in `MatchIifName` and in `MatchOifName` | `nlink-nft/lib.rs` | `InvalidSpec` for both |
| `grow_sndbuf_capped(1000)` on a new socket | `nlink-core/socket.rs` | The buffer size does not change |
| `grow_sndbuf_capped` above the current size | `nlink-core/socket.rs` | The buffer grows |

The request of 1000 bytes reproduces the shrink without root. A direct `SO_SNDBUF` call reduces the buffer from 212992 to 4608 bytes. The growth test needs `wmem_default` below 2 x `wmem_max`, like the existing test `reserve_sndbuf_grows_only_when_needed`.

### Integration and end-to-end tests
| Test | Suite | Acceptance criterion |
|---|---|---|
| `add_rule` with a 21-byte name, then a valid rule in the same batch | `netns_e2e.rs` | The first returns `InvalidSpec`. `commit` returns `Ok`, and 1 rule exists. |
| `test_wildcard_ifname_prefix_matches_subinterfaces_only` | `netns_e2e.rs` | Passes with only the `Result` handling changed. |
| `test_batch_larger_than_default_send_buffer` | `netns_e2e.rs` | Passes without changes. It covers the fallback. |
| `test_batch_beyond_wmem_max_needs_initial_userns_root` | `netns_e2e.rs` | Passes without changes. |

Run `./run-tests.sh nlink-core nlink-nft`. No planned test covers the full scenario of defect 2. It needs a changed `wmem_default`, which a `vng` guest permits without a change of the host. The validation note records a manual run.

### Invariant checks
- An installed interface match holds exactly the name or prefix that the caller passed.
- A failed `add_rule` leaves the batch unchanged.
- `reserve_sndbuf` never reduces the send buffer.

### Migration or rollback tests
No stored data changes. An ignored `Result` compiles with an `unused_must_use` warning. `just lint` turns that warning into an error for all Rust callers. No tool compiles the README example, so check it by hand.

## 9. Open Questions

- **non-blocking:** The API break suggests version `0.3.0`. The user decides the version at release time.
- **non-blocking:** Validation of table, chain and set names stays out of scope.

## Validation Note: 2026-12-25

The validation follows [VALIDATE.md](agentic/VALIDATE.md) at commit `1c0afb1`. It found 0 `critical`, 2 `warning` and 5 `note` findings. The user approves all amendments on 2026-12-26, and no finding stays open. A prototype outside the repository covers sections 4.2 and 4.3 before the amendments for W1 and N5.

### Confirmed assumptions

| Assumption | Result |
|---|---|
| The prototype passes the `nlink-core` unit tests and all `nlink-nft` unit and E2E tests | Confirmed |
| A failed `add_rule` leaves the batch bytes unchanged | Confirmed |
| The probe socket and the Netlink socket get the same `SO_SNDBUF` result | Confirmed |
| Defect 2 occurs with `wmem_default` = 4 MiB and `wmem_max` = 212992 in a rootless namespace | Confirmed |
| `add_rule` has 35 callers, all inside `crates/nlink-nft` | Confirmed |
| No other active proposal or plan conflicts with this one | Confirmed |

The run for defect 2 commits 25000, 160000 and 25000 intervals on 1 socket. At `1bd5af1` the third commit returns `EMSGSIZE`. With the prototype it returns `Ok`.

### Findings

| ID | Severity | Section | Finding | Resolution |
|---|---|---|---|---|
| W1 | warning | 4.2 | The rules accept names that the kernel forbids, such as `eth0\n`, `a b`, `a/b`, `a:b`, `.` and `..`. Such a rule never matches, and `commit` returns `Ok`. | Added 2 rules to section 4.2, and tests to section 8. |
| W2 | warning | 5 | A caller that ignores the `Result` still compiles, with a warning. `commit` then installs the other rules without the rejected one. | Added the discard rule to section 4.2, and the risk to section 5. |
| N1 | note | 8 | The proposal stated that a test of defect 2 needs a changed host. | Corrected. |
| N2 | note | 8 | The proposal stated that `cargo clippy` proves all callers. It misses the README example, and an ignored `Result` is only a warning. | Corrected. |
| N3 | note | 4.2 | The reason for the NUL rule was wrong. | Corrected. |
| N4 | note | 5 | If the process has no free file descriptor, the buffer does not grow. The current code grows it. | Added the cost to section 5. |
| N5 | note | 4.2 | The behavior of `put_ifname` in a release build is not defined when the precondition fails. | Section 4.2 requires `assert!`. |
