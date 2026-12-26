# Architecture Proposal: `nlink-core` Shared Netlink Crate
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Antigravity (agent session)
- **Created:** 2026-12-25
- **Status:** implemented
- **Implemented:** 2026-12-25

## 1. Summary

This proposal introduces a shared workspace crate, `nlink-core` (`crates/nlink-core`), for low-level Linux Netlink framing, parsing, error decoding, and socket I/O. Both [nlink-nft](crates/nlink-nft/Cargo.toml) and [nlink-tc](crates/nlink-tc/Cargo.toml) migrate onto `nlink-core` to eliminate duplicated `unsafe` FFI and TLV code. `nlink-core` exposes a synchronous `NetlinkSocket` by default and an asynchronous `AsyncNetlinkSocket` behind an optional `tokio` feature flag. As part of the migration, `nlink-tc` enables `NETLINK_CAP_ACK` and exposes decoded `NETLINK_EXT_ACK` strings through `TcError::Kernel`.

## 2. Motivation

`nlink-nft` and `nlink-tc` currently implement parallel low-level Netlink stacks with overlapping code and asymmetric feature coverage:

- **Duplicated message builders:** [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs) (`MsgBuilder`, `align4`) and [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs) (`NlMsgBuilder`, `nla_align`) independently implement `nlmsghdr` framing, 4-byte alignment, flat `nlattr` encoding, NUL-terminated string attributes, and nested TLV containers.
- **Asymmetric response parsing:** [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs) provides bounds-checked `NlMsgIter`, `NlaIter`, `parse_cstr`, and `read_pod`. [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs) parses `nlmsghdr` and `nlattr` frames with manual byte-offset loops.
- **Unused `NETLINK_EXT_ACK` in `nlink-tc`:** [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs) enables `NETLINK_EXT_ACK` on the socket, yet `execute_ack_batch` and `get_link_by_name` read only the 4-byte `errno` and discard extended kernel diagnostics. Meanwhile, [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs) already implements `parse_ext_ack` with `NLM_F_CAPPED` and `NLM_F_ACK_TLVS` support. [ARCHITECTURE.md](docs/ARCHITECTURE.md) Section 7 explicitly lists this missing `NLMSG_EXT_ACK` decoding in `nlink-tc` as architectural debt.
- **Repeated `unsafe` socket FFI:** Both crates repeat `libc::socket`, `libc::setsockopt`, `libc::bind`, `OwnedFd::from_raw_fd`, and `send`/`recv` syscalls, plus Netlink UAPI flag constants.
- **Future Netlink crates:** Adding future Netlink clients (such as `nfqueue` or `conntrack`) would copy this boilerplate a third time without a shared base crate.

## 3. Current Architecture

The workspace manifest [Cargo.toml](Cargo.toml) contains five crates on Rust edition 2024: `maxwell-core`, `wildcard-dns`, `nlink-tc`, `nlink-nft`, and `qos-pool`. ([ARCHITECTURE.md](docs/ARCHITECTURE.md) dates from 2026-12-06 and predates `nlink-nft` and `qos-pool`.)

- `nlink-nft` ([crates/nlink-nft/Cargo.toml](crates/nlink-nft/Cargo.toml)) depends only on `libc` and `thiserror`. It owns a synchronous `NftSocket` over `NETLINK_NETFILTER`, a local `MsgBuilder` in [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs), and `parse_ext_ack` in [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs).
- `nlink-tc` ([crates/nlink-tc/Cargo.toml](crates/nlink-tc/Cargo.toml)) depends on `libc`, `thiserror`, and `tokio`. It owns async `TcSocket` and `TcMonitor` over `tokio::io::unix::AsyncFd<OwnedFd>` on `NETLINK_ROUTE`, plus `NlMsgBuilder`, `NlMsgIter`, and `NlaIter` in [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs).
- `qos-pool` ([crates/qos-pool/Cargo.toml](crates/qos-pool/Cargo.toml)) consumes `nlink-tc` and matches `TcError::Kernel { code: 16, .. }` in [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs).

```mermaid
flowchart TD
    NFT["nlink-nft (sync, no tokio)"] --> NFT_MSG["nlmsg.rs: MsgBuilder + align4"]
    NFT --> NFT_SOCK["socket.rs: NftSocket + parse_ext_ack + manual loops"]
    NFT --> NFT_PROTO["proto.rs: NLMSG/NLM/NLA + nft constants"]

    TC["nlink-tc (async, tokio)"] --> TC_NL["netlink.rs: NlMsgBuilder + NlMsgIter + NlaIter + read_pod"]
    TC --> TC_SOCK["socket.rs: TcSocket + TcMonitor + open_rtnetlink_socket"]
    TC --> TC_ERR["error.rs: TcError (errno only, no ext_ack)"]

    QOS["qos-pool"] --> TC
```

## 4. Proposed Changes

Extract the transport-neutral Netlink framing, parsing, ExtAck decoding, and socket primitives into `crates/nlink-core`. Keep protocol-specific transaction loops (`NftBatch`, `TcSocket` dump/batch loops, `TcMonitor` event decoding) inside `nlink-nft` and `nlink-tc`.

### Structural Changes

1. **Workspace manifest ([Cargo.toml](Cargo.toml)):**
   - Add `"crates/nlink-core"` to `[workspace].members`.
   - Add `nlink-core = { path = "crates/nlink-core", version = "0.1.7" }` to `[workspace.dependencies]`.
2. **New publishable crate (`crates/nlink-core`):**
   - `crates/nlink-core/Cargo.toml`: inherits `version`, `edition`, `authors`, `license`, `repository` from `[workspace.package]`. Declares `libc` and `thiserror` as required dependencies, `tokio = { workspace = true, optional = true }`, and `[features] default = []` plus `tokio = ["dep:tokio"]`.
   - `crates/nlink-core/src/consts.rs`: shared Netlink UAPI constants (`NETLINK_EXT_ACK`, `NETLINK_CAP_ACK`, `NLMSG_ERROR`, `NLMSG_DONE`, `NLM_F_REQUEST`, `NLM_F_ACK`, `NLM_F_CREATE`, `NLM_F_REPLACE`, `NLM_F_APPEND`, `NLM_F_DUMP`, `NLM_F_CAPPED`, `NLM_F_ACK_TLVS`, `NLA_F_NESTED`, `NLA_TYPE_MASK`, `NLMSGERR_ATTR_MSG`, `NLMSGERR_ATTR_OFFS`).
   - `crates/nlink-core/src/error.rs`: `NlError` and `ExtAck`.
   - `crates/nlink-core/src/msg.rs`: `align4` and `NlMsgBuilder`.
   - `crates/nlink-core/src/parse.rs`: `NlMsgIter`, `NlaIter`, `parse_cstr`, `read_pod`, `parse_nlmsg_error`, and `parse_ext_ack`.
   - `crates/nlink-core/src/socket.rs`: `SocketConfig`, `open_netlink_socket`, synchronous `NetlinkSocket`, and `#[cfg(feature = "tokio")]` `AsyncNetlinkSocket`.
   - `crates/nlink-core/src/lib.rs`: crate docs and flat public re-exports.
   - `crates/nlink-core/README.md`: short crate overview for crates.io packaging.
3. **`nlink-nft` refactoring ([crates/nlink-nft](crates/nlink-nft/Cargo.toml)):**
   - Add `nlink-core = { workspace = true }` (default features, zero `tokio`).
   - Remove duplicated base constants from [crates/nlink-nft/src/proto.rs](crates/nlink-nft/src/proto.rs) and import them from `nlink_core`.
   - Trim [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs) into a thin extension trait or helper functions over `nlink_core::NlMsgBuilder` for `begin_nfmsg`, `put_ifname`, and `put_ifname_pattern`.
   - Refactor [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs) to wrap `nlink_core::NetlinkSocket`, iterate replies with `NlMsgIter`, and decode errors with `parse_nlmsg_error`.
4. **`nlink-tc` refactoring ([crates/nlink-tc](crates/nlink-tc/Cargo.toml)):**
   - Add `nlink-core = { workspace = true, features = ["tokio"] }`.
   - Remove generic Netlink framing and iterators from [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs), keeping only `IFLA_IFNAME`, `IFLA_MTU`, `TCA_KIND`, and `TCA_OPTIONS` (or inline them into `socket.rs`).
   - Refactor `TcSocket` and `TcMonitor` in [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs) to wrap `nlink_core::AsyncNetlinkSocket`, enable `NETLINK_CAP_ACK`, and decode `NLMSG_ERROR` via `parse_nlmsg_error`.
   - Update `TcError` in [crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs) to store `ext_ack: Option<String>` on `TcError::Kernel` and convert `NlError::Malformed` cleanly.

### Data and Type Changes

- **`nlink_core::NlError`:**
  ```rust
  #[derive(Debug, thiserror::Error)]
  pub enum NlError {
      #[error("netlink I/O error: {0}")]
      Io(#[from] io::Error),
      #[error("netlink socket buffer overrun (ENOBUFS)")]
      Overrun,
      #[error("malformed netlink message: {0}")]
      Malformed(&'static str),
  }
  ```
- **`nlink_core::ExtAck`:**
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct ExtAck {
      pub errno: i32,
      pub offset: Option<u32>,
      pub msg: Option<String>,
  }
  ```
  `parse_nlmsg_error(hdr: &libc::nlmsghdr, payload: &[u8]) -> Result<Option<ExtAck>, NlError>` reads `err: i32` from `payload[..4]` (`NlMsgIter` yields bytes after the 16-byte `nlmsghdr`). When `err == 0`, it returns `Ok(None)`. When `err != 0`, it converts `-err` to a positive `errno` and passes `&payload[4..]` (the echoed request header followed by ExtAck TLVs) to `parse_ext_ack` to decode `NLMSGERR_ATTR_MSG` and `NLMSGERR_ATTR_OFFS` when `NLM_F_ACK_TLVS` is set.
- **`nlink_core::NlMsgBuilder`:**
  Unifies both builders with `new()`, `with_capacity(cap)`, `into_vec()`, `begin_msg(msg_type, flags, seq, pid)`, `end_msg(start)`, `set_flags(start, add_flags)`, `put_bytes(bytes)`, `put_pod<T: Copy>(&T)`, `put_attr(attr_type, payload)`, `put_attr_pod<T: Copy>(attr_type, &T)`, `put_attr_strz(attr_type, &str)`, `put_u16_be`, `put_u32_be`, `put_u64_be`, `begin_nested(attr_type)`, and `end_nested(start)`.
- **`nlink_core::SocketConfig`:**
  ```rust
  #[derive(Debug, Clone, Copy, Default)]
  pub struct SocketConfig {
      pub groups: u32,
      pub rcvbuf_bytes: Option<i32>,
      pub ext_ack: bool,
      pub cap_ack: bool,
  }
  ```
  Provides `SocketConfig::request()` (`ext_ack: true`, `cap_ack: true`, `groups: 0`, `rcvbuf_bytes: None`), `SocketConfig::monitor(groups, rcvbuf_bytes)` (`ext_ack: false`, `cap_ack: false`), and builder-style methods `.with_groups(...)` and `.with_rcvbuf(...)`.
- **`nlink_nft::NftError` (public API unchanged):**
  Keep `NftError` variants unchanged by implementing `From<NlError> for NftError`: map `NlError::Io(e)` to `NftError::Io(e)`, `NlError::Overrun` to `NftError::Io(io::Error::from_raw_os_error(libc::ENOBUFS))`, and `NlError::Malformed(msg)` to `NftError::Io(io::Error::new(io::ErrorKind::InvalidData, msg))`.
- **`nlink_tc::TcError::Kernel` (public API change):**
  ```rust
  Kernel {
      code: i32,
      ext_ack: Option<String>,
      #[source]
      source: io::Error,
  }
  ```
  Format `Display` via a small helper (without allocating or leaking) so `Some(msg)` renders `kernel netlink error (errno {code}): {msg}` and `None` renders `kernel netlink error (errno {code}): {source}`. All existing `is_no_device()`, `is_missing_object()`, and `is_not_found()` methods remain unchanged.

### Concurrency and State Changes

- **`NetlinkSocket` (sync):** Holds `fd: OwnedFd` and `seq: u32` (not `Sync`; mutated via `&mut self` for `next_seq()`, matching current `NftSocket`). Sends via `libc::sendto` to kernel `sockaddr_nl` (`nl_pid = 0`) and receives via `libc::recv`.
- **`AsyncNetlinkSocket` (`feature = "tokio"`):** Holds `fd: AsyncFd<OwnedFd>` and `seq: AtomicU32` (`Send + Sync`). Exposes `open(protocol, config)`, `next_seq(&self) -> u32`, `send(&self, payload: &[u8]) -> Result<(), NlError>`, and `recv(&self, buf: &mut [u8]) -> Result<usize, NlError>`. `recv` maps `libc::ENOBUFS` to `NlError::Overrun`, so both `TcMonitor` and `TcSocket` surface `TcError::Overrun` on kernel buffer overrun (previously `TcSocket` returned `TcError::Io(ENOBUFS)`). `send` and `recv` are cancellation-safe because dropping the future before `try_io` executes no partial datagram I/O.
- **Request serialization stays in `TcSocket`:** `TcSocket` keeps its `io_lock: tokio::sync::Mutex<()>` because `TcMonitor` does not need a mutex and `NftSocket` uses `&mut self`.

### Integration Changes

- **Kernel `NETLINK_CAP_ACK` on `nlink-tc`:** Enabling `NETLINK_CAP_ACK` on `TcSocket` instructs the kernel to echo only the 16-byte `nlmsghdr` in error replies instead of the entire original request (which can exceed 2 KiB for HTB rate tables), reducing kernel-to-user copy size and ensuring `parse_ext_ack` finds `NLM_F_CAPPED` offsets cleanly.
- **Publishing order:** `nlink-core` is a publishable crate. `cargo publish --workspace --dry-run` (via `just check`) must validate `nlink-core`, `nlink-nft`, and `nlink-tc` together.

```mermaid
flowchart TD
    CORE["nlink-core (libc, thiserror, optional tokio)"]
    CORE --> CONSTS["consts.rs: NLMSG / NLM / NLA / EXT_ACK"]
    CORE --> MSG["msg.rs: align4 + NlMsgBuilder"]
    CORE --> PARSE["parse.rs: NlMsgIter + NlaIter + read_pod + parse_ext_ack"]
    CORE --> SOCK["socket.rs: NetlinkSocket + AsyncNetlinkSocket (feature = tokio)"]

    NFT["nlink-nft (default features, no tokio)"] --> CORE
    TC["nlink-tc (features = tokio)"] --> CORE
    QOS["qos-pool"] --> TC
```

## 5. Trade-offs

### Benefits
- **Single `unsafe` Netlink boundary:** Consolidates raw socket syscalls, `OwnedFd` wrapping, `AsyncFd::register`, and `read_pod`/`put_pod` into one audited crate.
- **Zero-Tokio preserved for `nlink-nft`:** Optional `tokio` feature keeps `nlink-nft` free of async runtime dependencies and build overhead.
- **Better error diagnostics in `nlink-tc`:** `TcError::Kernel` surfaces kernel `NETLINK_EXT_ACK` strings instead of raw `errno` descriptions.
- **Safer parsing in `nlink-nft`:** Replaces manual byte-offset loops with bounds-checked `NlMsgIter` and `NlaIter`.
- **Reusable base:** Future `nlink-*` crates can build directly on `nlink-core`.

### Costs and Risks
- **Extra crate in workspace and crates.io release chain:** `nlink-core` must be published before `nlink-nft` and `nlink-tc`. Mitigation: `just bump-version` and `just check` already manage all workspace path dependencies uniformly.
- **Minor breaking change to `TcError::Kernel`:** Adding `ext_ack: Option<String>` breaks external callers that destructure `TcError::Kernel { code, source }` without `..`. Mitigation: both `nlink-tc` and `qos-pool` are `0.1.x`, and all in-workspace matches already use `..`.
- **Feature-flag compilation drift:** Code under `#[cfg(feature = "tokio")]` or without it can break if tested only with `--all-features`. Mitigation: test both `--no-default-features` and `--all-features` in CI and local checks.

### Alternatives Considered
- **Sync-only `nlink-core` (leaving `AsyncFd` in `nlink-tc`):** Rejected because future async Netlink crates (such as a route or conntrack monitor) would duplicate the `AsyncFd` `WouldBlock`/`ENOBUFS` retry loop.
- **Async-first `nlink-core` (migrating `nlink-nft` to `tokio`):** Rejected because `nlink-nft` commits atomic ruleset batches synchronously and intentionally avoids a `tokio` dependency.
- **Adopting external `netlink-sys` / `netlink-packet-core`:** Rejected because Maxwell targets minimal binary size and explicit zero-overhead wire control on OpenWrt routers.

## 6. Implementation Plan

Execute this proposal using the Standard change plan tier in `project/PLAN_nlink_core_crate.md` under [WORKFLOW.md](agentic/WORKFLOW.md). It triggers two High-Risk Categories: public API change (`TcError::Kernel` and new workspace crate) and concurrency/shared state (`AsyncNetlinkSocket` `Send + Sync` readiness I/O).

### Phase 1: Create `crates/nlink-core`
- **Goal:** Add the `nlink-core` crate to the workspace with full unit test coverage for both default and `tokio` feature sets.
- **Files to touch:**
  - [Cargo.toml](Cargo.toml)
  - `crates/nlink-core/Cargo.toml`
  - `crates/nlink-core/README.md`
  - `crates/nlink-core/src/{lib,consts,error,msg,parse,socket}.rs`
- **Approach:**
  1. Register `crates/nlink-core` in `[workspace].members` and `[workspace.dependencies]` in [Cargo.toml](Cargo.toml).
  2. Implement `consts.rs`, `error.rs`, `msg.rs`, and `parse.rs` by combining the best parts of [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs), [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs), and [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs).
  3. Implement `open_netlink_socket(protocol: i32, nonblock: bool, cfg: SocketConfig) -> io::Result<OwnedFd>` in `socket.rs` with explicit `// SAFETY:` comments on every `unsafe` block.
  4. Wrap `OwnedFd` in synchronous `NetlinkSocket` (unconditional) and `AsyncNetlinkSocket` (`#[cfg(feature = "tokio")]`, using `AsyncFd::register`).
  5. Add inline unit tests for `align4`, `NlMsgBuilder` nested attributes and `set_flags`, `NlMsgIter`/`NlaIter` valid and truncated inputs, `read_pod`, `parse_cstr`, and `parse_nlmsg_error` (both capped and uncapped ExtAck, plus `err == 0` ACK).
- **Tips and hints:**
  - Verify both feature configurations explicitly: `cargo test -p nlink-core --no-default-features` and `cargo test -p nlink-core --all-features`.
  - Check `cargo clippy -p nlink-core --no-default-features -- -D warnings` to catch unused imports or dead code when `tokio` is disabled.
  - In `parse_nlmsg_error`, slice `&payload[4..]` (past the 4-byte `i32` error code) before calling `parse_ext_ack`.
  - Use `libc::sendto` with a zeroed `sockaddr_nl { nl_family: AF_NETLINK, .. }` on `NetlinkSocket::send` (matching `nlink-nft`) and `libc::send` on `AsyncNetlinkSocket::send` (matching `nlink-tc`), or `sendto` on both for consistency.
- **References:**
  - [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs) (`align4`, `MsgBuilder`)
  - [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs) (`NftSocket::open`, `parse_ext_ack`)
  - [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs) (`NlMsgBuilder`, `NlMsgIter`, `NlaIter`, `read_pod`, `parse_cstr`)
  - [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs) (`open_rtnetlink_socket`, `AsyncFd` `try_io` loops)

### Phase 2: Migrate `nlink-nft` to `nlink-core`
- **Goal:** Replace duplicated framing, parsing, ExtAck, and socket code in `nlink-nft` with `nlink-core` while preserving zero `tokio` dependencies and identical public API.
- **Files to touch:**
  - [crates/nlink-nft/Cargo.toml](crates/nlink-nft/Cargo.toml)
  - [crates/nlink-nft/src/proto.rs](crates/nlink-nft/src/proto.rs)
  - [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs)
  - [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs)
  - [crates/nlink-nft/src/lib.rs](crates/nlink-nft/src/lib.rs)
- **Approach:**
  1. Add `nlink-core = { workspace = true }` to [crates/nlink-nft/Cargo.toml](crates/nlink-nft/Cargo.toml).
  2. Remove duplicated `NLMSG_*`, `NLM_F_*`, `NLA_F_*`, `NETLINK_EXT_ACK`, `NETLINK_CAP_ACK`, and `NLMSGERR_ATTR_*` constants from [crates/nlink-nft/src/proto.rs](crates/nlink-nft/src/proto.rs) and re-import from `nlink_core`.
  3. Replace `MsgBuilder` in [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs) with a wrapper or extension trait on `nlink_core::NlMsgBuilder` providing `begin_nfmsg`, `put_ifname`, and `put_ifname_pattern`.
  4. Replace raw `OwnedFd` and manual parsing loops in [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs) with `nlink_core::NetlinkSocket`, `NlMsgIter`, and `parse_nlmsg_error`.
  5. Preserve `NftError::Kernel { errno, offset, ext_ack }` semantics (falling back to `io::Error::from_raw_os_error(errno).to_string()` when `ExtAck.msg` is `None`).
- **Tips and hints:**
  - Run `cargo tree -p nlink-nft` and confirm `tokio` does not appear anywhere in its dependency tree.
  - Wrapping `nlink_core::NlMsgBuilder` in a thin `pub(crate) struct MsgBuilder(NlMsgBuilder)` in `crates/nlink-nft/src/nlmsg.rs` with forwarding methods (`put_str`, `into_bytes`, etc.) avoids churning 25+ call sites in [crates/nlink-nft/src/lib.rs](crates/nlink-nft/src/lib.rs).
  - Keep `test_put_ifname_pattern_triad` in `crates/nlink-nft/src/nlmsg.rs`.
  - Run `./run-tests.sh nlink-nft` to verify both unit tests and `tests/netns_e2e.rs` inside `unshare -Urn`.
- **References:**
  - [crates/nlink-nft/src/lib.rs](crates/nlink-nft/src/lib.rs) (`NftBatch`)
  - [crates/nlink-nft/tests/netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs)

### Phase 3: Migrate `nlink-tc` to `nlink-core` and Wire `ExtAck`
- **Goal:** Replace duplicated framing, parsing, and async socket code in `nlink-tc` with `nlink-core` (`features = ["tokio"]`), enable `NETLINK_CAP_ACK`, and expose `ext_ack` on `TcError::Kernel`.
- **Files to touch:**
  - [crates/nlink-tc/Cargo.toml](crates/nlink-tc/Cargo.toml)
  - [crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs)
  - [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs) (remove or shrink to rtnetlink constants)
  - [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs)
  - [crates/nlink-tc/src/lib.rs](crates/nlink-tc/src/lib.rs)
- **Approach:**
  1. Add `nlink-core = { workspace = true, features = ["tokio"] }` to [crates/nlink-tc/Cargo.toml](crates/nlink-tc/Cargo.toml).
  2. Extend `TcError::Kernel` in [crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs) with `ext_ack: Option<String>` and add `TcError::from_ext_ack(ack: ExtAck)` plus `From<NlError> for TcError`.
  3. Replace `fd: AsyncFd<OwnedFd>` and `seq: AtomicU32` in `TcSocket` and `TcMonitor` with `sock: AsyncNetlinkSocket`. Configure `TcSocket` with `SocketConfig::request().with_rcvbuf(1024 * 1024)` and `TcMonitor` with `SocketConfig::monitor((libc::RTMGRP_LINK | libc::RTMGRP_TC) as u32, 2 * 1024 * 1024)`.
  4. Replace `read_pod::<i32>` on `NLMSG_ERROR` in `execute_ack_batch`, `get_link_by_name`, `has_htb_root`, and `dump_htb_classes_with_parent` with `parse_nlmsg_error(&hdr, payload)?`.
  5. Remove duplicated `NlMsgBuilder`, `NlMsgIter`, `NlaIter`, `parse_cstr`, and `read_pod` from `nlink-tc`.
- **Tips and hints:**
  - In `get_link_by_name`, check `ack.errno == libc::ENODEV` to return `Ok(None)` before returning `Err(TcError::from_ext_ack(ack))`.
  - In `TcError` `Display`, format `ext_ack` cleanly without duplicating the errno prefix; add unit tests for both `ext_ack: Some(...)` and `ext_ack: None`.
  - Run `./run-tests.sh nlink-tc qos-pool` to confirm HTB lifecycle and pool reconciliation tests pass unchanged.
- **References:**
  - [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs) (`TcSocket`, `TcMonitor`)
  - [crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs) (`TcError`)
  - [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs) (`TcError::Kernel` match site)

### Phase 4: Documentation and Workspace Verification
- **Goal:** Update testing documentation and verify formatting, linting, tests, and publish dry-run across the entire workspace.
- **Files to touch:**
  - [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md)
- **Approach:**
  1. Add `crates/nlink-core` (`nlink-core`, unit tests only, no custom `run-tests.sh`) to the inventory table in [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) and update the stale `nlink-nft` row to list [crates/nlink-nft/tests/netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs).
  2. Run `just fmt-check`, `just lint`, `just test`, `cargo test -p nlink-core --no-default-features`, and `just check`.
- **Tips and hints:**
  - `just check` runs `cargo publish --workspace --dry-run --allow-dirty` and verifies that `nlink-core` has valid crates.io metadata (`description`, `license`, `repository`, `readme`) and no missing packaged files.
- **References:**
  - [Justfile](Justfile)
  - [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md)

## 7. Implementation Guidance

### Approach Rationale
- **Thin transport, not a generic Netlink framework:** `nlink-nft` sends a single `NFNL_MSG_BATCH_BEGIN..END` transaction expecting one ACK on the final inner message, while `nlink-tc` mixes multi-ACK batches, `NLM_F_DUMP` streams, and a multicast event socket. Sharing only framing, parsing, ExtAck decoding, and socket I/O eliminates the real duplication without forcing a leaky request-dispatcher abstraction onto both protocols.
- **Optional `tokio` feature:** `nlink-nft` is deliberately synchronous and dependency-light. Gating `AsyncNetlinkSocket` behind `feature = "tokio"` lets `nlink-tc` share the async `AsyncFd` wrapper while `nlink-nft` compiles without Tokio.
- **Enabling `NETLINK_CAP_ACK` on `nlink-tc`:** Without `NETLINK_CAP_ACK`, the kernel echoes the entire failed request inside `NLMSG_ERROR` before the ExtAck TLVs. Enabling `NETLINK_CAP_ACK` caps the echoed payload to 16 bytes (`NLM_F_CAPPED`) and keeps error parsing fast and uniform across both crates.

### Prerequisites
- Linux Netlink framing (`nlmsghdr`, `nlattr`, 4-byte `NLMSG_ALIGN`/`NLA_ALIGN` padding) and `NETLINK_EXT_ACK` / `NETLINK_CAP_ACK` (`NLM_F_CAPPED`, `NLM_F_ACK_TLVS`).
- Rust `OwnedFd` safety invariants and Tokio's `tokio::io::unix::AsyncFd` readiness retry loop (`guard.try_io(...)`).
- Workspace conventions in [RUST_ARCHITECT.md](agentic/rust/RUST_ARCHITECT.md) and rootless netns test execution in [TESTING_NOTES.md](docs/TESTING_NOTES.md).

### Tips and Hints
- Keep all `unsafe` code inside `crates/nlink-core` where possible; `nlink-nft` should require zero `unsafe` blocks after migration, and `nlink-tc` only needs `std::mem::zeroed` (or `Default`) for `libc::ifinfomsg` and `TcMsg`.
- `nlink-tc` uses `TcMsg::default()` (`#[derive(Default)]` is already on `TcMsg`), so zeroed initialization of `TcMsg` does not even need `unsafe`.
- Always check `cargo tree -p nlink-nft` after modifying `Cargo.toml` to verify `tokio` is not pulled in transitively.
- When updating `Cargo.toml` workspace versions later, `just bump-version` automatically updates every `[workspace.dependencies]` entry that has both `path =` and `version =`. Ensure `nlink-core` follows that exact format.

### Reference Material
- [Cargo.toml](Cargo.toml): workspace members, package inheritance, and shared dependency versions.
- [crates/nlink-nft/src/nlmsg.rs](crates/nlink-nft/src/nlmsg.rs): current `nf_tables` message builder and `put_ifname_pattern`.
- [crates/nlink-nft/src/socket.rs](crates/nlink-nft/src/socket.rs): current sync `NftSocket` and reference `parse_ext_ack` implementation.
- [crates/nlink-tc/src/netlink.rs](crates/nlink-tc/src/netlink.rs): current `NlMsgBuilder`, `NlMsgIter`, `NlaIter`, `read_pod`, and `parse_cstr`.
- [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs): current async `TcSocket`, `TcMonitor`, and `AsyncFd` `try_io` loops.
- [crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs): `TcError` definition and error-classification unit tests.
- [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md): root `./run-tests.sh` dispatch and rootless `unshare -Urn` E2E test contract.
- [Justfile](Justfile): standard `fmt-check`, `lint`, `test`, `bump-version`, and `check` recipes.

## 8. Testing Strategy

Testing builds on the existing workspace harness documented in [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md).

- **Unit tests (`nlink-core`):**
  - `align4` boundary values (`0`, `1`, `4`, `5`).
  - `NlMsgBuilder`: `begin_msg`/`end_msg` length patching, `set_flags` OR-ing, `put_attr` padding, `put_attr_strz` trailing NUL, `put_u*_be` big-endian encoding, and nested `NLA_F_NESTED` length patching.
  - `NlMsgIter` and `NlaIter`: multi-message datagrams, 4-byte alignment stepping, and `NlError::Malformed` on truncated headers or out-of-bounds lengths.
  - `parse_nlmsg_error` and `parse_ext_ack`: `err == 0` ACK returns `Ok(None)`, capped (`NLM_F_CAPPED | NLM_F_ACK_TLVS`) and uncapped ExtAck return `errno`, `offset`, and `msg`, and missing `NLM_F_ACK_TLVS` returns `msg: None`.
  - Compile-time `Send + Sync` assertion (`fn assert_send_sync<T: Send + Sync>() {}`) for `AsyncNetlinkSocket` under `#[cfg(feature = "tokio")]`.
  - Run under both `cargo test -p nlink-core --no-default-features` and `cargo test -p nlink-core --all-features`.
- **Unit tests (`nlink-tc` and `nlink-nft`):**
  - Extend [crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs) tests to cover `TcError::from_ext_ack` (with `Some` and `None` messages) and verify `Display` formatting and `is_no_device`/`is_missing_object`/`is_not_found`.
  - Keep existing `nlink-nft` unit tests (`test_put_ifname_pattern_triad` and `lib.rs` tests) green.
- **End-to-end tests (existing rootless netns suites):**
  - `./run-tests.sh nlink-nft` executes [crates/nlink-nft/tests/netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs) against a live Linux `nf_tables` kernel in `unshare -Urn`.
  - `./run-tests.sh nlink-tc` executes [crates/nlink-tc/tests/netns_htab.rs](crates/nlink-tc/tests/netns_htab.rs) against live `rtnetlink` HTB/fq_codel and `TcMonitor` in `unshare -Urn`.
  - `./run-tests.sh qos-pool` executes [crates/qos-pool/tests/netns_pool.rs](crates/qos-pool/tests/netns_pool.rs) to verify downstream compatibility with `TcError::Kernel`.
- **Invariant checks (Acceptance Criteria for `project/PLAN_nlink_core_crate.md`):**
  - `cargo tree -p nlink-nft` contains zero `tokio` dependencies.
  - `cargo check -p nlink-core --no-default-features` and `cargo clippy --all-targets --all-features -- -D warnings` pass with zero warnings.
  - `just test` and `just check` pass cleanly.
- **Migration / API check:**
  - Confirm `crates/qos-pool` compiles without edits against the updated `TcError::Kernel`.

## 9. Open Questions

No blocking open questions remain.

- **Non-blocking:** Should `nlink-core` include a `#[repr(C)]` POD marker trait (e.g., `NlPod`) or keep `T: Copy` on `put_pod`/`read_pod`? Keeping `T: Copy` matches existing `nlink-tc` usage and avoids extra boilerplate, while `read_pod` remains `unsafe` and well-documented.

## Validation Record

- **Validated:** 2026-12-25 (per [VALIDATE.md](agentic/VALIDATE.md))
- **Findings:** `0 critical`, `3 warning`, `4 note`
- **Resolution:** All 7 findings resolved in place:
  - Defined `From<NlError> for NftError` mapping to preserve `NftError` public API (`warning`).
  - Added `concurrency, shared state, or locking` High-Risk Category, cancellation-safety note, and `Send + Sync` compile-time assertion (`warning`).
  - Documented the 4-byte `payload[4..]` offset in `parse_nlmsg_error` (`warning`).
  - Added `SocketConfig::monitor`, documented `TcSocket` `ENOBUFS` -> `Overrun` behavior, noted thin `MsgBuilder` wrapper option for `nlink-nft`, and added stale `TESTING_NOTES.md` row cleanup to Phase 4 (`note`).
- **Remaining open questions:** 0 blocking, 1 non-blocking.
