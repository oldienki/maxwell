# Testing Notes

This document describes the test workflow via [Justfile](Justfile) and [run-tests.sh](run-tests.sh), the required structure and flags for crate-level `run-tests.sh` scripts, and the workspace integration test topology.

## 1. Quick Start (`Justfile` and Root `run-tests.sh`)

Plain `cargo test --workspace` fails network-namespace integration tests on an unprivileged host because creating `dummy` links, `HTB` qdiscs, and `nf_tables` rules requires `CAP_NET_ADMIN`. Use `just test` or `./run-tests.sh` instead:

```bash
# Run the full verification suite (same as ./run-tests.sh)
just test

# Format check and strict clippy lint
just fmt-check
just lint

# Run unit tests only across the workspace (no netns or root needed)
./run-tests.sh -u

# Run integration tests only across crates that define integration targets
./run-tests.sh -i

# Run all crate-level run-tests.sh scripts
./run-tests.sh --all

# Test specific package(s) or crate directory name(s)
./run-tests.sh nlink-tc qos-pool

# Run tests inside an ephemeral virtme-ng kernel VM instead of unshare -Urn
./run-tests.sh --safe nlink-tc
```

### `Justfile` Recipes

| Recipe | Command | Purpose |
| :--- | :--- | :--- |
| `just test` | `./run-tests.sh` | Runs unit and rootless netns integration tests across all workspace crates. |
| `just fmt` | `cargo fmt --all` | Formats all Rust code in the workspace. |
| `just fmt-check` | `cargo fmt --all -- --check` | Verifies formatting without modifying files. |
| `just lint` | `cargo clippy --all-targets --all-features -- -D warnings` | Runs clippy with warnings treated as errors. |
| `just check` | `cargo publish --workspace --dry-run --allow-dirty` | Dry-runs crate packaging across workspace members. |
| `just publish` | `test lint` -> `cargo build --release --all-features` -> `git-cargo-publish` | Publishes verified crates. |

---

## 2. Workspace Test Inventory and E2E Topology

| Crate | Package Name | Custom Runner | Suites | Kernel / CLI Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| `crates/nlink-core` | `nlink-core` | — | Unit (`--lib`) | None |
| `crates/nlink-tc` | `nlink-tc` | [crates/nlink-tc/run-tests.sh](crates/nlink-tc/run-tests.sh) | Unit (`--lib`), E2E [netns_htab.rs](crates/nlink-tc/tests/netns_htab.rs) | `unshare -Urn`, `ip`, `tc`, `dummy`, `sch_htb`, `sch_fq_codel` |
| `crates/qos-pool` | `qos-pool` | [crates/qos-pool/run-tests.sh](crates/qos-pool/run-tests.sh) | Unit (`--lib`), E2E [netns_pool.rs](crates/qos-pool/tests/netns_pool.rs) | `unshare -Urn`, `ip`, `tc`, `dummy`, `sch_htb`, `sch_fq_codel` |
| `crates/nlink-nft` | `nlink-nft` | [crates/nlink-nft/run-tests.sh](crates/nlink-nft/run-tests.sh) | Unit (`--lib`), E2E [netns_e2e.rs](crates/nlink-nft/tests/netns_e2e.rs) (`--include-ignored` in netns) | `unshare -Urn`, `ip`, `nft`, `nf_tables` |
| `crates/core` | `maxwell-core` | — | Unit (`--lib`) | None |
| `crates/wildcard-dns` | `wildcard-dns` | — | Unit (`--lib`) | None |

### Topology and Timing Expectations

- **Single-threaded netns execution:** Integration tests run with `--test-threads=1` inside one shared `unshare -Urn` user + network namespace per crate invocation because tests create fixed `dummy` link names (`dummy-tc0`, `dummy-mon0`, `dummy-lan`, `dummy-wan0`, `dummy-wan1`).
- **Pre-test link cleanup:** RAII `DummyIface::create` guards run `ip link del <name>` before `ip link add <name> type dummy` to clear any leftover link; `Cannot find device "<name>"` on stderr during setup is expected.
- **Timing in `netns_pool.rs`:** Uses short deterministic intervals (`gc_interval = 80ms`, `idle_grace = 250ms`, `reconcile_interval = 120ms`) and `wait_until` polling (25 ms step, 3 s deadline) for `TcMonitor` recovery and GC passes.
- **No external mock daemon:** Tests exercise live Linux kernel netlink (`NETLINK_ROUTE` / `NETLINK_NETFILTER`) rather than mocked kernel state.

---

## 3. Root Runner (`./run-tests.sh`)

[run-tests.sh](run-tests.sh) orchestrates tests across workspace packages discovered via `cargo metadata --no-deps --format-version 1`.

### CLI Arguments and Flags

| Argument / Flag | Meaning | Notes |
| :--- | :--- | :--- |
| `[PACKAGE...]` | Workspace package name or crate directory basename (e.g. `nlink-tc`, `core`) | Unknown names print available packages and exit `2`. Cannot combine with `--all`. |
| `--all` | Run `<pkg_dir>/run-tests.sh` in every package that has one | Exits `2` if combined with explicit `PACKAGE` names. Exits `1` if no scripts exist. |
| `-u`, `--units` | Run unit tests only (`--lib --bins`) | Skips packages without unit targets when invoked via Cargo fallback. |
| `-i`, `--integrate`, `--intergate` | Run integration tests only (`--test '*'`) | Skips packages without `"test"` targets when invoked via Cargo fallback. |
| `-a`, `--all-tests` | Run both unit and integration tests | Default when neither `-u` nor `-i` is specified. |
| `-s`, `--safe` | Pre-build test binaries and run them inside `vng --user root --run` | Requires `vng` (`virtme-ng`) in `PATH`. |
| `-h`, `--help` | Print help and exit `0` | — |
| `--` | Stop flag parsing; remaining arguments are `PACKAGE` names | Combined short flags (e.g. `-ui`, `-sa`) are expanded automatically. |

### Dispatch Flow

1. Parses flags and resolves target packages via `cargo metadata --no-deps --format-version 1`.
2. Maps the requested mode (`-u`, `-i`, `-a`, `-s`) to `INNER_FLAGS`.
3. For each selected package:
   - If `<pkg_dir>/run-tests.sh` exists, runs `bash "$dir/run-tests.sh" "${INNER_FLAGS[@]}"`.
   - Otherwise calls `run_cargo_pkg`, running `cargo test -p "$name" --all-features "${target_args[@]}"` (or running pre-built executables inside `vng` when `-s` is set).

---

## 4. Crate-Level `run-tests.sh` Requirements

Every crate that requires rootless network-namespace or VM isolation (`crates/nlink-tc`, `crates/qos-pool`, `crates/nlink-nft`) provides a `crates/<pkg>/run-tests.sh` following this contract.

### Required Flags

Crate-level `run-tests.sh` scripts **must** accept the same flags as the root runner **except `--all`**:

- `-u`, `--units`: run unit tests only (`--lib --bins`).
- `-i`, `--integrate`, `--intergate`: run integration tests only (`--test '*'`).
- `-a`, `--all-tests`: run both unit and integration tests (default when neither `-u` nor `-i` is passed).
- `-s`, `--safe`: run pre-compiled test binaries inside an ephemeral `virtme-ng` VM (`vng --user root --run`).
- `-h`, `--help`: print usage and exit `0`.
- Combined short flags (e.g. `-ui`, `-sa`) **must** expand before the option `case` loop.
- Any unknown flag **including `--all`** **must** print an error to stderr and exit with code `2`.

### Required Structure and Execution Modes

Every crate `run-tests.sh` follows five ordered stages:

1. **Strict header & working directory:**
   ```bash
   #!/usr/bin/env bash
   set -euo pipefail

   SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
   cd "$SCRIPT_DIR"
   ```
2. **Short-flag expansion & CLI parsing:**
   Expands `^-[a-zA-Z]{2,}$` clusters, sets `RUN_UNITS`, `RUN_INTEGRATE`, and `SAFE_MODE`, defaults to both `RUN_UNITS=1` and `RUN_INTEGRATE=1` if neither `-u` nor `-i` is provided, and maps targets to `CARGO_TARGET_ARGS`:
   - `RUN_UNITS=1 && RUN_INTEGRATE=0` -> `(--lib --bins)`
   - `RUN_UNITS=0 && RUN_INTEGRATE=1` -> `(--test '*')`
   - Both `1` -> `()` (all targets)
   - *Optional integration guard (used in [crates/nlink-nft/run-tests.sh](crates/nlink-nft/run-tests.sh)):* query `cargo metadata` for `"test"` target kinds; if none exist, exit `0` with a skip notice when `-i` alone was passed, or clear `RUN_INTEGRATE=0` when `-a` was passed so `cargo test --test '*'` does not error.
3. **Safe VM mode (`SAFE_MODE=1`):**
   - Verifies `vng` exists in `PATH`.
   - Compiles binaries on the host (`cargo test -p <pkg> --all-features "${CARGO_TARGET_ARGS[@]}" --no-run --message-format=json`) because `virtme-ng` mounts the host filesystem read-only.
   - Builds a base64-encoded shell script that sets `PATH="$PATH:/usr/sbin:/sbin"`, runs `ip link set lo up`, and invokes each test binary with `--nocapture --test-threads=1`.
   - *Send buffer step (only [crates/nlink-nft/run-tests.sh](crates/nlink-nft/run-tests.sh)):* sets `wmem_max` to 212992 and `wmem_default` to 4 MiB in the guest. It then runs `test_oversized_batch_does_not_shrink_send_buffer` inside `unshare -Urn` with `NLINK_NFT_LARGE_WMEM=1`. The test skips itself in every other mode. Host values do not change.
   - Executes `vng --user root "${RUN_ARGS[@]}" --exec ...`, honoring optional `VNG_KERNEL=/path/to/vmlinuz` and printing a readability hint if `/boot/vmlinuz-$(uname -r)` is mode `0600`.
4. **Units-only host mode (`RUN_INTEGRATE=0`):**
   - Executes `cargo test -p <pkg> --all-features "${CARGO_TARGET_ARGS[@]}" -- --nocapture` directly without creating namespaces.
5. **Rootless user+network namespace mode (`RUN_INTEGRATE=1`, `SAFE_MODE=0`):**
   - Pre-compiles on the host (`cargo test -p <pkg> --all-features "${CARGO_TARGET_ARGS[@]}" --no-run`) so the isolated namespace does not spend build time.
   - Re-execs inside `unshare -Urn`:
     ```bash
     exec unshare -Urn bash -c '
         export PATH="$PATH:/usr/sbin:/sbin"
         ip link set lo up
         cargo test -p <pkg> --all-features "$@" -- --nocapture --test-threads=1
     ' _ "${CARGO_TARGET_ARGS[@]}"
     ```

---

## 5. Host Requirements and Troubleshooting

- **Tools in `PATH`:** `iproute2` (`ip`, `tc`), `util-linux` (`unshare`), `python3`, and `nftables` (`nft` for `nlink-nft` E2E tests). Scripts prepend/append `/usr/sbin:/sbin` automatically.
- **Unprivileged user namespaces:** `unshare -Urn` requires AppArmor/sysctl user-namespace permissions on the host without `sudo`.
- **Kernel features:** `dummy`, `sch_htb`, `sch_fq_codel`, and `nf_tables` modules or built-ins.
- **`--safe` kernel permission error:** On Ubuntu/Debian hosts where `/boot/vmlinuz-$(uname -r)` has mode `0600`, either pass `VNG_KERNEL=/path/to/readable-vmlinuz` or grant read permission to `/boot/vmlinuz-$(uname -r)`.
