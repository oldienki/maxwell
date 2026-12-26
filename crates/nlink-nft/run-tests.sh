#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Options:
  -u, --units       Run unit tests only
  -i, --integrate   Run integration tests only
  -a, --all-tests   Run both unit and integration tests (default)
  -s, --safe        Run prebuilt test binaries inside an ephemeral virtme-ng VM (vng --run)
  -h, --help        Show this help message
EOF
}

RUN_UNITS=0
RUN_INTEGRATE=0
SAFE_MODE=0

# Expand combined short flags like -ui, -sa, etc.
ARGS=()
for arg in "$@"; do
    if [[ "$arg" =~ ^-[a-zA-Z]{2,}$ ]]; then
        for ((idx = 1; idx < ${#arg}; idx++)); do
            ARGS+=("-${arg:idx:1}")
        done
    else
        ARGS+=("$arg")
    fi
done

for arg in "${ARGS[@]}"; do
    case "$arg" in
        -u|--units)
            RUN_UNITS=1
            ;;
        -i|--integrate|--intergate)
            RUN_INTEGRATE=1
            ;;
        -a|--all-tests)
            RUN_UNITS=1
            RUN_INTEGRATE=1
            ;;
        -s|--safe)
            SAFE_MODE=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$RUN_UNITS" -eq 0 ] && [ "$RUN_INTEGRATE" -eq 0 ]; then
    RUN_UNITS=1
    RUN_INTEGRATE=1
fi

HAS_INTEGRATE="$(
    cargo metadata --no-deps --format-version 1 \
        | python3 -c 'import json, sys
meta = json.load(sys.stdin)
for p in meta["packages"]:
    if p["name"] == "nlink-nft":
        kinds = {k for t in p["targets"] for k in t["kind"]}
        print("1" if "test" in kinds else "0")
        break'
)"

if [ "$RUN_INTEGRATE" -eq 1 ] && [ "${HAS_INTEGRATE:-0}" != "1" ]; then
    if [ "$RUN_UNITS" -eq 0 ]; then
        echo "note: skipping nlink-nft (no integration test targets)"
        exit 0
    fi
    RUN_INTEGRATE=0
fi

CARGO_TARGET_ARGS=()
if [ "$RUN_UNITS" -eq 1 ] && [ "$RUN_INTEGRATE" -eq 0 ]; then
    CARGO_TARGET_ARGS=(--lib --bins)
elif [ "$RUN_UNITS" -eq 0 ] && [ "$RUN_INTEGRATE" -eq 1 ]; then
    CARGO_TARGET_ARGS=(--test '*')
fi

if [ "$SAFE_MODE" -eq 1 ]; then
    if ! command -v vng >/dev/null 2>&1; then
        echo "error: 'vng' (virtme-ng) not found in PATH; install virtme-ng to use --safe." >&2
        exit 1
    fi

    # Pre-compile tests on the host because virtme-ng mounts the host root read-only
    mapfile -t TEST_BINS < <(
        cargo test -p nlink-nft --all-features "${CARGO_TARGET_ARGS[@]}" --no-run --message-format=json \
            | python3 -c 'import sys, json
for line in sys.stdin:
    d = json.loads(line)
    if d.get("reason") == "compiler-artifact" and d.get("executable"):
        print(d["executable"])'
    )

    if [ "${#TEST_BINS[@]}" -eq 0 ]; then
        echo "error: no test binaries produced for nlink-nft" >&2
        exit 1
    fi

    GUEST_CMD='set -euo pipefail; export PATH="$PATH:/usr/sbin:/sbin"; ip link set lo up'
    for bin in "${TEST_BINS[@]}"; do
        GUEST_CMD+="; $(printf '%q' "$bin") --include-ignored --nocapture --test-threads=1"
    done

    # The send buffer test needs `wmem_default` above `2 * wmem_max`. Set both in the guest only.
    # A rootless namespace cannot execute files below a private home directory, so copy the binary.
    for bin in "${TEST_BINS[@]}"; do
        [[ "$(basename -- "$bin")" == netns_e2e-* ]] || continue
        GUEST_CMD+="; echo 212992 > /proc/sys/net/core/wmem_max"
        GUEST_CMD+="; echo 4194304 > /proc/sys/net/core/wmem_default"
        GUEST_CMD+="; install -m 755 $(printf '%q' "$bin") /tmp/netns_e2e"
        GUEST_CMD+="; NLINK_NFT_LARGE_WMEM=1 unshare -Urn /tmp/netns_e2e --ignored --nocapture --exact test_oversized_batch_does_not_shrink_send_buffer | tee /tmp/wmem.log"
        # `--exact` also succeeds when no test matches.
        GUEST_CMD+="; grep -q '1 passed' /tmp/wmem.log"
    done
    GUEST_CMD_B64="$(printf '%s' "$GUEST_CMD" | base64 -w0)"

    RUN_ARGS=(--run)
    if [ -n "${VNG_KERNEL:-}" ]; then
        RUN_ARGS=(--run "$VNG_KERNEL")
    fi

    # Run tests inside an ephemeral VM on the host kernel via virtme-ng
    if vng --user root "${RUN_ARGS[@]}" --exec "sh -c 'echo $GUEST_CMD_B64 | base64 -d > /tmp/run.sh && exec bash /tmp/run.sh'"; then
        exit 0
    else
        rc=$?
        if [ -z "${VNG_KERNEL:-}" ] && [ -e "/boot/vmlinuz-$(uname -r)" ] && [ ! -r "/boot/vmlinuz-$(uname -r)" ]; then
            echo "hint: /boot/vmlinuz-$(uname -r) is not readable by $USER (mode 0600)." >&2
            echo "      Grant read access (e.g. 'sudo chmod a+r /boot/vmlinuz-$(uname -r)') or set VNG_KERNEL=/path/to/vmlinuz." >&2
        fi
        exit "$rc"
    fi
fi

if [ "$RUN_INTEGRATE" -eq 0 ]; then
    exec cargo test -p nlink-nft --all-features "${CARGO_TARGET_ARGS[@]}" -- --nocapture
fi

# Pre-compile tests so the isolated user/network namespace does not spend time building
cargo test -p nlink-nft --all-features "${CARGO_TARGET_ARGS[@]}" --no-run

# Run tests inside an isolated rootless user + network namespace
exec unshare -Urn bash -c '
    export PATH="$PATH:/usr/sbin:/sbin"
    ip link set lo up
    cargo test -p nlink-nft --all-features "$@" -- --include-ignored --nocapture --test-threads=1
' _ "${CARGO_TARGET_ARGS[@]}"
