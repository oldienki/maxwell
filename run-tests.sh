#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

usage() {
    cat <<EOF
Usage: $0 [OPTIONS] [PACKAGE...]

Arguments:
  PACKAGE           Workspace package (or crate directory) name to test

Options:
      --all         Run package-level run-tests.sh in all packages that have one
  -u, --units       Run unit tests only (for specified packages or entire workspace)
  -i, --integrate   Run integration tests only (for specified packages or entire workspace)
  -a, --all-tests   Run both unit and integration tests (default)
  -s, --safe        Run tests inside an ephemeral virtme-ng VM (vng --run)
  -h, --help        Show this help message
EOF
}

ALL_SCRIPTS=0
RUN_UNITS=0
RUN_INTEGRATE=0
SAFE_MODE=0
PACKAGES=()

# Expand combined short flags like -ui, -sa, etc.
ARGS=()
STOP_FLAGS=0
for arg in "$@"; do
    if [ "$STOP_FLAGS" -eq 0 ] && [ "$arg" = "--" ]; then
        STOP_FLAGS=1
        ARGS+=("$arg")
    elif [ "$STOP_FLAGS" -eq 0 ] && [[ "$arg" =~ ^-[a-zA-Z]{2,}$ ]]; then
        for ((idx = 1; idx < ${#arg}; idx++)); do
            ARGS+=("-${arg:idx:1}")
        done
    else
        ARGS+=("$arg")
    fi
done

STOP_FLAGS=0
for arg in "${ARGS[@]}"; do
    if [ "$STOP_FLAGS" -eq 1 ]; then
        PACKAGES+=("$arg")
        continue
    fi
    case "$arg" in
        --)
            STOP_FLAGS=1
            ;;
        --all)
            ALL_SCRIPTS=1
            ;;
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
        -*)
            echo "error: unknown option: $arg" >&2
            usage >&2
            exit 2
            ;;
        *)
            PACKAGES+=("$arg")
            ;;
    esac
done

if [ "$ALL_SCRIPTS" -eq 1 ] && [ "${#PACKAGES[@]}" -gt 0 ]; then
    echo "error: --all cannot be combined with explicit package names" >&2
    exit 2
fi

if [ "$RUN_UNITS" -eq 0 ] && [ "$RUN_INTEGRATE" -eq 0 ]; then
    RUN_UNITS=1
    RUN_INTEGRATE=1
fi

INNER_FLAGS=()
if [ "$RUN_UNITS" -eq 1 ] && [ "$RUN_INTEGRATE" -eq 1 ]; then
    INNER_FLAGS+=(-a)
elif [ "$RUN_UNITS" -eq 1 ]; then
    INNER_FLAGS+=(-u)
elif [ "$RUN_INTEGRATE" -eq 1 ]; then
    INNER_FLAGS+=(-i)
fi
if [ "$SAFE_MODE" -eq 1 ]; then
    INNER_FLAGS+=(-s)
fi

META_JSON="$(cargo metadata --no-deps --format-version 1)"
mapfile -t WORKSPACE_PKGS < <(
    python3 -c '
import json, os, sys
meta = json.load(sys.stdin)
for p in meta["packages"]:
    name = p["name"]
    pkg_dir = os.path.dirname(p["manifest_path"])
    base = os.path.basename(pkg_dir)
    kinds = {k for t in p["targets"] for k in t["kind"]}
    has_unit = "1" if kinds & {"lib", "bin", "proc-macro", "dylib", "staticlib", "cdylib", "rlib"} else "0"
    has_integrate = "1" if "test" in kinds else "0"
    has_script = "1" if os.path.isfile(os.path.join(pkg_dir, "run-tests.sh")) else "0"
    print(f"{name}|{pkg_dir}|{base}|{has_unit}|{has_integrate}|{has_script}")
' <<< "$META_JSON"
)

resolve_package() {
    local query="$1"
    local entry name dir base hu hi hs
    for entry in "${WORKSPACE_PKGS[@]}"; do
        IFS='|' read -r name dir base hu hi hs <<< "$entry"
        if [ "$query" = "$name" ] || [ "$query" = "$base" ]; then
            printf '%s\n' "$entry"
            return 0
        fi
    done
    return 1
}

SELECTED=()
if [ "$ALL_SCRIPTS" -eq 1 ]; then
    for entry in "${WORKSPACE_PKGS[@]}"; do
        IFS='|' read -r _name _dir _base _hu _hi hs <<< "$entry"
        if [ "$hs" = "1" ]; then
            SELECTED+=("$entry")
        fi
    done
    if [ "${#SELECTED[@]}" -eq 0 ]; then
        echo "error: no workspace packages contain a run-tests.sh script" >&2
        exit 1
    fi
elif [ "${#PACKAGES[@]}" -gt 0 ]; then
    declare -A SEEN=()
    for query in "${PACKAGES[@]}"; do
        if ! entry="$(resolve_package "$query")"; then
            echo "error: unknown workspace package '$query'" >&2
            echo "Available packages:" >&2
            for avail in "${WORKSPACE_PKGS[@]}"; do
                IFS='|' read -r name _dir base _hu _hi _hs <<< "$avail"
                if [ "$name" = "$base" ]; then
                    echo "  - $name" >&2
                else
                    echo "  - $name (dir: $base)" >&2
                fi
            done
            exit 2
        fi
        IFS='|' read -r name _rest <<< "$entry"
        if [ -z "${SEEN[$name]:-}" ]; then
            SEEN["$name"]=1
            SELECTED+=("$entry")
        fi
    done
else
    SELECTED=("${WORKSPACE_PKGS[@]}")
fi

run_bins_in_vng() {
    local bins=("$@")
    if ! command -v vng >/dev/null 2>&1; then
        echo "error: 'vng' (virtme-ng) not found in PATH; install virtme-ng to use --safe." >&2
        exit 1
    fi

    local guest_cmd='set -euo pipefail; export PATH="$PATH:/usr/sbin:/sbin"'
    local bin
    for bin in "${bins[@]}"; do
        guest_cmd+="; $(printf '%q' "$bin") --nocapture"
    done
    local guest_cmd_b64
    guest_cmd_b64="$(printf '%s' "$guest_cmd" | base64 -w0)"

    local run_args=(--run)
    if [ -n "${VNG_KERNEL:-}" ]; then
        run_args=(--run "$VNG_KERNEL")
    fi

    if vng --user root "${run_args[@]}" --exec "sh -c 'echo $guest_cmd_b64 | base64 -d > /tmp/run.sh && exec bash /tmp/run.sh'"; then
        return 0
    else
        local rc=$?
        if [ -z "${VNG_KERNEL:-}" ] && [ -e "/boot/vmlinuz-$(uname -r)" ] && [ ! -r "/boot/vmlinuz-$(uname -r)" ]; then
            echo "hint: /boot/vmlinuz-$(uname -r) is not readable by $USER (mode 0600)." >&2
            echo "      Grant read access (e.g. 'sudo chmod a+r /boot/vmlinuz-$(uname -r)') or set VNG_KERNEL=/path/to/vmlinuz." >&2
        fi
        return "$rc"
    fi
}

run_cargo_pkg() {
    local name="$1"
    local has_unit="$2"
    local has_integrate="$3"
    local target_args=()

    if [ "$RUN_UNITS" -eq 1 ] && [ "$RUN_INTEGRATE" -eq 1 ]; then
        target_args=()
    elif [ "$RUN_UNITS" -eq 1 ]; then
        if [ "$has_unit" != "1" ]; then
            echo "note: skipping $name (no unit test targets)"
            return 0
        fi
        target_args=(--lib --bins)
    elif [ "$RUN_INTEGRATE" -eq 1 ]; then
        if [ "$has_integrate" != "1" ]; then
            echo "note: skipping $name (no integration test targets)"
            return 0
        fi
        target_args=(--test '*')
    fi

    if [ "$SAFE_MODE" -eq 1 ]; then
        local test_bins=()
        mapfile -t test_bins < <(
            cargo test -p "$name" --all-features "${target_args[@]}" --no-run --message-format=json \
                | python3 -c 'import sys, json
for line in sys.stdin:
    d = json.loads(line)
    if d.get("reason") == "compiler-artifact" and d.get("executable"):
        print(d["executable"])'
        )
        if [ "${#test_bins[@]}" -gt 0 ]; then
            run_bins_in_vng "${test_bins[@]}"
        fi
    else
        cargo test -p "$name" --all-features "${target_args[@]}"
    fi
}

for entry in "${SELECTED[@]}"; do
    IFS='|' read -r name dir _base has_unit has_integrate has_script <<< "$entry"
    echo "==> Testing $name"
    if [ "$has_script" = "1" ]; then
        bash "$dir/run-tests.sh" "${INNER_FLAGS[@]}"
    else
        run_cargo_pkg "$name" "$has_unit" "$has_integrate"
    fi
done
