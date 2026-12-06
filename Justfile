default:
    @just --list

# Run the full verification suite
test:
    ./run-tests.sh

# Format all Rust code with rustfmt
fmt:
    cargo fmt --all

# Check formatting without modifying files (CI-friendly)
fmt-check:
    cargo fmt --all -- --check

# Run clippy lints on all targets and features, treating warnings as errors
lint:
    cargo clippy --all-targets --all-features -- -D warnings

# Bump workspace version in Cargo.toml (package & path dependencies) and Cargo.lock: just bump-version [0.2.0]
bump-version version="":
    #!/usr/bin/env bash
    set -euo pipefail
    v="{{version}}"
    if [ -z "$v" ]; then
        cur=$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f && /^version = /{gsub(/"/,"",$3); print $3; exit}' Cargo.toml)
        IFS='.' read -r major minor patch <<< "$cur"
        v="$major.$minor.$((patch + 1))"
    fi
    awk -v new_v="$v" '
        /^\[/ {
            section = $0
            updated_pkg_ver = 0
        }
        section == "[workspace.package]" && !updated_pkg_ver && /^version[[:space:]]*=/ {
            $0 = "version = \"" new_v "\""
            updated_pkg_ver = 1
        }
        section == "[workspace.dependencies]" && /path[[:space:]]*=/ && /version[[:space:]]*=/ {
            sub(/version[[:space:]]*=[[:space:]]*"[^"]*"/, "version = \"" new_v "\"")
        }
        { print }
    ' Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml
    chmod 644 Cargo.toml
    cargo metadata --format-version 1 > /dev/null
    echo "Bumped workspace version to $v"

# Dry-run publish: validate workspace crates without uploading
check:
    cargo publish --workspace --dry-run --allow-dirty

# Publish to crates.io via my-git isolated profile credentials
publish: test lint
    cargo build --release --all-features
    git-cargo-publish --dry-run
    git-cargo-publish
