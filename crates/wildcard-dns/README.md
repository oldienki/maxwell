# `wildcard-dns`

Synchronous, `#![forbid(unsafe_code)]` Deferred Pattern Resolution Registry (DPRR) for DNS wildcard matching and `IpAddr` to FQDN attribution in Maxwell.

## Overview

`wildcard-dns` separates rule compilation, entity discovery, and hot-path rule evaluation into three paths:

- **Cold Path (`sync_patterns`, `track_pattern`):** Validates, normalizes, and compiles domain wildcard masks into compact `PatternHandle` values with monotonic `generation` epochs and preserved `PatternId`s.
- **Warm Path (`register_authoritative`, `register_fallback`, `resolve_or_register`):** Pre-tags discovered FQDNs once into immutable `Arc`-backed `DomainSnapshot` instances, merges dual-stack `A`/`AAAA` IPs, and maintains bounded authoritative and heuristic secondary `IpAddr` indices with Half-TTL Write Throttling.
- **Hot Path (`lookup_domain`, `lookup_ip`, `PatternHandle::matches`):** Evaluates rules with zero locks and zero heap allocations using generation-and-watermark guarded tag lookups (`O(log K)`) with automatic zero-alloc fallback across reloads, incremental `track_pattern` calls, and `DomainSnapshot::for_dry_run`.

## Pattern Syntax

| Pattern | Kind | Matches |
| :--- | :--- | :--- |
| `example.com` (or `example.com.`) | Site | `example.com` and all subdomains (`a.example.com`, `a.b.example.com`) |
| `.example.com` (or `.example.com.`) | Exact | Only `example.com` |
| `*.example.com` | Subdomain | Only subdomains (`a.example.com`, `a.b.example.com`), excluding `example.com` |
| `*` | MatchAll | Every valid normalized domain |
| `cdn.*` | Prefix | Any domain starting with `cdn.` |
| `*cdn.net` | Suffix | Any domain ending with `cdn.net` |
| `api.*.v?.example.com` | Glob | General `*` / `?` wildcard match (iterative two-pointer, zero allocations) |

## Quick Example

```rust
use std::net::{IpAddr, Ipv4Addr};
use wildcard_dns::{DomainSnapshot, Provenance, RegistryConfig, WildcardDnsRegistry};

let registry = WildcardDnsRegistry::new(RegistryConfig::default()).unwrap();
let rules = registry
    .sync_patterns(["example.com", ".example.com", "*.example.com"])
    .unwrap();

let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
registry.register_authoritative("api.example.com", &[ip], 300).unwrap();

let (snapshot, provenance) = registry.lookup_ip(ip).unwrap();
assert_eq!(provenance, Provenance::AuthoritativeMapped);
assert!(rules[0].matches(&snapshot));  // Site
assert!(!rules[1].matches(&snapshot)); // Exact
assert!(rules[2].matches(&snapshot));  // Subdomain

// Dry-run evaluation without mutating registry state:
let dry = DomainSnapshot::for_dry_run("example.com").unwrap();
assert!(rules[0].matches(&dry));
assert!(rules[1].matches(&dry));
assert!(!rules[2].matches(&dry));
```

## Testing

```bash
./run-tests.sh wildcard-dns
cargo test -p wildcard-dns --doc
cargo clippy -p wildcard-dns --all-targets --all-features -- -D warnings
```
