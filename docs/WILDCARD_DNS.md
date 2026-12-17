# `wildcard-dns`: Fast Domain Attribution and Wildcard Matching in Maxwell

`wildcard-dns` is Maxwell's in-memory registry for matching DNS domain wildcards and mapping IP addresses back to domain names. Built on the **Deferred Pattern Resolution Registry (DPRR)** pattern, it moves expensive wildcard matching off the packet-inspection hot path so Maxwell can enforce domain-based firewall, schedule, and QoS policies on resource-constrained OpenWrt routers without stalling traffic.

This article explains why a smart L7 firewall needs a dedicated domain registry, how `wildcard-dns` works in principle, what CPU and RAM budget it requires during DPI workloads on ARM Cortex-A53 hardware, and where the main engineering trade-offs lie.

---

## Why Maxwell Needs `wildcard-dns`

Maxwell targets home and SOHO OpenWrt routers (`aarch64`, Cortex-A53) pushing up to 2.5 Gbps. To keep unthrottled flows in hardware offload (HNAT), Maxwell inspects only the first few packets of a flow via eBPF RingBuf and userspace `libndpi`, makes an allow/block/shape decision, and steps out of the way.

Domain-based rules break that fast path in four ways if handled naively:

1. **Patterns are open-ended.** Users write rules like `youtube.com`, `*.googlevideo.com`, or `api.*.cdn.net`. When Maxwell loads its rule set, it does not know which concrete hostnames will appear later at runtime.
2. **Early packets carry only an IP address.** When a TCP `SYN` or initial QUIC/UDP datagram arrives, there is no TLS SNI or HTTP `Host` header yet—only a destination `IpAddr`. Blocking or shaping on packet 1 requires remembering which domain resolved to that IP.
3. **Attribution sources have different levels of trust.** Passive DNS answers (`A`/`AAAA`) are authoritative, whereas TLS SNI and HTTP `Host` headers are heuristic observations that can share a single CDN IP across dozens of unrelated services. A heuristic observation must never overwrite an authoritative DNS record.
4. **Rules reload while flows are alive.** Schedules and user edits trigger live rule reloads. Rebuilding wildcard matchers must not block active packet inspection or corrupt decisions for flows that are already in flight.

Scanning raw domain strings against hundreds of glob or regex rules on every DPI event wastes CPU, fragments caches, and adds allocation jitter right where the router can least afford it.

---

## How It Works in Principle

The core idea behind `wildcard-dns` is simple: **evaluate wildcard patterns once when a domain is discovered, bake the matching rule IDs into an immutable snapshot, and evaluate rules on the hot path by checking integer tags.**

This splits the system into three distinct paths:

```mermaid
flowchart LR
    subgraph Cold["Cold Path (Config / Reload)"]
        R["Rule Compiler"]
    end

    subgraph Warm["Warm Path (Discovery)"]
        DNS["Passive DNS (A / AAAA)"]
        DPI["nDPI (TLS SNI / HTTP Host)"]
    end

    subgraph Reg["wildcard-dns Registry"]
        PS["Compiled Patterns\n(PatternId, Generation)"]
        CS["Canonical Store\n(FQDN -> DomainSnapshot)"]
        IDX["Tiered IP Indices\nAuthoritative > Fallback"]
    end

    subgraph Hot["Hot Path (Per Flow / Event)"]
        FC["Flow Classifier"]
        EV["Rule Evaluator\nPatternHandle::matches()"]
    end

    R -->|"sync_patterns / track_pattern"| PS
    PS -.->|"CoW re-tag"| CS
    DNS -->|"register_authoritative"| CS
    DPI -->|"register_fallback / resolve"| IDX
    CS --> IDX
    FC -->|"lookup_ip / lookup_domain"| IDX
    FC -->|"DomainSnapshot + Provenance"| EV
```

### 1. Cold Path — Compile Once, Hold Handles

When Maxwell loads or reloads its policy, it passes all domain masks to `sync_patterns` (or registers individual masks via `track_pattern`). The registry validates and compiles every mask **before** taking a write lock, assigns each unique mask a compact 32-bit `PatternId` and a monotonic `generation` number, and hands back lightweight `PatternHandle` objects. Compiled firewall rules store only `PatternHandle`s—never raw strings.

Pattern syntax is intentionally tailored for firewall ergonomics rather than raw RFC regexes:

- `example.com` (**Site**) matches `example.com` *and* all of its subdomains (`www.example.com`, `a.b.example.com`).
- `.example.com` (**Exact**) matches *only* the apex `example.com`.
- `*.example.com` (**Subdomain**) matches *only* subdomains, excluding the apex.
- `*`, `cdn.*`, `*edge.net`, and general `*`/`?` masks (**Glob**) cover everything else using a zero-allocation iterative byte matcher with no regex engine and no backtracking blowup.

### 2. Warm Path — Pre-Tag on Discovery

When Maxwell's passive DNS tap sees an `A` or `AAAA` response, it calls `register_authoritative`. The registry normalizes the FQDN, clamps the TTL to safe bounds, matches the domain against the active patterns **once**, and publishes an immutable, reference-counted `DomainSnapshot` (`Arc`) containing the sorted list of matched `PatternId`s.

Because dual-stack clients issue separate `A` and `AAAA` queries milliseconds apart, authoritative updates for a live domain **merge** the observed IPv4 and IPv6 addresses (up to a per-domain cap) and preserve the longer live TTL instead of letting one address family erase the other.

When `libndpi` extracts a TLS SNI or HTTP `Host` header, it calls `register_fallback` (for future IP lookups) and `resolve_or_register` (for direct canonical lookups). Both the authoritative and fallback IP indices point to the **same shared `Arc`** as the canonical store—domain strings and tag sets are never duplicated across tables.

### 3. Hot Path — Lock-Free, Zero-Allocation Rule Checks

To classify a flow, Maxwell asks the registry for a `DomainSnapshot` (either directly by SNI/Host or indirectly via `lookup_ip`, which strictly prefers live authoritative DNS records over fallback bindings and returns a `Provenance` tag telling the rule engine how trustworthy the attribution is).

From there, checking whether a rule applies is completely lock-free and allocation-free:

```rust
if snapshot.generation() != 0
    && snapshot.generation() == handle.generation()
    && handle.id().get() <= snapshot.tagged_up_to()
{
    snapshot.contains_pattern(handle.id()) // Fast path: O(log K) binary search
} else {
    handle.matches_raw(snapshot.domain())  // Safe fallback: zero-alloc direct match
}
```

If the snapshot came from the same rule generation (and was tagged after the pattern existed), `matches` just binary-searches a tiny sorted integer slice. If a hot reload or an incremental `track_pattern` happened while the flow was already holding an older snapshot—or if an operator passed a synthetic `DomainSnapshot::for_dry_run` for testing—the check automatically drops to the zero-allocation inline matcher. No locks, no false negatives, and no stopped traffic.

---

## Performance Profile: DPI CPU Load and Memory Footprint

Because Maxwell targets embedded OpenWrt hardware (typically a 4-core **ARM `aarch64`** router with 256–512 MB RAM), `wildcard-dns` is designed around predictable latency and hard memory ceilings rather than unbounded caches.

The baseline numbers below were measured directly with [`examples/dpi_bench.rs`](../crates/wildcard-dns/examples/dpi_bench.rs) in `--release` on a live **4-core `aarch64` OpenWrt router** (musl) and on an **`x86_64` dev host** (`Intel Xeon E5-2678 v3 @ 2.50 GHz`, glibc).

### Measured Baseline on a Live 4-Core `aarch64` Router

Maxwell's eBPF + `libndpi` pipeline inspects only the first few packets of each flow. Typical home routers see **50–300 new flows/sec**; heavy bursts reach **5,000–20,000 DPI classification events/sec**.

| Operation / Workload | `home` (200 rules, 1.5k domains, 3.5k IPs) | `soho` (1k rules, 6k domains, 14k IPs) | `adblock` (10k rules, 5k domains, 10k IPs) |
| :--- | ---: | ---: | ---: |
| **`PatternHandle::matches` (fast hit / miss)** | 19.4 / 15.6 ns | 19.6 / 19.7 ns | 19.6 / 16.1 ns |
| **Rule loop (50 / 100 rules, matched)** | 956 ns (50) | 1,898 ns (100) | 1,914 ns (100) |
| **`lookup_ip` (auth hit / fallback hit / miss)** | 280 / 303 / 205 ns | 723 / 794 / 234 ns | 551 / 527 / 197 ns |
| **`lookup_domain` (borrowed lowercase)** | 829 ns | 1,311 ns | 1,204 ns |
| **`register_fallback` (Half-TTL throttled / write)** | 660 ns / 14.2 µs | 675 ns / 43.2 µs | 666 ns / 1.44 ms |
| **`register_authoritative` (live renewal / brand-new)** | 3.83 µs / 10.3 µs | 5.97 µs / 39.0 µs | 5.70 µs / 1.55 ms |
| **`sync_patterns` (CoW hot reload, median)** | **15.97 ms** | **227.05 ms** | **7,678.58 ms** |
| **Mixed DPI (`1 thread`)** *(65% `lookup_ip`+rules, 20% `resolve`+rules, 10% fallback, 5% auth DNS)* | **393k ev/s** (2.54 µs/ev) | **210k ev/s** (4.69 µs/ev) | **250k ev/s** (3.98 µs/ev) |
| **Mixed DPI (`4 threads`)** | **616k ev/s** (6.42 µs/ev) | **420k ev/s** (8.71 µs/ev) | **593k ev/s** (6.55 µs/ev) |
| **1-core CPU at 200 / 5k / 20k DPI ev/s (1 thread)** | **0.05% / 1.27% / 5.09%** | **0.09% / 2.35% / 9.39%** | **0.08% / 1.99% / 7.96%** |
| **Measured RSS delta (`/proc/self/status`, musl)** | **+1.43 MiB** (2.64 MiB peak) | **+5.70 MiB** (6.90 MiB peak) | **+7.22 MiB** (8.37 MiB peak) |

*(Reference `x86_64` Xeon host baseline: `home` = 1.50M ev/s on 1 thread / +1.41 MiB RSS / 4.43 ms reload; `soho` = 930k ev/s / 74.3 ms reload; `adblock` = 912k ev/s / 576.4 ms reload; `cap` at full 16,384 domains & 32,768 IPs = +17.9 MiB standalone RSS / 207.8 ms reload.)*

**Takeaways from the live router baseline:**
- **Hot-path matching is already fast:** Under typical home traffic (200 events/s), `wildcard-dns` uses **0.05%–0.17% of a single `aarch64` core**; even at a 20,000 events/s burst, single-threaded overhead is **5–9% of one core** (**~1.3–2.3% of a 4-core router**)—a small fraction of `libndpi`'s own packet-parsing cost.
- **Memory is compact and predictable:** Every map and bucket has a hard cap in `RegistryConfig`. Steady-state `home` uses **+1.43 MiB** (+84 KiB for 200 rules), `soho` uses **+5.70 MiB** (+368 KiB for 1,000 rules), and even `adblock` (10,000 rules) stays under **8.4 MiB** total process RSS. Lowering caps for a 128 MB router (4,096 domains / 8,192 IPs) keeps the worst-case ceiling around **~3–5 MiB**.
- **Measured scaling cliffs to watch:**
  1. **L2 cache spill (`home` -> `soho`):** Random `lookup_ip` jumps from 280 ns to 723 ns once 10k `IpAddr` buckets spill past L2 cache due to pointer chasing (`HashMap -> Vec -> Arc`).
  2. **Linear `compute_tags` on 10k rules (`adblock`):** Streaming ~3.2 MiB of pattern structs from DRAM pushes new-domain writes to 1.55 ms and `sync_patterns` to 7.68 s on `aarch64`.
  3. **Linear eviction at full `cap`:** On `x86_64`, hitting `max_secondary_keys = 32,768` turns new-IP eviction into a ~215 µs write-lock scan, cutting 4-thread throughput sharply.
  4. **Domain normalization cost:** Two-pass `normalize_domain` accounts for ~400 ns per call on `aarch64`, dominating `lookup_domain` (829–1,311 ns) and throttled `register_fallback` (660 ns).

Because `wildcard-dns` depends only on `thiserror` (no `tokio`, no `regex`), it also adds minimal binary flash footprint on OpenWrt images.

---

## Key Challenges and Trade-offs

- **Shared CDN IPs and attribution noise:** One Cloudflare or Akamai IP can serve hundreds of domains. `wildcard-dns` caps each IP bucket to the `N` most recent live domains (default `8`), selects the freshest by `(last_seen, entity_id)`, and tags every IP lookup with `Provenance` (`AuthoritativeMapped` vs `FallbackMapped`). This lets Maxwell's rule engine defer heuristic fallback matches while waiting for a real TLS SNI on the first few packets.
- **Write-lock contention from chatty DPI events:** Calling `register_fallback` on every TLS handshake to the same host would hammer a write lock. **Half-TTL Write Throttling** checks the top bucket entry under a read lock and returns immediately whenever more than half of the fallback TTL remains—converting >95% of repeated SNI updates into lock-free-friendly reads.
- **In-flight safety during incremental `track_pattern`:** Adding a new pattern without bumping `generation` would normally cause a subtle race where an older snapshot from the same generation misses the new tag. Tracking a `tagged_up_to` watermark on every snapshot eliminates this class of false negatives with a single integer comparison.
- **Synchronous CoW reload vs. linear pre-tagging:** The current implementation uses a single `RwLock`, linear pattern scanning during writes/reloads, and linear victim search on eviction. This is simple, audit-friendly, and fast up to ~2,000 patterns and ~50,000 domains—far beyond a home router's needs. Because `TagSet` and internal stores are encapsulated behind immutable `PatternHandle` and `DomainSnapshot` types, Maxwell can later swap in a reversed-label trie, bitset tags, or S3-FIFO eviction without changing any caller code.
- **Unconventional leading-dot exact syntax:** Treating `example.com` as site-wide (`apex + subdomains`) and `.example.com` as exact-only (`apex`) is inverted compared to some HTTP proxy configs, but matches what home firewall users intuitively expect when blocking a service by domain name.

---

## Further Reading & Implementation Details

- **DPRR architecture specification (Russian):** [WILDCARD_DNS_RU.md](WILDCARD_DNS_RU.md) — language-agnostic DPRR design, protocols, invariants, and scaling roadmap.
- **Implemented architecture proposal:** [261217_wildcard_dns_crate.md](proposals/done/261217_wildcard_dns_crate.md) — exact design decisions, validation findings, and invariants for `wildcard-dns`.
- **Crate overview and usage guide:** [`crates/wildcard-dns/README.md`](../crates/wildcard-dns/README.md) — quick-start example and pattern syntax table.
- **Core registry state machine:** [`crates/wildcard-dns/src/registry.rs`](../crates/wildcard-dns/src/registry.rs) — `sync_patterns`, `track_pattern`, IP merging, Half-TTL throttling, DCL, and cascading eviction.
- **Pattern compiler & zero-alloc glob matcher:** [`crates/wildcard-dns/src/matcher.rs`](../crates/wildcard-dns/src/matcher.rs) — all seven `CompiledMatcher` variants and the iterative two-pointer glob algorithm.
- **Hot-path matching & snapshots:** [`crates/wildcard-dns/src/pattern.rs`](../crates/wildcard-dns/src/pattern.rs) and [`crates/wildcard-dns/src/snapshot.rs`](../crates/wildcard-dns/src/snapshot.rs) — `PatternHandle::matches`, `DomainSnapshot`, `Provenance`, and `for_dry_run`.
- **Configuration defaults & limits:** [`crates/wildcard-dns/src/config.rs`](../crates/wildcard-dns/src/config.rs) — `RegistryConfig`, `ZeroTtlPolicy`, and validation rules.
- **Lifecycle, equivalence, and concurrency tests:** [`crates/wildcard-dns/tests/lifecycle.rs`](../crates/wildcard-dns/tests/lifecycle.rs) — end-to-end verification and multi-threaded stress testing.
- **Standalone host & router DPI benchmark:** [`crates/wildcard-dns/examples/dpi_bench.rs`](../crates/wildcard-dns/examples/dpi_bench.rs) — zero-dependency benchmark used to measure the baseline numbers above on `x86_64` and `aarch64`.
