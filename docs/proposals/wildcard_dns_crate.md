# Architecture Proposal: `wildcard-dns` Crate
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Antigravity (agent session)
- **Created:** 2026-12-17
- **Status:** created
- **Implemented:** —

## 1. Summary

This proposal implements the `wildcard-dns` workspace crate ([crates/wildcard-dns](crates/wildcard-dns/src/lib.rs)) as a synchronous, zero-unsafe DNS domain registry based on the Deferred Pattern Resolution Registry (DPRR) architecture in [WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md). The crate compiles domain wildcard patterns into compact `PatternHandle` values, pre-tags discovered domains on the write path into immutable `DomainSnapshot` instances, indexes `IpAddr` to domain mappings across authoritative and heuristic tiers, and evaluates rules on the hot path with zero locks and zero heap allocations.

## 2. Motivation

Maxwell filters and shapes network flows by domain masks on OpenWrt `aarch64` routers at 2.5 Gbps line rate. Current workspace code leaves [crates/wildcard-dns](crates/wildcard-dns/src/lib.rs) as a placeholder containing only `crate_name()`, as recorded in [ARCHITECTURE.md](docs/ARCHITECTURE.md).

Without `wildcard-dns`, Maxwell rule evaluation faces four concrete bottlenecks documented in [WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md):

- **Repeated hot-path pattern matching:** Checking raw FQDN strings against wildcard lists on every packet or flow wastes CPU cycles and allocates memory.
- **Indirect IP addressing:** Early packets in a flow carry only a destination `IpAddr`, not a domain name.
- **Mixed attribution trust:** Passive DNS responses provide authoritative `IpAddr -> FQDN` mappings, while TLS SNI and HTTP `Host` headers provide heuristic fallback mappings that must never overwrite authoritative records.
- **Hot-reload hazards:** Reloading firewall domain rules while active flows hold cached domain state causes false matches or lock stalls unless handles and snapshots share epoch guards.

## 3. Current Architecture

The workspace manifest [Cargo.toml](Cargo.toml) defines five crates under Rust edition 2024 (`rust-version = "1.100.1"`): `maxwell-core`, `wildcard-dns`, `nlink-tc`, `nlink-nft`, and `qos-pool`. ([ARCHITECTURE.md](docs/ARCHITECTURE.md) dates from 2026-12-06 and predates `nlink-nft` and `qos-pool`.)

- [crates/wildcard-dns/Cargo.toml](crates/wildcard-dns/Cargo.toml) declares package `wildcard-dns` with `publish = false` and an empty `[dependencies]` section.
- [crates/wildcard-dns/src/lib.rs](crates/wildcard-dns/src/lib.rs) exports only `crate_name() -> &'static str` and one unit test.
- Zero other workspace crates import `wildcard-dns`.
- [run-tests.sh](run-tests.sh) discovers `wildcard-dns` via `cargo metadata` and runs `cargo test -p wildcard-dns --all-features` directly without network namespaces, as documented in [TESTING_NOTES.md](docs/TESTING_NOTES.md).

```mermaid
flowchart TD
    WS["Workspace Cargo.toml (edition 2024, MSRV 1.100.1)"] --> CORE["maxwell-core (stub)"]
    WS --> DNS["wildcard-dns (stub: crate_name only)"]
    WS --> TC["nlink-tc"]
    WS --> NFT["nlink-nft"]
    WS --> QOS["qos-pool"]
```

## 4. Proposed Changes

`wildcard-dns` stays a focused DNS-domain crate with concrete `IpAddr` secondary keys and zero `tokio` or `regex` dependencies. This keeps binary size and memory overhead low on OpenWrt routers while isolating internal storage engines behind immutable public types.

### Structural Changes

1. Update [crates/wildcard-dns/Cargo.toml](crates/wildcard-dns/Cargo.toml):
   - Add `thiserror = { workspace = true }` under `[dependencies]`.
   - Keep `publish = false` unchanged.
   - Update `description` to summarize the DPRR wildcard DNS registry.
2. Replace the placeholder in [crates/wildcard-dns/src/lib.rs](crates/wildcard-dns/src/lib.rs) with `#![forbid(unsafe_code)]`, crate documentation, and public re-exports from ten focused modules:
   - `crates/wildcard-dns/src/config.rs`: `RegistryConfig`, `ZeroTtlPolicy`, and configuration validation.
   - `crates/wildcard-dns/src/error.rs`: `ConfigError`, `DomainError`, and `PatternError` via `thiserror`.
   - `crates/wildcard-dns/src/normalize.rs`: zero-allocation `normalize_domain` returning `Result<Cow<'_, str>, DomainError>`.
   - `crates/wildcard-dns/src/matcher.rs`: `CompiledMatcher`, pattern parsing, canonicalization, and zero-allocation matching.
   - `crates/wildcard-dns/src/pattern.rs`: `PatternId(NonZeroU32)`, `PatternHandle`, and generation-guarded `matches`.
   - `crates/wildcard-dns/src/snapshot.rs`: `DomainSnapshot`, `Provenance`, internal `TagSet`, and `for_dry_run`.
   - `crates/wildcard-dns/src/index.rs`: bounded 1:N secondary buckets, `FallbackBinding`, recency selection, and index eviction.
   - `crates/wildcard-dns/src/stats.rs`: `RegistryStats` and `ClearReport`.
   - `crates/wildcard-dns/src/registry.rs`: `WildcardDnsRegistry`, `RegistryState`, and all Cold/Warm/Hot/Maintenance methods plus deterministic `*_at(..., now)` variants.
   - `crates/wildcard-dns/tests/lifecycle.rs`: integration and multi-threaded stress tests against the public API.

### Data and Type Changes

1. **FQDN normalization (`normalize.rs`):**
   - `normalize_domain(raw: &str) -> Result<Cow<'_, str>, DomainError>` strips at most one trailing dot (`example.com.` -> `example.com`) and lowercases ASCII bytes.
   - It rejects empty strings, lone dots, leading dots, consecutive dots (`a..b`), total lengths over 253 bytes, labels over 63 bytes, labels starting or ending with `-`, and characters outside ASCII `[a-zA-Z0-9-_]`.
   - When `raw` is already lowercase, valid, and has no trailing dot, it returns `Cow::Borrowed(raw)` with zero heap allocation.
2. **Domain pattern syntax and compilation (`matcher.rs`):**
   - Every pattern rejects whitespace, control characters, empty strings, lone dots, double trailing dots, and characters outside `[a-zA-Z0-9-_.*?]`.
   - The compiler strips one trailing dot, lowercases ASCII, and collapses consecutive `*` into a single `*`.
   - Leading `.` selects exact matching only and rejects `*` or `?` in the remainder.
   - Supported variants and canonical `normalized_text` forms:
     - `example.com` (or `example.com.`) -> `CompiledMatcher::Site("example.com")`, `normalized_text = "example.com"`: matches `example.com` and every subdomain (`a.example.com`, `a.b.example.com`).
     - `.example.com` (or `.example.com.`) -> `CompiledMatcher::Exact("example.com")`, `normalized_text = ".example.com"`: matches only `example.com`.
     - `*.example.com` -> `CompiledMatcher::Subdomain("example.com")`, `normalized_text = "*.example.com"`: matches only subdomains (`a.example.com`, `a.b.example.com`), excluding `example.com`.
     - `*` -> `CompiledMatcher::MatchAll`, `normalized_text = "*"`: matches every valid normalized domain.
     - `cdn.*` -> `CompiledMatcher::Prefix("cdn.")`, `normalized_text = "cdn.*"`: matches domains starting with `cdn.`.
     - `*cdn.net` -> `CompiledMatcher::Suffix("cdn.net")`, `normalized_text = "*cdn.net"`: matches domains ending with `cdn.net`.
     - General wildcards (`api.*.example.com`, `v?.cdn.net`) -> `CompiledMatcher::Glob(canonical)`, `normalized_text = canonical`: iterative two-pointer byte matcher supporting `*` and `?` with zero heap allocation and no recursion.
   - Distinct `normalized_text` forms guarantee that `Site`, `Exact`, and `Subdomain` never collide during deduplication or `PatternId` preservation.
3. **Immutable handles and snapshots (`pattern.rs`, `snapshot.rs`):**
   - `PatternId(NonZeroU32)`: compact `Copy` identifier (`>= 1`) with niche optimization.
   - `PatternHandle`: `Clone` wrapper around `Arc<PatternInner>` containing `id`, `normalized_text: Box<str>`, `matcher: CompiledMatcher`, and `generation: u64`.
   - `DomainSnapshot`: `Clone` wrapper around `Arc<SnapshotInner>` containing `entity_id: u64`, `domain: Box<str>`, `ips: Box<[IpAddr]>`, `expires_at: Instant`, `last_seen: Instant`, `generation: u64`, and `matched_patterns: TagSet`.
   - `TagSet`: private wrapper around sorted `Box<[PatternId]>` using `binary_search`, isolating future migration to a bitset.
   - `DomainSnapshot::for_dry_run(domain: &str) -> Result<Self, DomainError>`: constructs an uncached snapshot with `entity_id = 0`, `generation = 0`, empty `ips`, and empty `TagSet`.
   - `Provenance`: `DirectCanonical`, `AuthoritativeMapped`, and `FallbackMapped`.
4. **Generation-guarded dual-path matching (`pattern.rs`):**
   - `PatternHandle::matches(&self, snapshot: &DomainSnapshot) -> bool` checks `snapshot.generation() != 0 && snapshot.generation() == self.inner.generation`.
   - When true, it checks `snapshot.contains_pattern(self.inner.id)` in $O(\log K)$ without locks or allocations.
   - When false (in-flight snapshot from a previous reload epoch or synthetic dry-run snapshot with `generation == 0`), it calls `self.inner.matcher.matches_raw(snapshot.domain())` without locks or allocations.
5. **Configuration and statistics (`config.rs`, `stats.rs`):**
   - `RegistryConfig`: `min_ttl`, `max_ttl`, `resolve_ttl`, `fallback_ttl`, `zero_ttl_policy` (`ZeroTtlPolicy::UseMaxTtl` or `ZeroTtlPolicy::UseMinTtl`), `max_canonical_entities`, `max_secondary_keys`, `max_entities_per_secondary_key`, and `max_ips_per_entity`.
   - `RegistryConfig::default()` provides OpenWrt-safe defaults (`min_ttl = 60s`, `max_ttl = 3600s`, `resolve_ttl = 300s`, `fallback_ttl = 120s`, `zero_ttl_policy = UseMaxTtl`, `max_canonical_entities = 16_384`, `max_secondary_keys = 32_768`, `max_entities_per_secondary_key = 8`, `max_ips_per_entity = 32`).
   - `RegistryConfig::validate()` rejects `min_ttl == 0`, `min_ttl > max_ttl`, `resolve_ttl == 0`, or any zero capacity limit (`max_canonical_entities`, `max_secondary_keys`, `max_entities_per_secondary_key`, `max_ips_per_entity`). `fallback_ttl == Duration::ZERO` is valid and disables fallback indexing.
   - `RegistryStats`: `pattern_count`, `canonical_count`, `auth_secondary_count`, `fallback_secondary_count`, and `generation`.
   - `ClearReport`: `canonical_cleared: u64` and `secondary_cleared: u64`.

### Concurrency and State Changes

1. **Single synchronous lock (`std::sync::RwLock<RegistryState>`):**
   - Private `read_state()` and `write_state()` helpers recover from lock poisoning with `PoisonError::into_inner`, matching [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs).
   - No external callbacks run under the lock (No-Lock-Nesting invariant).
   - All domain normalization, pattern parsing, and compilation happen before acquiring a write lock.
2. **Epoch management and atomic `sync_patterns`:**
   - `generation` starts at `0`. Every successful `sync_patterns` increments `generation` by `1` (monotonic, never reset).
   - `sync_patterns` validates and compiles every input pattern before acquiring the write lock. Any invalid pattern returns `Err(PatternError)` and leaves patterns, `generation`, and cached entities untouched.
   - Unchanged `normalized_text` entries retain their previous `PatternId`. Duplicate inputs in one batch return clones of the same `PatternHandle`.
   - Pattern ID allocation uses `checked_add(1)` and returns `PatternError::IdSpaceExhausted` on `u32::MAX` overflow.
   - `track_pattern` returns an existing `PatternHandle` under a read lock when already present. When adding a new pattern, it promotes `generation` from `0` to `1` if needed (ensuring no issued `PatternHandle` ever carries `generation == 0`) and CoW-recreates only live canonical snapshots that match the new pattern.
3. **Copy-on-Write re-tagging with `entity_id` deduplication:**
   - During `sync_patterns`, the registry removes expired canonical entries, recomputes `TagSet` for every live canonical entry, publishes a new `DomainSnapshot`, and records `entity_id -> NewSnapshot` in a temporary map.
   - A single pass over `AuthoritativeIndex` and `FallbackIndex` replaces every live bucket entry's snapshot pointer using that map and drops expired entries and empty buckets.
   - All three stores therefore share one `Arc<SnapshotInner>` per live entity.
4. **Authoritative IP merge for dual-stack DNS (`register_authoritative_at`):**
   - Clamps `ttl_secs` to `[min_ttl, max_ttl]` using `zero_ttl_policy` when `ttl_secs == 0`.
   - When the canonical domain already exists and is live (`expires_at > now`), merges incoming deduplicated `ips` with existing `snapshot.ips` while keeping incoming IPs highest priority when truncating to `max_ips_per_entity`.
   - Publishes a new `DomainSnapshot` with refreshed `expires_at`, `last_seen = now`, and merged `ips`. Updates `AuthoritativeIndex` buckets for incoming IPs (moving to bucket front), refreshes snapshot pointers in retained IP buckets, and removes the domain from any IP bucket dropped by `max_ips_per_entity`.
   - When the existing canonical domain is expired (`expires_at <= now`), removes its stale secondary links first and creates a fresh entity containing only the incoming `ips`.
5. **Double-Checked Locking (`resolve_or_register_at`):**
   - Normalizes the domain outside the lock, checks `CanonicalStore` under a read lock, and returns immediately if live.
   - Only on miss or expiry acquires the write lock, re-checks `CanonicalStore`, pre-tags, enforces capacity limits, and inserts a new snapshot with `resolve_ttl`.
6. **Half-TTL Write Throttling (`register_fallback_at`):**
   - Returns immediately if `fallback_ttl.is_zero()`.
   - Under a read lock, inspects the front element of `FallbackIndex[ip]`. If it matches the normalized domain, matches `state.generation`, has remaining binding TTL strictly greater than `fallback_ttl / 2`, and the canonical entry is live with remaining TTL strictly greater than `fallback_ttl / 2`, returns without acquiring a write lock.
   - Under a write lock, re-checks, ensures a live canonical entry exists without removing authoritative `ips` (reusing the existing `Arc` if `existing.expires_at >= now + fallback_ttl`, or CoW-extending `expires_at` otherwise), records `ip` in the canonical entry's `fallback_ips` reverse list, and upserts `FallbackBinding` at the front of `FallbackIndex[ip]`.
7. **Tiered lookup (`lookup_ip_at`) and cascading eviction:**
   - `lookup_ip_at` selects the live entry with the maximum `(last_seen, entity_id)` in `AuthoritativeIndex[ip]` (`Provenance::AuthoritativeMapped`). Only when none exists does it select the live entry (both `binding.expires_at > now` and `binding.snapshot.expires_at > now`) with the maximum `(binding.last_seen, binding.snapshot.entity_id())` in `FallbackIndex[ip]` (`Provenance::FallbackMapped`).
   - `CanonicalStore` stores `CanonicalEntry { snapshot: DomainSnapshot, fallback_ips: Vec<IpAddr> }`.
   - When `CanonicalStore` reaches `max_canonical_entities`, cascading eviction selects an expired entry first or else the entry with the minimum `(last_seen, entity_id)`. It removes the victim from `AuthoritativeIndex` using `victim.snapshot.ips` and from `FallbackIndex` using `victim.fallback_ips` in $O(\text{deg})$, deleting empty buckets.
   - When `AuthoritativeIndex` or `FallbackIndex` reaches `max_secondary_keys`, it evicts a fully expired bucket first or else the bucket whose newest live entry has the minimum `(last_seen, entity_id)`.
   - `prune_expired_at(now)` purges expired entries across all three stores and clears empty buckets. `clear_entities()` clears all entities and secondary buckets while preserving compiled patterns and `generation`.

```mermaid
flowchart TB
    subgraph Cold["Cold Path"]
        COMP["Rule Compiler"]
    end

    subgraph Warm["Warm Path"]
        DNS["DNS Observer (A / AAAA)"]
        DPI["nDPI Observer (SNI / Host)"]
    end

    subgraph Reg["WildcardDnsRegistry (RwLock&lt;RegistryState&gt;)"]
        PS["PatternStore (generation, Vec&lt;PatternHandle&gt;, HashMap&lt;Box&lt;str&gt;, PatternHandle&gt;)"]
        CS["CanonicalStore (HashMap&lt;Box&lt;str&gt;, CanonicalEntry&gt;)"]
        AI["AuthoritativeIndex (HashMap&lt;IpAddr, BoundedBucket&lt;DomainSnapshot&gt;&gt;)"]
        FI["FallbackIndex (HashMap&lt;IpAddr, BoundedBucket&lt;FallbackBinding&gt;&gt;)"]
    end

    subgraph Hot["Hot Path"]
        FLOW["Flow Classifier"]
        RULE["Rule Evaluator (PatternHandle::matches)"]
    end

    COMP -->|"sync_patterns / track_pattern"| PS
    PS -.->|"CoW re-tag via entity_id map"| CS
    DNS -->|"register_authoritative (merge IPs)"| CS
    DPI -->|"register_fallback (half-TTL throttle)"| FI
    DPI -->|"resolve_or_register (DCL)"| CS
    CS --> AI
    CS -.->|"shared Arc"| FI
    FLOW -->|"lookup_domain / lookup_ip"| CS
    FLOW -->|"tier 1"| AI
    FLOW -->|"tier 2"| FI
    FLOW -->|"DomainSnapshot + Provenance"| RULE
```

### Integration Changes

`wildcard-dns` introduces no kernel syscalls, sockets, or FFI boundaries. Downstream Maxwell crates will call `WildcardDnsRegistry` synchronously and schedule periodic `prune_expired()` ticks from their own runtime loop.

## 5. Trade-offs

### Benefits

- **Lock-free, zero-allocation hot-path matching:** `PatternHandle::matches` reads immutable `Arc` data with zero locks and zero allocations on both fast and fallback paths.
- **Zero-downtime hot reloads:** Generation-guarded matching keeps in-flight flows accurate across `sync_patterns` without blocking packet processing.
- **Dual-stack DNS correctness:** Merging live IPs in `register_authoritative` prevents `AAAA` responses from erasing `A` records for the same FQDN.
- **Bounded memory for OpenWrt:** Four explicit capacity limits plus $O(\text{deg})$ cascading eviction cap worst-case RAM usage (~8–15 MiB under default limits) against DNS cardinality-explosion attacks.
- **Minimal dependency footprint:** Depending only on `thiserror` avoids `tokio` and `regex` bloat on flash-constrained routers.

### Costs and Risks

- **Write-lock pause during `sync_patterns`:** Synchronous CoW re-tagging holds the write lock for $O(N \cdot P)$ work. Mitigation: pattern validation and compilation run outside the lock, and baseline limits ($P \lesssim 2{,}000$, $N \lesssim 16{,}384$) keep re-tag pauses in low milliseconds; `TagSet` and `PatternStore` are encapsulated for future trie/async re-tagging without API changes.
- **Linear victim scan on eviction:** Selecting the oldest `(last_seen, entity_id)` victim scans `CanonicalStore` ($O(N)$) only when capacity is full. Mitigation: `prune_expired` keeps occupancy below the cap during steady state, and `CanonicalStore` can later adopt an indexed LRU/S3-FIFO structure without changing public types.
- **Non-standard leading-dot exact syntax:** Using `example.com` for site-wide match and `.example.com` for exact apex match differs from RFC/proxy conventions where `.example.com` means site-wide. Mitigation: document the rule table prominently in crate-level rustdoc, `README.md`, and error messages, and cover every form in unit tests.
- **Removing placeholder `crate_name()`:** Deleting `wildcard_dns::crate_name()` changes the stub public API. Mitigation: verified zero callers exist across the workspace.

### Alternatives Considered

- **Generic `DeferredPatternRegistry<SecondaryKey>`:** Rejected because Maxwell only needs `IpAddr` secondary keys; concrete `IpAddr` avoids trait-bound boilerplate and enables `Copy` key ergonomics.
- **Using the `regex` crate for general wildcards:** Rejected because `regex` adds ~1–2 MiB of binary bloat and compilation overhead on Cortex-A53 routers; an iterative two-pointer glob matcher handles `*` and `?` in zero allocations.
- **Using `parking_lot::RwLock`:** Rejected to avoid an extra dependency; Linux `std::sync::RwLock` uses futex directly and matches `qos-pool`'s stdlib synchronization style.
- **Replacing `ips` on every `register_authoritative` call:** Rejected because dual-stack clients issue separate `A` and `AAAA` queries milliseconds apart, which would drop the first address family.

## 6. Implementation Plan

Execute this plan using the Standard change plan workflow in [WORKFLOW.md](agentic/WORKFLOW.md) (`project/PLAN_wildcard_dns_crate.md`, local-only). This work triggers two High-Risk Categories under [WORKFLOW.md](agentic/WORKFLOW.md): **public API or public interface** and **concurrency, shared state, or locking**.

### Phase 1: Manifest, Config, Errors, Normalization, and Pattern Matcher
- **Goal:** Configure `crates/wildcard-dns/Cargo.toml` and implement domain validation, pattern compilation, and zero-allocation matching with full unit tests.
- **Files to touch:**
  - `crates/wildcard-dns/Cargo.toml`
  - `crates/wildcard-dns/src/lib.rs`
  - `crates/wildcard-dns/src/config.rs`
  - `crates/wildcard-dns/src/error.rs`
  - `crates/wildcard-dns/src/normalize.rs`
  - `crates/wildcard-dns/src/matcher.rs`
- **Approach:**
  1. Add `thiserror = { workspace = true }` to `crates/wildcard-dns/Cargo.toml` and set `#![forbid(unsafe_code)]` in `lib.rs`.
  2. Define `ConfigError`, `DomainError`, and `PatternError` using `#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]`.
  3. Define `RegistryConfig`, `ZeroTtlPolicy`, `Default`, and `validate()`.
  4. Implement `normalize_domain` returning `Cow::Borrowed` when no trailing dot or uppercase byte is present; use `slice::array_windows` (Rust 1.94+) to reject `..` cleanly.
  5. Implement `CompiledMatcher::parse` covering `Site`, `Exact` (leading `.`), `Subdomain` (`*.`), `MatchAll` (`*`), `Prefix`, `Suffix`, and `Glob` (iterative two-pointer byte loop with backtrack indices `star_idx` and `match_idx` for zero-alloc linear/bounded execution).
- **Tips and hints:** Verify `matches_raw` assumes its input is already normalized by `normalize_domain`. Never use recursion in the `Glob` matcher. Run `cargo test -p wildcard-dns --lib` and `cargo clippy -p wildcard-dns --all-targets --all-features -- -D warnings`.
- **References:** [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md) (§4.1, §5.5), [crates/qos-pool/Cargo.toml](crates/qos-pool/Cargo.toml), [agentic/rust/RUST_ARCHITECT.md](agentic/rust/RUST_ARCHITECT.md) (§3, §7).

### Phase 2: Immutable Handles, Snapshots, Stats, and Bounded Secondary Index
- **Goal:** Implement `PatternId`, `PatternHandle`, `DomainSnapshot`, `Provenance`, `TagSet`, `RegistryStats`, `ClearReport`, and bounded 1:N secondary buckets.
- **Files to touch:**
  - `crates/wildcard-dns/src/pattern.rs`
  - `crates/wildcard-dns/src/snapshot.rs`
  - `crates/wildcard-dns/src/stats.rs`
  - `crates/wildcard-dns/src/index.rs`
  - `crates/wildcard-dns/src/lib.rs`
- **Approach:**
  1. Implement `PatternId(NonZeroU32)` and `PatternHandle` (`Arc<PatternInner>`) with `matches(&self, snapshot: &DomainSnapshot) -> bool` checking `snapshot.generation() != 0 && snapshot.generation() == self.inner.generation`.
  2. Implement `TagSet` over sorted `Box<[PatternId]>` with `contains` (`binary_search`) and `with_inserted` (returns new sorted `TagSet` for CoW updates).
  3. Implement `DomainSnapshot` (`Arc<SnapshotInner>`) with read-only getters (`entity_id`, `domain`, `ips`, `expires_at`, `last_seen`, `generation`, `matched_pattern_ids`) and `DomainSnapshot::for_dry_run`.
  4. Implement `SecondaryIndex` helpers in `index.rs` for `AuthoritativeIndex` (`Vec<DomainSnapshot>`) and `FallbackIndex` (`Vec<FallbackBinding>`): front-insertion with deduplication by `domain`, lazy expiry filtering, truncation to `max_entities_per_secondary_key`, recency lookup by `(last_seen, entity_id)`, entity removal, and bucket eviction when `len == max_secondary_keys`.
- **Tips and hints:** Keep `DomainSnapshot` construction `pub(crate)` except for `for_dry_run` so external callers cannot forge registry snapshots with non-zero generations. Use `let`-chains (Rust 1.88+, edition 2024) for concise bucket checks.
- **References:** [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md) (§4.1–§4.4, §5.1, §5.4), [agentic/rust/RUST_ARCHITECT.md](agentic/rust/RUST_ARCHITECT.md) (§3, §4).

### Phase 3: `WildcardDnsRegistry` Core Logic and Deterministic `*_at` Methods
- **Goal:** Implement the complete `WildcardDnsRegistry` covering Cold, Warm, Hot, and Maintenance paths with strict atomicity, throttling, IP merging, and cascading eviction.
- **Files to touch:**
  - `crates/wildcard-dns/src/registry.rs`
  - `crates/wildcard-dns/src/lib.rs`
- **Approach:**
  1. Define `RegistryState` inside `std::sync::RwLock<RegistryState>` holding `generation`, `next_pattern_id`, `next_entity_id`, `patterns` (`Vec<PatternHandle>` + `HashMap<Box<str>, PatternHandle>`), `canonical` (`HashMap<Box<str>, CanonicalEntry>`), `auth_index`, and `fallback_index`.
  2. Implement `sync_patterns` (validate-before-mutate outside lock, `generation += 1`, preserve existing `PatternId`, batch deduplication, CoW re-tag with `HashMap<u64, DomainSnapshot>` shared across all indices) and `track_pattern` (read-lock fast path, promote `generation` `0 -> 1` on first pattern, selective CoW re-tag of matching entities only).
  3. Implement `register_authoritative_at` (TTL clamping + `ZeroTtlPolicy`, live IP merge up to `max_ips_per_entity`, stale bucket cleanup for expired or truncated IPs, cascading eviction).
  4. Implement `register_fallback_at` (Half-TTL Write Throttling under read lock, non-destructive canonical upsert preserving authoritative `ips`, `fallback_ips` tracking for $O(\text{deg})$ eviction) and `resolve_or_register_at` (Double-Checked Locking).
  5. Implement `lookup_domain_at`, `lookup_ip_at` (Authoritative > Fallback priority), `prune_expired_at`, `clear_entities`, `generation`, `stats`, and wall-clock wrappers delegating with `Instant::now()`.
- **Tips and hints:** Guard against duplicate `IpAddr` values inside a single `register_authoritative` slice before acquiring the write lock. When `register_fallback_at` CoW-extends an existing live canonical snapshot's `expires_at`, update its `Arc` pointer in `AuthoritativeIndex` (via `snapshot.ips`) and `FallbackIndex` (via `entry.fallback_ips`) so all indices stay pointer-identical.
- **References:** [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md) (§5.2–§5.6, §6, §7), [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs) (poison recovery pattern).

### Phase 4: Integration Tests, Concurrency Stress Tests, and Documentation
- **Goal:** Verify every invariant across public API workflows, multi-threaded contention, and workspace quality gates, and add crate `README.md`.
- **Files to touch:**
  - `crates/wildcard-dns/tests/lifecycle.rs`
  - `crates/wildcard-dns/README.md`
- **Approach:**
  1. Write deterministic lifecycle tests in `tests/lifecycle.rs` exercising Cold/Warm/Hot flows, hot reload with in-flight stale snapshots, dry-run snapshots, dual-stack `A` + `AAAA` IP merging, fallback priority, Half-TTL throttling, cascading eviction, `prune_expired`, and `clear_entities`.
  2. Add an exhaustive fast-path vs fallback-path equivalence test across all seven `CompiledMatcher` variants and diverse domain corpora.
  3. Add a multi-threaded stress test spawning concurrent readers, authoritative writers, fallback writers, periodic `sync_patterns` reloaders, and `prune_expired` callers, asserting zero panics and strict capacity bounds at completion.
  4. Write concise `crates/wildcard-dns/README.md` documenting pattern syntax (`example.com`, `.example.com`, `*.example.com`, glob) and usage examples.
- **Tips and hints:** Never call `std::thread::sleep` in deterministic TTL tests; drive time exclusively via `base + Duration::from_secs(...)` passed to `*_at` methods. Run `just fmt-check`, `just lint`, `./run-tests.sh wildcard-dns`, and `just test`.
- **References:** [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) (§1–§3), [Justfile](Justfile), [crates/qos-pool/README.md](crates/qos-pool/README.md).

## 7. Implementation Guidance

### Approach Rationale

- **Write-time pre-tagging with immutable `Arc` snapshots:** Shifting wildcard matching from packet evaluation to domain discovery amortizes pattern cost over the domain's TTL and eliminates locks on the hot path.
- **Non-zero registry epochs (`generation >= 1` for issued handles):** Reserving `generation == 0` strictly for dry-run snapshots prevents a `track_pattern` call before the first `sync_patterns` from matching a `gen = 0` dry-run snapshot on the empty-tag fast path.
- **Per-entity `fallback_ips` tracking inside `CanonicalEntry`:** Storing fallback IP back-references inside the private `CanonicalEntry` keeps `DomainSnapshot::ips()` strictly authoritative while allowing cascading eviction to clean both secondary indices in $O(\text{deg})$ without scanning all IP buckets.
- **Concrete `IpAddr` and no external regex engine:** OpenWrt `aarch64` routers have tight RAM and flash budgets; zero-allocation ASCII byte matchers and fixed-size `IpAddr` keys maximize cache locality and minimize binary size.

### Prerequisites

- Read [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md) to understand DPRR terminology, invariants, and sequence diagrams.
- Read [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) and [agentic/rust/RUST_WORKFLOW.md](agentic/rust/RUST_WORKFLOW.md) to follow workspace test runners and verification gates.
- Understand Rust 2024 `let`-chains, `Cow<'_, str>` borrowing semantics, `Arc::ptr_eq` identity checks, and iterative two-pointer glob matching.

### Tips and Hints

- Verify every change with:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - `./run-tests.sh wildcard-dns`
  - `cargo test -p wildcard-dns --doc`
- Never suppress Clippy warnings with `#[allow(...)]` without documented justification per [agentic/rust/RUST_WORKFLOW.md](agentic/rust/RUST_WORKFLOW.md) (§4.7).
- Remember that `example.com` matches both apex and subdomains (`Site`), `.example.com` matches exact apex only (`Exact`), and `*.example.com` matches subdomains only (`Subdomain`).
- Test `sync_patterns` with both empty batches (`[]`, clearing all active patterns while bumping `generation`) and duplicate batches (`["example.com", "EXAMPLE.COM."]`, returning two handles with identical `PatternId`).

### Reference Material

- [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md): Source DPRR architecture specification, protocols, and invariants.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Workspace overview and record of the `wildcard-dns` placeholder stub.
- [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md): Root `./run-tests.sh` dispatch rules and `Justfile` verification recipes.
- [Cargo.toml](Cargo.toml): Workspace package settings (`edition = "2024"`, `rust-version = "1.100.1"`) and shared dependencies.
- [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs): Reference workspace pattern for `std::sync` lock poison recovery.
- [agentic/rust/RUST_ARCHITECT.md](agentic/rust/RUST_ARCHITECT.md): Rust architectural rules for boundaries, ownership, errors, and testing.
- [agentic/rust/RUST_WORKFLOW.md](agentic/rust/RUST_WORKFLOW.md): Rust verification gates and Clippy/fmt commands.

## 8. Testing Strategy

Per [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) (§2–§3), `wildcard-dns` needs no network namespaces or custom crate `run-tests.sh`. The root [run-tests.sh](run-tests.sh) automatically runs both unit (`--lib`) and integration (`tests/*.rs`) targets for `wildcard-dns` via Cargo fallback.

- **Unit tests (`cargo test -p wildcard-dns --lib` / `./run-tests.sh -u wildcard-dns`):**
  - `normalize.rs`: `Cow::Borrowed` zero-alloc path for already-normalized FQDNs; trailing dot stripping; uppercase folding; `_` label support; rejection of empty strings, leading dots, `..`, labels `> 63` bytes, FQDNs `> 253` bytes, leading/trailing `-`, and non-ASCII bytes.
  - `matcher.rs`: parsing, canonicalization, and matching across all seven variants (`Site`, `Exact`, `Subdomain`, `MatchAll`, `Prefix`, `Suffix`, `Glob`); rejection of leading `.` with wildcards, whitespace, and invalid characters; pathological glob patterns (`*a*a*a*...b`) verifying fast completion without backtracking blowup.
  - `config.rs`: `RegistryConfig::default().validate()` succeeds; every invalid bound (`min_ttl == 0`, `min_ttl > max_ttl`, zero capacities) returns `Err(ConfigError)`; `fallback_ttl == 0` succeeds and disables fallback indexing.
  - `index.rs`: bounded 1:N bucket insertion order, domain deduplication, expiry pruning, truncation at `max_entities_per_secondary_key`, `(last_seen, entity_id)` recency selection, and `max_secondary_keys` eviction.
  - `registry.rs`: deterministic `*_at` tests for TTL clamping, `ZeroTtlPolicy`, validate-before-mutate `sync_patterns`, empty batch `sync_patterns`, `PatternId` preservation, `track_pattern` before first `sync_patterns` (`generation` `0 -> 1`), CoW `Arc::ptr_eq` sharing, `register_authoritative` IP merging and `max_ips_per_entity` truncation, Double-Checked Locking in `resolve_or_register`, Half-TTL Write Throttling in `register_fallback`, cascading eviction, `prune_expired`, and `clear_entities`.
- **Integration tests (`./run-tests.sh -i wildcard-dns` -> `crates/wildcard-dns/tests/lifecycle.rs`):**
  - End-to-end Cold/Warm/Hot flows simulating DNS `A`+`AAAA` capture, DPI SNI fallback, hot reload while in-flight flows hold prior-generation snapshots, and dry-run evaluation via `DomainSnapshot::for_dry_run`.
  - Exhaustive fast-path vs fallback-path equivalence verification: `handle.matches(&cached_snapshot) == handle.matches(&dry_run_snapshot)` across all pattern variants and reload transitions.
  - Multi-threaded stress test running concurrent lookups, authoritative writes, fallback writes, `sync_patterns` reloads, and `prune_expired` calls without deadlocks or bound violations.
- **End-to-end workspace verification:**
  - `just fmt-check`, `just lint`, `./run-tests.sh wildcard-dns`, `cargo test -p wildcard-dns --doc`, and `just test` (`./run-tests.sh`).
- **Invariant checks:**
  - Published `DomainSnapshot` instances are immutable; all updates publish a new `Arc`.
  - Failed `sync_patterns` leaves active patterns, `generation`, and all cached entities unchanged.
  - `generation` is strictly monotonic; no issued `PatternHandle` has `generation == 0`.
  - `PatternHandle::matches` acquires zero locks, never accesses the registry, and allocates zero heap memory on both fast and fallback paths.
  - `AuthoritativeMapped` strictly overrides `FallbackMapped` while live; `register_fallback` never clears authoritative `ips`.
  - Every internal map and bucket respects configured capacity caps (`max_canonical_entities`, `max_secondary_keys`, `max_entities_per_secondary_key`, `max_ips_per_entity`), and evicted canonical entities leave zero dangling references in either secondary index.
- **Migration or rollback tests:** Verify workspace compilation (`cargo check --workspace --all-features`) after removing stub `wildcard_dns::crate_name()`.

Transfer these tests and invariant checks into Acceptance Criteria in `project/PLAN_wildcard_dns_crate.md` (local-only file).

## 9. Open Questions

- *(non-blocking)* Should `wildcard-dns` add an optional Cargo feature `tracing` to emit structured debug logs on `sync_patterns` reloads and cascading evictions, or keep zero logging dependencies in the initial implementation?
- *(non-blocking)* Should `crates/wildcard-dns/Cargo.toml` remain `publish = false` until Maxwell's daemon integrates it, or flip to publishable upon completion?
