# Architecture Proposal: `wildcard-dns` Crate
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Antigravity (agent session)
- **Created:** 2026-12-17
- **Status:** implemented
- **Implemented:** 2026-12-17

## 1. Summary

This proposal implements the `wildcard-dns` workspace crate ([crates/wildcard-dns](crates/wildcard-dns/src/lib.rs)) as a synchronous, zero-unsafe DNS domain registry. It follows the Deferred Pattern Resolution Registry (DPRR) architecture in [WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md). The crate compiles domain masks into `PatternHandle` values and pre-tags domains on write into immutable `DomainSnapshot` instances. It indexes `IpAddr` to domain mappings across authoritative and heuristic tiers, and matches rules with zero locks and zero heap allocations.

## 2. Motivation

Maxwell filters and shapes traffic by domain masks on OpenWrt `aarch64` routers at 2.5 Gbps line rate. Currently, [crates/wildcard-dns](crates/wildcard-dns/src/lib.rs) contains only a placeholder `crate_name()` function, as noted in [ARCHITECTURE.md](docs/ARCHITECTURE.md).

Without `wildcard-dns`, Maxwell faces four concrete bottlenecks from [WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md):

- **Repeated hot-path matching:** Checking FQDN strings against wildcard lists on every packet wastes CPU cycles and allocates memory.
- **Indirect IP addressing:** Early flow packets carry only a destination `IpAddr`, not a domain name.
- **Mixed attribution trust:** Passive DNS answers supply authoritative mappings, while TLS SNI and HTTP `Host` supply heuristic fallback mappings. Fallback entries must never override authoritative records.
- **Hot-reload hazards:** Reloading rules while active flows hold cached state causes false matches unless handles and snapshots enforce epoch guards.

## 3. Current Architecture

The workspace manifest [Cargo.toml](Cargo.toml) defines five crates on Rust edition 2024 (`rust-version = "1.100.1"`): `maxwell-core`, `wildcard-dns`, `nlink-tc`, `nlink-nft`, and `qos-pool`. ([ARCHITECTURE.md](docs/ARCHITECTURE.md) dates from 2026-12-06 and predates `nlink-nft` and `qos-pool`.)

- [crates/wildcard-dns/Cargo.toml](crates/wildcard-dns/Cargo.toml) declares `wildcard-dns` with `publish = false` and an empty `[dependencies]` section.
- [crates/wildcard-dns/src/lib.rs](crates/wildcard-dns/src/lib.rs) exports only `crate_name() -> &'static str` and one unit test.
- Zero other workspace crates import `wildcard-dns`.
- [run-tests.sh](run-tests.sh) discovers `wildcard-dns` via `cargo metadata` and runs `cargo test -p wildcard-dns --all-features` without network namespaces, per [TESTING_NOTES.md](docs/TESTING_NOTES.md).

```mermaid
flowchart TD
    WS["Workspace Cargo.toml (edition 2024, MSRV 1.100.1)"] --> CORE["maxwell-core (stub)"]
    WS --> DNS["wildcard-dns (stub: crate_name only)"]
    WS --> TC["nlink-tc"]
    WS --> NFT["nlink-nft"]
    WS --> QOS["qos-pool"]
```

## 4. Proposed Changes

`wildcard-dns` stays a focused DNS-domain crate with concrete `IpAddr` keys and zero `tokio` or `regex` dependencies. This keeps binary size and RAM usage small on OpenWrt routers while hiding internal storage behind immutable public types.

### Structural Changes

1. Update [crates/wildcard-dns/Cargo.toml](crates/wildcard-dns/Cargo.toml):
   - Add `thiserror = { workspace = true }` under `[dependencies]`.
   - Keep `publish = false` unchanged.
   - Update `description` to summarize the DPRR wildcard DNS registry.
2. Replace [crates/wildcard-dns/src/lib.rs](crates/wildcard-dns/src/lib.rs) with `#![forbid(unsafe_code)]`, crate documentation, and public re-exports from ten focused modules:
   - `crates/wildcard-dns/src/config.rs`: `RegistryConfig`, `ZeroTtlPolicy`, and configuration validation.
   - `crates/wildcard-dns/src/error.rs`: `ConfigError`, `DomainError`, and `PatternError` via `thiserror`.
   - `crates/wildcard-dns/src/normalize.rs`: zero-allocation `normalize_domain` returning `Result<Cow<'_, str>, DomainError>`.
   - `crates/wildcard-dns/src/matcher.rs`: `CompiledMatcher`, pattern parsing, canonicalization, and zero-allocation matching.
   - `crates/wildcard-dns/src/pattern.rs`: `PatternId(NonZeroU32)`, `PatternHandle`, and generation-guarded `matches`.
   - `crates/wildcard-dns/src/snapshot.rs`: `DomainSnapshot`, `Provenance`, internal `TagSet`, and `for_dry_run`.
   - `crates/wildcard-dns/src/index.rs`: bounded 1:N secondary buckets, `FallbackBinding`, recency selection, and index eviction.
   - `crates/wildcard-dns/src/stats.rs`: `RegistryStats` and `ClearReport`.
   - `crates/wildcard-dns/src/registry.rs`: `WildcardDnsRegistry`, `RegistryState`, and Cold/Warm/Hot/Maintenance methods plus `*_at` variants.
   - `crates/wildcard-dns/tests/lifecycle.rs`: integration and multi-threaded stress tests against the public API.

### Data and Type Changes

1. **FQDN normalization (`normalize.rs`):**
   - `normalize_domain(raw: &str) -> Result<Cow<'_, str>, DomainError>` strips at most one trailing dot and lowercases ASCII bytes.
   - It rejects empty strings, lone dots, leading dots, consecutive dots (`a..b`), and non-ASCII bytes.
   - It rejects domains over 253 bytes, labels over 63 bytes, labels starting or ending with `-`, and bytes outside `[a-zA-Z0-9-_]`.
   - When `raw` is already lowercase, valid, and lacks a trailing dot, it returns `Cow::Borrowed(raw)` with zero allocation.

2. **Domain pattern syntax and compilation (`matcher.rs`):**
   - Every pattern rejects whitespace, control bytes, empty strings, lone dots, internal `..`, and double trailing dots.
   - Every pattern rejects bytes outside `[a-zA-Z0-9-_.*?]`.
   - The parser strips at most one trailing dot, lowercases ASCII bytes, and collapses consecutive `*` into one `*`.
   - The parser rejects canonical patterns longer than 253 bytes after collapsing `*`.
   - A leading `.` selects `Exact` matching and rejects any `*` or `?` in the remainder.
   - Supported variants and canonical `normalized_text` forms:
     - `example.com` (or `example.com.`) -> `CompiledMatcher::Site("example.com")`, `normalized_text = "example.com"`: matches `example.com` and all subdomains.
     - `.example.com` (or `.example.com.`) -> `CompiledMatcher::Exact("example.com")`, `normalized_text = ".example.com"`: matches only `example.com`.
     - `*.example.com` -> `CompiledMatcher::Subdomain("example.com")`, `normalized_text = "*.example.com"`: matches only subdomains, excluding `example.com`.
     - `*` -> `CompiledMatcher::MatchAll`, `normalized_text = "*"`: matches every valid normalized domain.
     - `cdn.*` -> `CompiledMatcher::Prefix("cdn.")`, `normalized_text = "cdn.*"`: matches domains starting with `cdn.`.
     - `*cdn.net` -> `CompiledMatcher::Suffix("cdn.net")`, `normalized_text = "*cdn.net"`: matches domains ending with `cdn.net`.
     - General masks (`api.*.example.com`, `v?.cdn.net`) -> `CompiledMatcher::Glob(canonical)`, `normalized_text = canonical`: iterative two-pointer byte matcher supporting `*` and `?` with zero allocations and no recursion.
   - Distinct `normalized_text` forms prevent collisions between `Site`, `Exact`, and `Subdomain` during deduplication and `PatternId` preservation.

3. **Immutable handles and snapshots (`pattern.rs`, `snapshot.rs`):**
   - `PatternId(NonZeroU32)`: compact `Copy` identifier (`>= 1`) with niche optimization.
   - `PatternHandle`: `Clone` wrapper around `Arc<PatternInner>` holding `id`, `normalized_text: Box<str>`, `matcher: CompiledMatcher`, and `generation: u64`.
   - `DomainSnapshot`: `Clone` wrapper around `Arc<SnapshotInner>` holding `entity_id: u64`, `domain: Box<str>`, `ips: Box<[IpAddr]>`, `expires_at: Instant`, `last_seen: Instant`, `generation: u64`, `tagged_up_to: u32`, and `matched_patterns: TagSet`.
   - `tagged_up_to: u32` stores the highest allocated `PatternId` when `matched_patterns` was computed (`0` for dry-run snapshots).
   - `TagSet`: private wrapper around sorted `Box<[PatternId]>` using `binary_search`, isolating future migration to a bitset.
   - `DomainSnapshot::for_dry_run(domain: &str) -> Result<Self, DomainError>`: constructs an uncached snapshot with `entity_id = 0`, `generation = 0`, `tagged_up_to = 0`, empty `ips`, and empty `TagSet`.
   - `Provenance`: `DirectCanonical`, `AuthoritativeMapped`, and `FallbackMapped`.

4. **Generation-and-watermark guarded matching (`pattern.rs`):**
   - `PatternHandle::matches(&self, snapshot: &DomainSnapshot) -> bool` evaluates:
     ```rust
     if snapshot.generation() != 0
         && snapshot.generation() == self.inner.generation
         && self.inner.id.get() <= snapshot.tagged_up_to()
     {
         snapshot.contains_pattern(self.inner.id)
     } else {
         self.inner.matcher.matches_raw(snapshot.domain())
     }
     ```
   - Fast path runs in $O(\log K)$ without locks or allocations.
   - Fallback path handles prior-epoch snapshots, dry-run snapshots (`generation == 0`), and in-flight snapshots created before an incremental `track_pattern` call (`id > tagged_up_to`), with zero locks and zero allocations.

5. **Configuration, statistics, and public `WildcardDnsRegistry` API (`config.rs`, `stats.rs`, `registry.rs`):**
   - `RegistryConfig::default()` sets OpenWrt-safe defaults: `min_ttl = 60s`, `max_ttl = 3600s`, `resolve_ttl = 300s`, `fallback_ttl = 120s`, `zero_ttl_policy = ZeroTtlPolicy::UseMaxTtl`, `max_canonical_entities = 16_384`, `max_secondary_keys = 32_768`, `max_entities_per_secondary_key = 8`, `max_ips_per_entity = 32`.
   - `RegistryConfig::validate()` rejects `min_ttl == 0`, `min_ttl > max_ttl`, `resolve_ttl == 0`, and any zero capacity limit. `fallback_ttl == Duration::ZERO` is valid and disables fallback indexing.
   - `RegistryStats` exposes `pattern_count`, `canonical_count`, `auth_secondary_count`, `fallback_secondary_count`, and `generation`.
   - `ClearReport` exposes `canonical_cleared: u64` and `secondary_cleared: u64`.
   - Public registry contract (including `pub` deterministic `*_at` methods for external testing):
     ```rust
     impl WildcardDnsRegistry {
         pub fn new(config: RegistryConfig) -> Result<Self, ConfigError>;

         // Cold Path
         pub fn sync_patterns<I, S>(&self, patterns: I) -> Result<Vec<PatternHandle>, PatternError>
         where
             I: IntoIterator<Item = S>,
             S: AsRef<str>;
         pub fn track_pattern(&self, pattern: &str) -> Result<PatternHandle, PatternError>;

         // Warm Path
         pub fn register_authoritative(&self, domain: &str, ips: &[IpAddr], ttl_secs: u32) -> Result<DomainSnapshot, DomainError>;
         pub fn register_authoritative_at(&self, domain: &str, ips: &[IpAddr], ttl_secs: u32, now: Instant) -> Result<DomainSnapshot, DomainError>;
         pub fn register_fallback(&self, domain: &str, ip: IpAddr) -> Result<(), DomainError>;
         pub fn register_fallback_at(&self, domain: &str, ip: IpAddr, now: Instant) -> Result<(), DomainError>;
         pub fn resolve_or_register(&self, domain: &str) -> Option<DomainSnapshot>;
         pub fn resolve_or_register_at(&self, domain: &str, now: Instant) -> Option<DomainSnapshot>;

         // Hot Path
         pub fn lookup_domain(&self, domain: &str) -> Option<DomainSnapshot>;
         pub fn lookup_domain_at(&self, domain: &str, now: Instant) -> Option<DomainSnapshot>;
         pub fn lookup_ip(&self, ip: IpAddr) -> Option<(DomainSnapshot, Provenance)>;
         pub fn lookup_ip_at(&self, ip: IpAddr, now: Instant) -> Option<(DomainSnapshot, Provenance)>;

         // Maintenance & Observability
         pub fn prune_expired(&self) -> u64;
         pub fn prune_expired_at(&self, now: Instant) -> u64;
         pub fn clear_entities(&self) -> ClearReport;
         pub fn generation(&self) -> u64;
         pub fn stats(&self) -> RegistryStats;
     }
     ```

### Concurrency and State Changes

1. **Single synchronous lock (`std::sync::RwLock<RegistryState>`):**
   - Private `read_state()` and `write_state()` helpers recover from poison via `PoisonError::into_inner`, matching [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs).
   - No external callbacks run under the lock (No-Lock-Nesting invariant).
   - All domain normalization, pattern parsing, and compilation run before acquiring a write lock.

2. **`entity_id` stability across CoW updates:**
   - All CoW updates to a live canonical entity (`sync_patterns`, `track_pattern`, `register_authoritative_at`, `register_fallback_at`) preserve its `entity_id`.
   - Only creating a new canonical entry or replacing an expired entry allocates a fresh monotonic `entity_id`.

3. **Epoch management, `sync_patterns`, and `track_pattern`:**
   - `generation` starts at `0` and increments by `1` on every successful `sync_patterns`.
   - `sync_patterns` validates and compiles all patterns before acquiring the write lock. Any error leaves patterns, `generation`, and entities unchanged.
   - Unchanged `normalized_text` entries retain their previous `PatternId`. Duplicate inputs in one batch return clones of the same `PatternHandle`.
   - Pattern ID allocation uses `checked_add(1)` and returns `PatternError::IdSpaceExhausted` on `u32::MAX` overflow.
   - `sync_patterns` removes expired canonical entries, recomputes `TagSet` and `tagged_up_to = current_max_pattern_id` for live entries, and builds `entity_id -> NewSnapshot`. One pass over `AuthoritativeIndex` and `FallbackIndex` replaces all live pointers with the shared `Arc` and removes expired entries and empty buckets.
   - `track_pattern` checks for an existing `normalized_text` under a read lock first.
   - When `track_pattern` adds a new pattern at `generation == 0`, it promotes `generation` to `1` and CoW-updates all live `gen == 0` snapshots to `generation = 1` and `tagged_up_to = new_id` (adding `new_id` to matching ones).
   - When `track_pattern` adds a new pattern at `generation >= 1`, it keeps `generation` unchanged and CoW-updates only matching live snapshots (updating `tagged_up_to = new_id` and refreshing their `Arc` in both secondary indices). In-flight snapshots created earlier have `old_tagged_up_to < new_id` and safely take the fallback path.

4. **Authoritative IP merge for dual-stack DNS (`register_authoritative_at`):**
   - Clamps `ttl_secs` to `[min_ttl, max_ttl]`, applying `zero_ttl_policy` when `ttl_secs == 0`.
   - Accepts empty `ips: &[]`: creates a canonical entry with empty `ips` if absent/expired, or refreshes a live entry without removing existing IPs.
   - For a live canonical entity (`expires_at > now`), merges deduplicated incoming `ips` ahead of retained `snapshot.ips` and truncates at `max_ips_per_entity`.
   - Computes `expires_at = existing.expires_at.max(now + clamped_ttl)` on live merges so a short-TTL `AAAA` answer does not shorten a live `A` answer.
   - Publishes a new `DomainSnapshot` preserving `entity_id` with `last_seen = now`. Updates `AuthoritativeIndex` buckets for incoming IPs (moving to front), refreshes snapshot pointers in retained `AuthoritativeIndex` buckets and in all `FallbackIndex` buckets listed in `entry.fallback_ips`, and removes the domain from any IP bucket truncated by `max_ips_per_entity`.
   - For an expired existing canonical entity (`expires_at <= now`), clears its stale links in both secondary indices first and inserts a fresh entity with a new `entity_id` and only incoming `ips`.

5. **Double-Checked Locking (`resolve_or_register_at`):**
   - Normalizes the domain outside the lock, returning `None` on invalid syntax.
   - Checks `CanonicalStore` under a read lock and returns `Some(snapshot)` if live.
   - On miss or expiry, acquires the write lock, re-checks, pre-tags, enforces capacity limits, and inserts a new snapshot with `resolve_ttl`.

6. **Half-TTL Write Throttling and bounded `fallback_ips` (`register_fallback_at`):**
   - Returns `Ok(())` immediately if `fallback_ttl.is_zero()`.
   - Under a read lock, inspects `FallbackIndex[ip].first()`. If the front entry matches the normalized domain, matches `state.generation`, has remaining binding TTL `> fallback_ttl / 2`, and the canonical entry is live with remaining TTL `> fallback_ttl / 2`, returns `Ok(())` without a write lock.
   - Under a write lock, re-checks and ensures a live canonical entry exists without erasing authoritative `ips`. If the existing canonical snapshot already has `expires_at >= now + fallback_ttl`, reuses its `Arc`; otherwise CoW-extends `expires_at` to `now + fallback_ttl` (preserving `entity_id` and refreshing `Arc` pointers in `AuthoritativeIndex` and `FallbackIndex`).
   - Updates `CanonicalEntry.fallback_ips` without duplicates (moving `ip` to most-recent position). If `fallback_ips.len() > max_ips_per_entity`, removes the oldest fallback IP from `fallback_ips` and removes that domain from `FallbackIndex[oldest_ip]`.
   - Upserts `FallbackBinding` at the front of `FallbackIndex[ip]`.

7. **Tiered lookup (`lookup_ip_at`), reverse-index sync, and cascading eviction:**
   - `lookup_ip_at` selects the live entry with maximum `(last_seen, entity_id)` in `AuthoritativeIndex[ip]` (`Provenance::AuthoritativeMapped`). Only when none exists does it select the live entry (`binding.expires_at > now && binding.snapshot.expires_at > now`) with maximum `(binding.last_seen, binding.snapshot.entity_id())` in `FallbackIndex[ip]` (`Provenance::FallbackMapped`).
   - `CanonicalStore` stores `CanonicalEntry { snapshot: DomainSnapshot, fallback_ips: Vec<IpAddr> }`.
   - Whenever `FallbackIndex` drops a binding during bucket truncation (`max_entities_per_secondary_key`), `max_secondary_keys` eviction, or `prune_expired_at`, the registry removes that `ip` from the corresponding `CanonicalEntry.fallback_ips`.
   - When `CanonicalStore` reaches `max_canonical_entities`, cascading eviction removes an expired entry first or else the live entry with minimum `(last_seen, entity_id)`. It removes the victim from `AuthoritativeIndex` via `victim.snapshot.ips` and from `FallbackIndex` via `victim.fallback_ips` in $O(\text{deg})$, deleting empty buckets.
   - When `AuthoritativeIndex` or `FallbackIndex` reaches `max_secondary_keys`, it evicts a fully expired bucket first or else the bucket whose newest live entry has minimum `(last_seen, entity_id)`.
   - `prune_expired_at(now)` purges expired entries across all three stores and deletes empty buckets. `clear_entities()` clears all entities and secondary buckets while preserving compiled patterns and `generation`.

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
    CS -.->|"shared Arc + bounded fallback_ips"| FI
    FLOW -->|"lookup_domain / lookup_ip"| CS
    FLOW -->|"tier 1"| AI
    FLOW -->|"tier 2"| FI
    FLOW -->|"DomainSnapshot + Provenance"| RULE
```

### Integration Changes

`wildcard-dns` introduces no kernel syscalls, sockets, or FFI boundaries. Downstream Maxwell crates call `WildcardDnsRegistry` synchronously and schedule periodic `prune_expired()` ticks from their own runtime loop.

## 5. Trade-offs

### Benefits

- **Lock-free, zero-allocation hot-path matching:** `PatternHandle::matches` reads immutable `Arc` data with zero locks and zero allocations on both fast and fallback paths.
- **Zero-downtime reloads and sound incremental tracking:** Both `generation` and `tagged_up_to` watermarks protect in-flight snapshots across `sync_patterns` and `track_pattern`.
- **Dual-stack DNS correctness:** Merging live IPs and taking `max` TTL prevents `AAAA` responses from erasing or truncating live `A` records.
- **Strictly bounded memory for OpenWrt:** Explicit caps on all maps, buckets, `ips`, and `fallback_ips` cap worst-case RAM (~8–15 MiB at default limits) against cardinality-explosion attacks.
- **Minimal dependency footprint:** Depending only on `thiserror` avoids `tokio` and `regex` bloat on flash-constrained routers.

### Costs and Risks

- **Write-lock pause during `sync_patterns`:** Synchronous CoW re-tagging holds the write lock for $O(N \cdot P)$ work. Mitigation: validation and compilation run outside the lock, baseline limits keep pauses in low milliseconds, and `TagSet`/`PatternStore` stay encapsulated for future trie or async re-tagging.
- **Linear victim scan on eviction:** Selecting the oldest `(last_seen, entity_id)` victim scans `CanonicalStore` ($O(N)$) only when capacity is full. Mitigation: `prune_expired` keeps occupancy below the cap, and `CanonicalStore` can later switch to `S3-FIFO` or an indexed heap without API changes.
- **Non-standard leading-dot exact syntax:** Using `example.com` for site-wide match and `.example.com` for exact match differs from common proxy conventions. Mitigation: document the syntax table prominently in rustdoc, `README.md`, and error messages, and cover every form in tests.
- **Removing placeholder `crate_name()`:** Deleting `wildcard_dns::crate_name()` alters the stub API. Mitigation: zero callers exist across the workspace.

### Alternatives Considered

- **Generic `DeferredPatternRegistry<SecondaryKey>`:** Rejected because Maxwell uses only `IpAddr` secondary keys; concrete `IpAddr` avoids trait-bound noise and preserves `Copy` ergonomics.
- **Using the `regex` crate for general wildcards:** Rejected because `regex` adds ~1–2 MiB of binary bloat on Cortex-A53 routers; an iterative two-pointer glob matcher handles `*` and `?` with zero allocations.
- **Using `parking_lot::RwLock`:** Rejected to avoid an extra dependency; Linux `std::sync::RwLock` uses futex directly and matches `qos-pool`.
- **Replacing `ips` on every `register_authoritative` call:** Rejected because dual-stack clients issue separate `A` and `AAAA` queries milliseconds apart.

## 6. Implementation Plan

Execute this plan using the Standard change plan workflow in [WORKFLOW.md](agentic/WORKFLOW.md) (`project/PLAN_wildcard_dns_crate.md`, local-only). This work triggers two High-Risk Categories under [WORKFLOW.md](agentic/WORKFLOW.md): **public API or public interface** and **concurrency, shared state, or locking**.

### Phase 1: Manifest, Config, Errors, Normalization, and Pattern Matcher
- **Goal:** Configure `crates/wildcard-dns/Cargo.toml` and implement domain validation, pattern compilation, and zero-allocation matching with unit tests.
- **Files to touch:**
  - `crates/wildcard-dns/Cargo.toml`
  - `crates/wildcard-dns/src/lib.rs`
  - `crates/wildcard-dns/src/config.rs`
  - `crates/wildcard-dns/src/error.rs`
  - `crates/wildcard-dns/src/normalize.rs`
  - `crates/wildcard-dns/src/matcher.rs`
- **Approach:**
  1. Add `thiserror = { workspace = true }` to `crates/wildcard-dns/Cargo.toml` and add `#![forbid(unsafe_code)]` to `lib.rs`.
  2. Define `ConfigError`, `DomainError`, and `PatternError` with `#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]`.
  3. Define `RegistryConfig`, `ZeroTtlPolicy`, `Default`, and `validate()`.
  4. Implement `normalize_domain` returning `Cow::Borrowed` when no trailing dot or uppercase byte appears; use `slice::array_windows` (Rust 1.94+) to reject `..`.
  5. Implement `CompiledMatcher::parse` covering `Site`, `Exact` (leading `.`), `Subdomain` (`*.`), `MatchAll` (`*`), `Prefix`, `Suffix`, and `Glob` (iterative two-pointer loop using `star_idx` and `match_idx` with zero allocations). Enforce the `<= 253` canonical byte limit and reject `..` and leading `.` with wildcards.
- **Tips and hints:** `matches_raw` assumes its input passed `normalize_domain`. Never use recursion in the `Glob` matcher. Run `cargo test -p wildcard-dns --lib` and `cargo clippy -p wildcard-dns --all-targets --all-features -- -D warnings`.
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
  1. Implement `PatternId(NonZeroU32)` and `PatternHandle` (`Arc<PatternInner>`) with `matches(&self, snapshot: &DomainSnapshot) -> bool` checking `snapshot.generation() != 0 && snapshot.generation() == self.inner.generation && self.inner.id.get() <= snapshot.tagged_up_to()`.
  2. Implement `TagSet` over sorted `Box<[PatternId]>` with `contains` (`binary_search`) and `with_inserted` for CoW updates.
  3. Implement `DomainSnapshot` (`Arc<SnapshotInner>`) with `tagged_up_to`, read-only getters, and `DomainSnapshot::for_dry_run`.
  4. Implement `SecondaryIndex` helpers in `index.rs` for `AuthoritativeIndex` (`Vec<DomainSnapshot>`) and `FallbackIndex` (`Vec<FallbackBinding>`): front-insertion with domain deduplication, lazy expiry filtering, truncation at `max_entities_per_secondary_key` (returning dropped domains so `fallback_ips` stays in sync), recency lookup by `(last_seen, entity_id)`, entity removal, and bucket eviction at `max_secondary_keys`.
- **Tips and hints:** Keep `DomainSnapshot` constructors `pub(crate)` except `for_dry_run` so external callers cannot forge non-zero generations. Use `let`-chains (Rust 1.88+, edition 2024) for bucket checks.
- **References:** [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md) (§4.1–§4.4, §5.1, §5.4), [agentic/rust/RUST_ARCHITECT.md](agentic/rust/RUST_ARCHITECT.md) (§3, §4).

### Phase 3: `WildcardDnsRegistry` Core Logic and Deterministic `*_at` Methods
- **Goal:** Implement `WildcardDnsRegistry` across Cold, Warm, Hot, and Maintenance paths with atomicity, throttling, IP merge, bounded `fallback_ips`, and cascading eviction.
- **Files to touch:**
  - `crates/wildcard-dns/src/registry.rs`
  - `crates/wildcard-dns/src/lib.rs`
- **Approach:**
  1. Define `RegistryState` inside `std::sync::RwLock<RegistryState>` holding `generation`, `next_pattern_id`, `next_entity_id`, `patterns`, `canonical` (`HashMap<Box<str>, CanonicalEntry>`), `auth_index`, and `fallback_index`.
  2. Implement `sync_patterns` (validate-before-mutate outside lock, `generation += 1`, preserve existing `PatternId`, batch deduplication, CoW re-tag setting `tagged_up_to` and sharing one `Arc` via `entity_id -> NewSnapshot`) and `track_pattern` (read-lock fast path; promote `0 -> 1` updating all live `gen == 0` snapshots; at `generation >= 1` CoW-update only matching snapshots with `tagged_up_to = new_id`).
  3. Implement `register_authoritative_at` (TTL clamping + `ZeroTtlPolicy`, empty `ips` support, live IP merge up to `max_ips_per_entity`, `expires_at = existing.expires_at.max(now + clamped_ttl)`, preserve `entity_id`, refresh `Arc` in both `AuthoritativeIndex` and `FallbackIndex`, cascading eviction).
  4. Implement `register_fallback_at` (Half-TTL Write Throttling under read lock, non-destructive canonical upsert preserving `entity_id` and authoritative `ips`, deduplicated `fallback_ips` capped at `max_ips_per_entity`, reverse cleanup on eviction/truncation/prune) and `resolve_or_register_at` (Double-Checked Locking).
  5. Implement `lookup_domain_at`, `lookup_ip_at` (Authoritative > Fallback), `prune_expired_at`, `clear_entities`, `generation`, `stats`, and wall-clock wrappers delegating with `Instant::now()`.
- **Tips and hints:** Deduplicate incoming `ips` before acquiring the write lock. Keep one shared helper `refresh_secondary_pointers` so `register_authoritative_at`, `register_fallback_at`, and `track_pattern` never leave stale `Arc` pointers in either secondary index.
- **References:** [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md) (§5.2–§5.6, §6, §7), [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs) (poison recovery).

### Phase 4: Integration Tests, Concurrency Stress Tests, and Documentation
- **Goal:** Verify every invariant across public API workflows, multi-threaded contention, and workspace gates, and add crate `README.md`.
- **Files to touch:**
  - `crates/wildcard-dns/tests/lifecycle.rs`
  - `crates/wildcard-dns/README.md`
- **Approach:**
  1. Write deterministic lifecycle tests in `tests/lifecycle.rs` covering Cold/Warm/Hot flows, hot reload with in-flight snapshots, `track_pattern` with in-flight snapshots, dry-run evaluation, `A`+`AAAA` IP merge, TTL preservation on merge, empty `ips`, fallback priority, Half-TTL throttling, bounded `fallback_ips`, cascading eviction, `prune_expired`, and `clear_entities`.
  2. Add an exhaustive fast-path vs fallback-path equivalence test across all seven `CompiledMatcher` variants and reload transitions.
  3. Add a multi-threaded stress test running concurrent lookups, authoritative writes, fallback writes, `sync_patterns`, `track_pattern`, and `prune_expired`, asserting zero panics and strict capacity bounds.
  4. Write concise `crates/wildcard-dns/README.md` documenting pattern syntax (`example.com`, `.example.com`, `*.example.com`, glob) and usage examples.
- **Tips and hints:** Never call `std::thread::sleep` in TTL tests; pass synthetic `Instant` offsets to `*_at` methods. Run `just fmt-check`, `just lint`, `./run-tests.sh wildcard-dns`, and `just test`.
- **References:** [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) (§1–§3), [Justfile](Justfile), [crates/qos-pool/README.md](crates/qos-pool/README.md).

## 7. Implementation Guidance

### Approach Rationale

- **Write-time pre-tagging with immutable `Arc` snapshots:** Shifting wildcard matching from packet evaluation to domain discovery amortizes pattern cost over TTL and removes hot-path locks.
- **Dual guard (`generation` + `tagged_up_to`):** Reserving `generation == 0` for dry-run and tracking `tagged_up_to: u32` prevents false negatives when `track_pattern` adds a pattern while a thread holds an earlier snapshot from the same `generation`.
- **Bounded `fallback_ips` inside `CanonicalEntry`:** Tracking deduplicated fallback IPs (capped at `max_ips_per_entity` and synced on bucket eviction/truncation/prune) keeps `DomainSnapshot::ips()` strictly authoritative while preserving $O(\text{deg})$ cascading eviction and bounded RAM.
- **Concrete `IpAddr` and zero regex engine:** Fixed-size `IpAddr` keys and zero-allocation ASCII byte matchers minimize RAM and flash usage on OpenWrt `aarch64` routers.

### Prerequisites

- Read [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md) for DPRR concepts, sequence flows, and invariants.
- Read [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) and [agentic/rust/RUST_WORKFLOW.md](agentic/rust/RUST_WORKFLOW.md) for workspace test runners and verification gates.
- Understand Rust 2024 `let`-chains, `Cow<'_, str>`, `Arc::ptr_eq`, and iterative two-pointer glob matching.

### Tips and Hints

- Verify every phase with:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - `./run-tests.sh wildcard-dns`
  - `cargo test -p wildcard-dns --doc`
- Baseline note for Rust `1.100.1`: `cargo check` and `cargo clippy` emit 5 pre-existing workspace manifest warnings in [Cargo.toml](Cargo.toml) (`workspace.dev-dependencies` and unused workspace dependencies `core`, `nlink-nft`, `qos-pool`, `wildcard-dns`). These are baseline warnings and do not fail `-D warnings`.
- Never suppress Clippy warnings with `#[allow(...)]` without documented justification per [agentic/rust/RUST_WORKFLOW.md](agentic/rust/RUST_WORKFLOW.md) (§4.7).
- Remember the exact pattern semantics: `example.com` is `Site` (apex + subdomains), `.example.com` is `Exact` (apex only), and `*.example.com` is `Subdomain` (subdomains only).

### Reference Material

- [docs/WILDCARD_DNS_RU.md](docs/WILDCARD_DNS_RU.md): Source DPRR architecture specification, protocols, and invariants.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Workspace overview and record of the `wildcard-dns` stub.
- [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md): Root `./run-tests.sh` dispatch rules and `Justfile` recipes.
- [Cargo.toml](Cargo.toml): Workspace package settings (`edition = "2024"`, `rust-version = "1.100.1"`) and shared dependencies.
- [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs): Reference workspace pattern for `std::sync` poison recovery.
- [agentic/rust/RUST_ARCHITECT.md](agentic/rust/RUST_ARCHITECT.md): Rust architectural rules for boundaries, ownership, errors, and testing.
- [agentic/rust/RUST_WORKFLOW.md](agentic/rust/RUST_WORKFLOW.md): Rust verification gates and Clippy/fmt commands.

## 8. Testing Strategy

Per [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) (§2–§3), `wildcard-dns` needs no network namespaces or custom crate `run-tests.sh`. The root [run-tests.sh](run-tests.sh) runs both unit (`--lib`) and integration (`tests/*.rs`) targets for `wildcard-dns` via Cargo fallback.

- **Unit tests (`cargo test -p wildcard-dns --lib` / `./run-tests.sh -u wildcard-dns`):**
  - `normalize.rs`: `Cow::Borrowed` zero-alloc path; trailing dot stripping; uppercase folding; `_` label support; rejection of empty strings, leading dots, `..`, labels `> 63` bytes, FQDNs `> 253` bytes, leading/trailing `-`, and non-ASCII bytes.
  - `matcher.rs`: parsing, canonicalization, and matching across all seven variants (`Site`, `Exact`, `Subdomain`, `MatchAll`, `Prefix`, `Suffix`, `Glob`); rejection of leading `.` with wildcards, internal `..`, canonical length `> 253`, whitespace, and invalid bytes; pathological globs (`*a*a*a*...b`) completing quickly.
  - `config.rs`: `RegistryConfig::default().validate()` succeeds; every invalid bound returns `Err(ConfigError)`; `fallback_ttl == 0` disables fallback indexing.
  - `index.rs`: bounded 1:N bucket order, domain deduplication, expiry pruning, truncation at `max_entities_per_secondary_key`, `(last_seen, entity_id)` recency selection, and `max_secondary_keys` eviction.
  - `registry.rs`: deterministic `*_at` tests for TTL clamping, `ZeroTtlPolicy`, validate-before-mutate `sync_patterns`, empty and duplicate batches, `PatternId` stability, `track_pattern` `0 -> 1` promotion, `track_pattern` with stale in-flight snapshot (`id > tagged_up_to`), CoW `Arc::ptr_eq` across all three stores, `register_authoritative` IP merge + `max` TTL + empty `ips` + `max_ips_per_entity` truncation, `resolve_or_register` DCL, `register_fallback` Half-TTL throttling + bounded `fallback_ips`, cascading eviction, `prune_expired`, and `clear_entities`.
- **Integration tests (`./run-tests.sh -i wildcard-dns` -> `crates/wildcard-dns/tests/lifecycle.rs`):**
  - Cold/Warm/Hot lifecycle simulating DNS `A`+`AAAA` capture, DPI SNI fallback, hot reload with in-flight snapshots, `track_pattern` with in-flight snapshots, and dry-run evaluation.
  - Exhaustive fast-path vs fallback-path equivalence: `handle.matches(&cached) == handle.matches(&dry_run)` across all seven matcher variants and reload transitions.
  - Multi-threaded stress test running concurrent lookups, authoritative writes, fallback writes, `sync_patterns`, `track_pattern`, and `prune_expired` without deadlocks or cap violations.
- **End-to-end workspace verification:**
  - `just fmt-check`, `just lint`, `./run-tests.sh wildcard-dns`, `cargo test -p wildcard-dns --doc`, and `just test`.
- **Invariant checks:**
  - Published `DomainSnapshot` instances are immutable; live updates preserve `entity_id` and publish a new `Arc`.
  - Failed `sync_patterns` leaves active patterns, `generation`, and all entities unchanged.
  - `generation` is strictly monotonic; no issued `PatternHandle` has `generation == 0`.
  - `PatternHandle::matches` takes zero locks, never accesses the registry, allocates zero heap memory, and never produces false negatives after `sync_patterns` or `track_pattern`.
  - `AuthoritativeMapped` strictly overrides `FallbackMapped` while live; `register_fallback` never erases authoritative `ips`.
  - Every map, bucket, `snapshot.ips`, and `CanonicalEntry.fallback_ips` stays within configured caps, and evicted canonical entities leave zero dangling links in either secondary index.
- **Migration or rollback tests:** Verify workspace compilation (`cargo check --workspace --all-features`) after removing stub `wildcard_dns::crate_name()`.

Transfer these tests and invariant checks into Acceptance Criteria in `project/PLAN_wildcard_dns_crate.md` (local-only file).

## 9. Open Questions

- *(non-blocking)* Should `wildcard-dns` add an optional Cargo feature `tracing` to emit structured debug logs on `sync_patterns` reloads and cascading evictions, or keep zero logging dependencies initially?
- *(non-blocking)* Should `crates/wildcard-dns/Cargo.toml` remain `publish = false` until Maxwell's daemon integrates it, or flip to publishable upon completion?

## Validation Record

- **Validated:** 2026-12-17 (per [VALIDATE.md](agentic/VALIDATE.md), toolchain `rustc 1.100.1` / `clippy 0.1.100`)
- **Findings:** 2 `critical`, 4 `warning`, 1 `note` — all 7 resolved in place on 2026-12-17:
  - `critical` #1 (resolved): Added `tagged_up_to: u32` watermark guard to `PatternHandle::matches` and full `gen == 0` promotion on first `track_pattern` to eliminate in-flight false negatives.
  - `critical` #2 (resolved): Bounded and deduplicated `CanonicalEntry::fallback_ips` to `max_ips_per_entity` and synchronized cleanup across `FallbackIndex` eviction, truncation, and pruning.
  - `warning` #3 (resolved): Specified `entity_id` preservation across live CoW updates and required `register_authoritative_at` to refresh `FallbackIndex` snapshot pointers.
  - `warning` #4 (resolved): Specified empty `ips: &[]` acceptance and `existing.expires_at.max(now + clamped_ttl)` merge semantics for dual-stack `A`+`AAAA` updates.
  - `warning` #5 (resolved): Added explicit `pub` method signatures for `WildcardDnsRegistry`, including `pub` `*_at` methods.
  - `warning` #6 (resolved): Specified exact wildcard validation bounds (reject internal `..`, reject leading `.` with wildcards, cap canonical pattern length at `<= 253` bytes).
  - `note` #7 (resolved): Documented the 5 baseline Cargo `1.100.1` workspace manifest warnings in Section 7 and shortened compound sentences for [STYLE.md](agentic/STYLE.md) compliance.
- **Remaining open items:** 0 `blocking`, 2 `non-blocking` (listed in Section 9).
