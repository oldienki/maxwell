use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

use crate::config::RegistryConfig;
use crate::error::{ConfigError, DomainError, PatternError};
use crate::index::{AuthoritativeIndex, FallbackBinding, FallbackIndex};
use crate::matcher::CompiledMatcher;
use crate::normalize::normalize_domain;
use crate::pattern::{PatternHandle, PatternId};
use crate::snapshot::{DomainSnapshot, Provenance, SnapshotInit, TagSet};
use crate::stats::{ClearReport, RegistryStats};

struct CanonicalEntry {
    snapshot: DomainSnapshot,
    /// Deduplicated MRU list of IPs in `FallbackIndex` referencing this domain.
    /// Bounded to `config.max_ips_per_entity`.
    fallback_ips: Vec<IpAddr>,
}

struct RegistryState {
    generation: u64,
    /// Next unallocated raw `PatternId` (`1..=u32::MAX`, or `0` once exhausted).
    next_pattern_id: u32,
    next_entity_id: u64,
    /// Active compiled patterns kept sorted ascending by [`PatternId`].
    patterns: Vec<PatternHandle>,
    patterns_by_text: HashMap<Box<str>, PatternHandle>,
    canonical: HashMap<Box<str>, CanonicalEntry>,
    auth_index: AuthoritativeIndex,
    fallback_index: FallbackIndex,
}

impl RegistryState {
    fn new() -> Self {
        Self {
            generation: 0,
            next_pattern_id: 1,
            next_entity_id: 1,
            patterns: Vec::new(),
            patterns_by_text: HashMap::new(),
            canonical: HashMap::new(),
            auth_index: AuthoritativeIndex::default(),
            fallback_index: FallbackIndex::default(),
        }
    }

    #[inline]
    fn current_max_pattern_id(&self) -> u32 {
        if self.next_pattern_id == 0 {
            u32::MAX
        } else {
            self.next_pattern_id - 1
        }
    }

    fn remaining_pattern_id_capacity(&self) -> u64 {
        if self.next_pattern_id == 0 {
            0
        } else {
            u64::from(u32::MAX) - u64::from(self.next_pattern_id) + 1
        }
    }

    fn alloc_pattern_id(&mut self) -> Result<PatternId, PatternError> {
        let raw = NonZeroU32::new(self.next_pattern_id).ok_or(PatternError::IdSpaceExhausted)?;
        self.next_pattern_id = self.next_pattern_id.checked_add(1).unwrap_or(0);
        Ok(PatternId::from_non_zero(raw))
    }

    fn alloc_entity_id(&mut self) -> u64 {
        let id = self.next_entity_id;
        self.next_entity_id = self.next_entity_id.saturating_add(1);
        id
    }

    fn compute_tags(&self, normalized_domain: &str) -> TagSet {
        let mut matched = Vec::new();
        for handle in &self.patterns {
            if handle.matches_normalized(normalized_domain) {
                matched.push(handle.id());
            }
        }
        TagSet::from_sorted(matched)
    }

    fn remove_dropped_fallback_links(&mut self, dropped: Vec<(Box<str>, IpAddr)>) {
        for (domain, ip) in dropped {
            if let Some(entry) = self.canonical.get_mut(&domain) {
                entry.fallback_ips.retain(|&existing| existing != ip);
            }
        }
    }

    fn remove_canonical_and_links(&mut self, domain: &str) -> bool {
        let Some(entry) = self.canonical.remove(domain) else {
            return false;
        };
        for &ip in entry.snapshot.ips() {
            self.auth_index.remove_domain(ip, domain);
        }
        for ip in entry.fallback_ips {
            self.fallback_index.remove_domain(ip, domain);
        }
        true
    }

    fn evict_one_canonical(&mut self, now: Instant) {
        let mut expired_victim: Option<Box<str>> = None;
        let mut oldest_live: Option<(Box<str>, (Instant, u64))> = None;

        for (domain, entry) in &self.canonical {
            if entry.snapshot.expires_at() <= now {
                expired_victim = Some(domain.clone());
                break;
            }
            let key = (entry.snapshot.last_seen(), entry.snapshot.entity_id());
            if oldest_live.as_ref().is_none_or(|(_, best)| key < *best) {
                oldest_live = Some((domain.clone(), key));
            }
        }

        if let Some(victim) = expired_victim.or_else(|| oldest_live.map(|(d, _)| d)) {
            self.remove_canonical_and_links(&victim);
        }
    }

    fn refresh_secondary_pointers(
        &mut self,
        snapshot: &DomainSnapshot,
        fallback_ips: &[IpAddr],
        now: Instant,
    ) {
        for &ip in snapshot.ips() {
            self.auth_index.refresh_snapshot(ip, snapshot, now);
        }
        let mut dropped = Vec::new();
        for &fb_ip in fallback_ips {
            dropped.extend(self.fallback_index.refresh_snapshot(fb_ip, snapshot, now));
        }
        self.remove_dropped_fallback_links(dropped);
    }
}

/// Synchronous, thread-safe Deferred Pattern Resolution Registry (DPRR) for DNS domains.
pub struct WildcardDnsRegistry {
    config: RegistryConfig,
    state: RwLock<RegistryState>,
}

impl WildcardDnsRegistry {
    /// Creates a new registry after validating `config`.
    pub fn new(config: RegistryConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            state: RwLock::new(RegistryState::new()),
        })
    }

    /// Atomically replaces the active pattern set and increments `generation`.
    ///
    /// Validates and compiles all input patterns before acquiring the write lock.
    /// Any error leaves active patterns, `generation`, and cached entities unchanged.
    /// Patterns whose canonical text existed in the previous generation keep their [`PatternId`].
    pub fn sync_patterns<I, S>(&self, patterns: I) -> Result<Vec<PatternHandle>, PatternError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed_batch = Vec::new();
        for raw in patterns {
            parsed_batch.push(CompiledMatcher::parse(raw.as_ref())?);
        }

        let mut state = self.write_state();

        // Validate ID space before mutating state.
        let mut seen_new = std::collections::HashSet::new();
        for parsed in &parsed_batch {
            if !state.patterns_by_text.contains_key(&parsed.normalized_text) {
                seen_new.insert(parsed.normalized_text.clone());
            }
        }
        if (seen_new.len() as u64) > state.remaining_pattern_id_capacity() {
            return Err(PatternError::IdSpaceExhausted);
        }

        let next_gen = state.generation + 1;
        let mut new_by_text: HashMap<Box<str>, PatternHandle> =
            HashMap::with_capacity(parsed_batch.len());
        let mut new_patterns: Vec<PatternHandle> = Vec::with_capacity(parsed_batch.len());
        let mut result_handles: Vec<PatternHandle> = Vec::with_capacity(parsed_batch.len());

        for parsed in parsed_batch {
            if let Some(dup) = new_by_text.get(&parsed.normalized_text) {
                result_handles.push(dup.clone());
                continue;
            }
            let id = if let Some(prev) = state.patterns_by_text.get(&parsed.normalized_text) {
                prev.id()
            } else {
                state.alloc_pattern_id()?
            };
            let handle =
                PatternHandle::new(id, parsed.normalized_text.clone(), parsed.matcher, next_gen);
            new_by_text.insert(parsed.normalized_text, handle.clone());
            new_patterns.push(handle.clone());
            result_handles.push(handle);
        }

        new_patterns.sort_by_key(PatternHandle::id);

        state.generation = next_gen;
        state.patterns = new_patterns;
        state.patterns_by_text = new_by_text;

        let now = Instant::now();
        let watermark = state.current_max_pattern_id();
        let mut retagged: HashMap<u64, DomainSnapshot> =
            HashMap::with_capacity(state.canonical.len());

        let state_ref = &mut *state;
        let patterns_ref = &state_ref.patterns;
        state_ref.canonical.retain(|_, entry| {
            if entry.snapshot.expires_at() <= now {
                return false;
            }
            let old = &entry.snapshot;
            let mut matched = Vec::new();
            for h in patterns_ref {
                if h.matches_normalized(old.domain()) {
                    matched.push(h.id());
                }
            }
            let new_snap = DomainSnapshot::new(SnapshotInit {
                entity_id: old.entity_id(),
                domain: old.domain_boxed(),
                ips: old.ips_boxed(),
                expires_at: old.expires_at(),
                last_seen: old.last_seen(),
                generation: next_gen,
                tagged_up_to: watermark,
                matched_patterns: TagSet::from_sorted(matched),
            });
            retagged.insert(new_snap.entity_id(), new_snap.clone());
            entry.snapshot = new_snap;
            true
        });

        state.auth_index.retag_with_map(&retagged, now);
        let dropped_fb = state.fallback_index.retag_with_map(&retagged, now);
        state.remove_dropped_fallback_links(dropped_fb);

        Ok(result_handles)
    }

    /// Incrementally registers a single pattern or returns the existing [`PatternHandle`].
    ///
    /// When `generation == 0`, promotes `generation` to `1` and updates all live `gen == 0`
    /// snapshots. When `generation >= 1`, CoW-updates only live snapshots matching the new
    /// pattern while preserving safety for in-flight snapshots via `tagged_up_to`.
    pub fn track_pattern(&self, pattern: &str) -> Result<PatternHandle, PatternError> {
        let parsed = CompiledMatcher::parse(pattern)?;

        {
            let state = self.read_state();
            if let Some(existing) = state.patterns_by_text.get(&parsed.normalized_text) {
                return Ok(existing.clone());
            }
        }

        let mut state = self.write_state();
        if let Some(existing) = state.patterns_by_text.get(&parsed.normalized_text) {
            return Ok(existing.clone());
        }

        let id = state.alloc_pattern_id()?;
        let promoted_from_zero = state.generation == 0;
        if promoted_from_zero {
            state.generation = 1;
        }
        let current_gen = state.generation;

        let handle = PatternHandle::new(
            id,
            parsed.normalized_text.clone(),
            parsed.matcher,
            current_gen,
        );
        state.patterns.push(handle.clone());
        state.patterns.sort_by_key(PatternHandle::id);
        state
            .patterns_by_text
            .insert(parsed.normalized_text, handle.clone());

        let now = Instant::now();
        let watermark = state.current_max_pattern_id();

        if promoted_from_zero {
            let mut retagged: HashMap<u64, DomainSnapshot> =
                HashMap::with_capacity(state.canonical.len());
            state.canonical.retain(|_, entry| {
                if entry.snapshot.expires_at() <= now {
                    return false;
                }
                let old = &entry.snapshot;
                let tags = if handle.matches_normalized(old.domain()) {
                    old.tag_set().with_inserted(id)
                } else {
                    old.tag_set().clone()
                };
                let new_snap = DomainSnapshot::new(SnapshotInit {
                    entity_id: old.entity_id(),
                    domain: old.domain_boxed(),
                    ips: old.ips_boxed(),
                    expires_at: old.expires_at(),
                    last_seen: old.last_seen(),
                    generation: current_gen,
                    tagged_up_to: watermark,
                    matched_patterns: tags,
                });
                retagged.insert(new_snap.entity_id(), new_snap.clone());
                entry.snapshot = new_snap;
                true
            });
            state.auth_index.retag_with_map(&retagged, now);
            let dropped_fb = state.fallback_index.retag_with_map(&retagged, now);
            state.remove_dropped_fallback_links(dropped_fb);
        } else {
            let mut updates: Vec<(DomainSnapshot, Vec<IpAddr>)> = Vec::new();
            for entry in state.canonical.values_mut() {
                if entry.snapshot.expires_at() <= now {
                    continue;
                }
                if !handle.matches_normalized(entry.snapshot.domain()) {
                    continue;
                }
                let old = &entry.snapshot;
                let new_snap = DomainSnapshot::new(SnapshotInit {
                    entity_id: old.entity_id(),
                    domain: old.domain_boxed(),
                    ips: old.ips_boxed(),
                    expires_at: old.expires_at(),
                    last_seen: old.last_seen(),
                    generation: current_gen,
                    tagged_up_to: watermark,
                    matched_patterns: old.tag_set().with_inserted(id),
                });
                entry.snapshot = new_snap.clone();
                updates.push((new_snap, entry.fallback_ips.clone()));
            }
            for (new_snap, fb_ips) in updates {
                state.refresh_secondary_pointers(&new_snap, &fb_ips, now);
            }
        }

        Ok(handle)
    }

    /// Registers an authoritative DNS observation using `Instant::now()`.
    pub fn register_authoritative(
        &self,
        domain: &str,
        ips: &[IpAddr],
        ttl_secs: u32,
    ) -> Result<DomainSnapshot, DomainError> {
        self.register_authoritative_at(domain, ips, ttl_secs, Instant::now())
    }

    /// Registers an authoritative DNS observation at deterministic timestamp `now`.
    pub fn register_authoritative_at(
        &self,
        domain: &str,
        ips: &[IpAddr],
        ttl_secs: u32,
        now: Instant,
    ) -> Result<DomainSnapshot, DomainError> {
        let norm = normalize_domain(domain)?;
        let ttl = self.config.clamp_authoritative_ttl(ttl_secs);
        let new_expires_at = now + ttl;

        let mut unique_incoming = Vec::with_capacity(ips.len().min(self.config.max_ips_per_entity));
        for &ip in ips {
            if !unique_incoming.contains(&ip) {
                unique_incoming.push(ip);
                if unique_incoming.len() >= self.config.max_ips_per_entity {
                    break;
                }
            }
        }

        let mut state = self.write_state();
        let current_gen = state.generation;
        let watermark = state.current_max_pattern_id();

        let existing_live = state
            .canonical
            .get(norm.as_ref())
            .is_some_and(|e| e.snapshot.expires_at() > now);

        if existing_live {
            let (entity_id, expires_at, merged_ips, truncated_ips, tags, fallback_ips) = {
                let entry = state
                    .canonical
                    .get(norm.as_ref())
                    .expect("verified live canonical entry exists");
                let old = &entry.snapshot;

                let mut merged = unique_incoming.clone();
                let mut truncated = Vec::new();
                for &old_ip in old.ips() {
                    if merged.contains(&old_ip) {
                        continue;
                    }
                    if merged.len() < self.config.max_ips_per_entity {
                        merged.push(old_ip);
                    } else {
                        truncated.push(old_ip);
                    }
                }

                let tags = if old.generation() == current_gen && old.tagged_up_to() == watermark {
                    old.tag_set().clone()
                } else {
                    state.compute_tags(norm.as_ref())
                };

                (
                    old.entity_id(),
                    old.expires_at().max(new_expires_at),
                    merged,
                    truncated,
                    tags,
                    entry.fallback_ips.clone(),
                )
            };

            let new_snap = DomainSnapshot::new(SnapshotInit {
                entity_id,
                domain: norm.as_ref().into(),
                ips: merged_ips.clone().into_boxed_slice(),
                expires_at,
                last_seen: now,
                generation: current_gen,
                tagged_up_to: watermark,
                matched_patterns: tags,
            });

            if let Some(entry) = state.canonical.get_mut(norm.as_ref()) {
                entry.snapshot = new_snap.clone();
            }

            for ip in truncated_ips {
                state.auth_index.remove_domain(ip, norm.as_ref());
            }
            for &ip in &unique_incoming {
                state.auth_index.upsert(
                    ip,
                    new_snap.clone(),
                    now,
                    self.config.max_secondary_keys,
                    self.config.max_entities_per_secondary_key,
                );
            }
            for &ip in &merged_ips {
                if !unique_incoming.contains(&ip) {
                    state.auth_index.refresh_snapshot(ip, &new_snap, now);
                }
            }

            let mut dropped_fb = Vec::new();
            for fb_ip in fallback_ips {
                dropped_fb.extend(state.fallback_index.refresh_snapshot(fb_ip, &new_snap, now));
            }
            state.remove_dropped_fallback_links(dropped_fb);

            return Ok(new_snap);
        }

        // Remove expired entry if present before fresh insert.
        if state.canonical.contains_key(norm.as_ref()) {
            state.remove_canonical_and_links(norm.as_ref());
        }

        if state.canonical.len() >= self.config.max_canonical_entities {
            state.evict_one_canonical(now);
        }

        let entity_id = state.alloc_entity_id();
        let tags = state.compute_tags(norm.as_ref());
        let domain_boxed: Box<str> = norm.into_owned().into_boxed_str();
        let new_snap = DomainSnapshot::new(SnapshotInit {
            entity_id,
            domain: domain_boxed.clone(),
            ips: unique_incoming.clone().into_boxed_slice(),
            expires_at: new_expires_at,
            last_seen: now,
            generation: current_gen,
            tagged_up_to: watermark,
            matched_patterns: tags,
        });

        state.canonical.insert(
            domain_boxed,
            CanonicalEntry {
                snapshot: new_snap.clone(),
                fallback_ips: Vec::new(),
            },
        );

        for ip in unique_incoming {
            state.auth_index.upsert(
                ip,
                new_snap.clone(),
                now,
                self.config.max_secondary_keys,
                self.config.max_entities_per_secondary_key,
            );
        }

        Ok(new_snap)
    }

    /// Registers a heuristic fallback binding (for example TLS SNI / HTTP Host) using `Instant::now()`.
    pub fn register_fallback(&self, domain: &str, ip: IpAddr) -> Result<(), DomainError> {
        self.register_fallback_at(domain, ip, Instant::now())
    }

    /// Registers a heuristic fallback binding at deterministic timestamp `now`.
    ///
    /// Applies Half-TTL Write Throttling under a read lock and bounds per-entity fallback IPs.
    pub fn register_fallback_at(
        &self,
        domain: &str,
        ip: IpAddr,
        now: Instant,
    ) -> Result<(), DomainError> {
        if self.config.fallback_ttl.is_zero() {
            return Ok(());
        }

        let norm = normalize_domain(domain)?;
        let half_ttl = self.config.fallback_ttl / 2;

        // Fast read-lock check (Half-TTL Write Throttling).
        {
            let state = self.read_state();
            if Self::is_fallback_throttled(&state, norm.as_ref(), ip, now, half_ttl) {
                return Ok(());
            }
        }

        let mut state = self.write_state();
        if Self::is_fallback_throttled(&state, norm.as_ref(), ip, now, half_ttl) {
            return Ok(());
        }

        let fb_expires_at = now + self.config.fallback_ttl;
        let current_gen = state.generation;
        let watermark = state.current_max_pattern_id();

        let existing_live = state
            .canonical
            .get(norm.as_ref())
            .is_some_and(|e| e.snapshot.expires_at() > now);

        let snapshot = if existing_live {
            let needs_cow = {
                let old = &state
                    .canonical
                    .get(norm.as_ref())
                    .expect("verified live canonical entry exists")
                    .snapshot;
                old.expires_at() < fb_expires_at
                    || old.generation() != current_gen
                    || old.tagged_up_to() != watermark
            };

            if needs_cow {
                let (new_snap, fb_ips) = {
                    let entry = state
                        .canonical
                        .get(norm.as_ref())
                        .expect("verified live canonical entry exists");
                    let old = &entry.snapshot;
                    let tags = if old.generation() == current_gen && old.tagged_up_to() == watermark
                    {
                        old.tag_set().clone()
                    } else {
                        state.compute_tags(norm.as_ref())
                    };
                    let snap = DomainSnapshot::new(SnapshotInit {
                        entity_id: old.entity_id(),
                        domain: old.domain_boxed(),
                        ips: old.ips_boxed(),
                        expires_at: old.expires_at().max(fb_expires_at),
                        last_seen: now,
                        generation: current_gen,
                        tagged_up_to: watermark,
                        matched_patterns: tags,
                    });
                    (snap, entry.fallback_ips.clone())
                };
                if let Some(entry) = state.canonical.get_mut(norm.as_ref()) {
                    entry.snapshot = new_snap.clone();
                }
                state.refresh_secondary_pointers(&new_snap, &fb_ips, now);
                new_snap
            } else {
                state
                    .canonical
                    .get(norm.as_ref())
                    .expect("verified live canonical entry exists")
                    .snapshot
                    .clone()
            }
        } else {
            if state.canonical.contains_key(norm.as_ref()) {
                state.remove_canonical_and_links(norm.as_ref());
            }
            if state.canonical.len() >= self.config.max_canonical_entities {
                state.evict_one_canonical(now);
            }
            let entity_id = state.alloc_entity_id();
            let tags = state.compute_tags(norm.as_ref());
            let domain_boxed: Box<str> = norm.as_ref().into();
            let new_snap = DomainSnapshot::new(SnapshotInit {
                entity_id,
                domain: domain_boxed.clone(),
                ips: Box::new([]),
                expires_at: fb_expires_at,
                last_seen: now,
                generation: current_gen,
                tagged_up_to: watermark,
                matched_patterns: tags,
            });
            state.canonical.insert(
                domain_boxed,
                CanonicalEntry {
                    snapshot: new_snap.clone(),
                    fallback_ips: Vec::new(),
                },
            );
            new_snap
        };

        // Maintain deduplicated, bounded MRU fallback_ips for O(deg) cascading eviction.
        let mut evicted_fb_ips = Vec::new();
        if let Some(entry) = state.canonical.get_mut(norm.as_ref()) {
            entry.fallback_ips.retain(|&existing| existing != ip);
            entry.fallback_ips.insert(0, ip);
            while entry.fallback_ips.len() > self.config.max_ips_per_entity {
                if let Some(oldest) = entry.fallback_ips.pop() {
                    evicted_fb_ips.push(oldest);
                }
            }
        }
        for old_ip in evicted_fb_ips {
            state.fallback_index.remove_domain(old_ip, norm.as_ref());
        }

        let dropped = state.fallback_index.upsert(
            ip,
            FallbackBinding {
                snapshot,
                last_seen: now,
                expires_at: fb_expires_at,
            },
            now,
            self.config.max_secondary_keys,
            self.config.max_entities_per_secondary_key,
        );
        state.remove_dropped_fallback_links(dropped);

        Ok(())
    }

    /// Resolves a live canonical snapshot or lazily registers it using Double-Checked Locking.
    pub fn resolve_or_register(&self, domain: &str) -> Option<DomainSnapshot> {
        self.resolve_or_register_at(domain, Instant::now())
    }

    /// Resolves or lazily registers a canonical snapshot at deterministic timestamp `now`.
    pub fn resolve_or_register_at(&self, domain: &str, now: Instant) -> Option<DomainSnapshot> {
        let norm = normalize_domain(domain).ok()?;

        {
            let state = self.read_state();
            if let Some(entry) = state.canonical.get(norm.as_ref())
                && entry.snapshot.expires_at() > now
            {
                return Some(entry.snapshot.clone());
            }
        }

        let mut state = self.write_state();
        if let Some(entry) = state.canonical.get(norm.as_ref())
            && entry.snapshot.expires_at() > now
        {
            return Some(entry.snapshot.clone());
        }

        if state.canonical.contains_key(norm.as_ref()) {
            state.remove_canonical_and_links(norm.as_ref());
        }
        if state.canonical.len() >= self.config.max_canonical_entities {
            state.evict_one_canonical(now);
        }

        let entity_id = state.alloc_entity_id();
        let tags = state.compute_tags(norm.as_ref());
        let domain_boxed: Box<str> = norm.into_owned().into_boxed_str();
        let new_snap = DomainSnapshot::new(SnapshotInit {
            entity_id,
            domain: domain_boxed.clone(),
            ips: Box::new([]),
            expires_at: now + self.config.resolve_ttl,
            last_seen: now,
            generation: state.generation,
            tagged_up_to: state.current_max_pattern_id(),
            matched_patterns: tags,
        });

        state.canonical.insert(
            domain_boxed,
            CanonicalEntry {
                snapshot: new_snap.clone(),
                fallback_ips: Vec::new(),
            },
        );
        Some(new_snap)
    }

    /// Looks up a live canonical snapshot by domain name using `Instant::now()`.
    pub fn lookup_domain(&self, domain: &str) -> Option<DomainSnapshot> {
        self.lookup_domain_at(domain, Instant::now())
    }

    /// Looks up a live canonical snapshot by domain name at deterministic timestamp `now`.
    pub fn lookup_domain_at(&self, domain: &str, now: Instant) -> Option<DomainSnapshot> {
        let norm = normalize_domain(domain).ok()?;
        let state = self.read_state();
        let entry = state.canonical.get(norm.as_ref())?;
        if entry.snapshot.expires_at() > now {
            Some(entry.snapshot.clone())
        } else {
            None
        }
    }

    /// Looks up the most recent live domain mapped to `ip` (`Authoritative` > `Fallback`).
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<(DomainSnapshot, Provenance)> {
        self.lookup_ip_at(ip, Instant::now())
    }

    /// Looks up the most recent live domain mapped to `ip` at deterministic timestamp `now`.
    pub fn lookup_ip_at(&self, ip: IpAddr, now: Instant) -> Option<(DomainSnapshot, Provenance)> {
        let state = self.read_state();
        if let Some(snap) = state.auth_index.lookup(ip, now) {
            return Some((snap, Provenance::AuthoritativeMapped));
        }
        state
            .fallback_index
            .lookup(ip, now)
            .map(|snap| (snap, Provenance::FallbackMapped))
    }

    /// Purges expired canonical and secondary entries using `Instant::now()`.
    pub fn prune_expired(&self) -> u64 {
        self.prune_expired_at(Instant::now())
    }

    /// Purges expired canonical and secondary entries at deterministic timestamp `now`.
    pub fn prune_expired_at(&self, now: Instant) -> u64 {
        let mut state = self.write_state();
        let expired_domains: Vec<Box<str>> = state
            .canonical
            .iter()
            .filter(|(_, entry)| entry.snapshot.expires_at() <= now)
            .map(|(domain, _)| domain.clone())
            .collect();

        let mut pruned = 0u64;
        for domain in expired_domains {
            if state.remove_canonical_and_links(&domain) {
                pruned += 1;
            }
        }

        pruned += state.auth_index.prune_expired(now);
        let (fb_pruned, dropped_fb) = state.fallback_index.prune_expired(now);
        pruned += fb_pruned;
        state.remove_dropped_fallback_links(dropped_fb);

        pruned
    }

    /// Clears all cached entities and secondary indices while keeping patterns and `generation`.
    pub fn clear_entities(&self) -> ClearReport {
        let mut state = self.write_state();
        let canonical_cleared = state.canonical.len() as u64;
        state.canonical.clear();
        let secondary_cleared = state.auth_index.clear() + state.fallback_index.clear();
        ClearReport {
            canonical_cleared,
            secondary_cleared,
        }
    }

    /// Returns the current monotonic pattern generation (`0` before the first pattern is added).
    pub fn generation(&self) -> u64 {
        self.read_state().generation
    }

    /// Returns a point-in-time occupancy and generation snapshot.
    pub fn stats(&self) -> RegistryStats {
        let state = self.read_state();
        RegistryStats {
            pattern_count: state.patterns.len(),
            canonical_count: state.canonical.len(),
            auth_secondary_count: state.auth_index.len(),
            fallback_secondary_count: state.fallback_index.len(),
            generation: state.generation,
        }
    }

    fn is_fallback_throttled(
        state: &RegistryState,
        norm_domain: &str,
        ip: IpAddr,
        now: Instant,
        half_ttl: std::time::Duration,
    ) -> bool {
        if let Some(top) = state.fallback_index.top(ip)
            && top.snapshot.domain() == norm_domain
            && top.snapshot.generation() == state.generation
            && top.snapshot.tagged_up_to() == state.current_max_pattern_id()
            && top.expires_at > now
            && top.snapshot.expires_at() > now
            && top.expires_at.saturating_duration_since(now) > half_ttl
            && top.snapshot.expires_at().saturating_duration_since(now) > half_ttl
        {
            return true;
        }
        false
    }

    fn read_state(&self) -> RwLockReadGuard<'_, RegistryState> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, RegistryState> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::*;
    use crate::config::ZeroTtlPolicy;

    fn v4(d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, d))
    }

    fn v6(d: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, d))
    }

    #[test]
    fn sync_patterns_is_atomic_preserves_ids_deduplicates_and_shares_cow_arcs() {
        let reg = WildcardDnsRegistry::new(RegistryConfig::default()).unwrap();
        let t0 = Instant::now();

        let h1 = reg
            .sync_patterns([
                "example.com",
                ".example.com",
                "*.example.com",
                "EXAMPLE.COM.",
            ])
            .unwrap();
        assert_eq!(reg.generation(), 1);
        assert_eq!(h1.len(), 4);
        assert_eq!(h1[0].id(), h1[3].id());
        assert_ne!(h1[0].id(), h1[1].id());
        assert_ne!(h1[0].id(), h1[2].id());

        let snap = reg
            .register_authoritative_at("api.example.com", &[v4(1)], 300, t0)
            .unwrap();
        reg.register_fallback_at("api.example.com", v4(2), t0)
            .unwrap();

        assert!(h1[0].matches(&snap)); // Site
        assert!(!h1[1].matches(&snap)); // Exact (.example.com)
        assert!(h1[2].matches(&snap)); // Subdomain (*.example.com)

        // Invalid batch leaves generation, patterns, and snapshots untouched.
        assert!(reg.sync_patterns(["valid.com", "bad..pattern"]).is_err());
        assert_eq!(reg.generation(), 1);
        assert_eq!(reg.stats().pattern_count, 3);

        // Reload keeping "*.example.com" preserves its PatternId and CoW-updates shared Arcs.
        let h2 = reg.sync_patterns(["*.example.com", "other.org"]).unwrap();
        assert_eq!(reg.generation(), 2);
        assert_eq!(h2[0].id(), h1[2].id());

        let canon = reg.lookup_domain_at("api.example.com", t0).unwrap();
        let (auth, p_auth) = reg.lookup_ip_at(v4(1), t0).unwrap();
        let (fb, p_fb) = reg.lookup_ip_at(v4(2), t0).unwrap();
        assert_eq!(p_auth, Provenance::AuthoritativeMapped);
        assert_eq!(p_fb, Provenance::FallbackMapped);
        assert!(canon.ptr_eq(&auth));
        assert!(canon.ptr_eq(&fb));
        assert_eq!(canon.entity_id(), snap.entity_id());

        // In-flight old snapshot (gen=1) stays accurate against new handles (gen=2).
        assert!(h2[0].matches(&snap));
        assert!(!h2[1].matches(&snap));

        // Empty sync clears patterns and bumps generation.
        let empty = reg.sync_patterns(std::iter::empty::<&str>()).unwrap();
        assert!(empty.is_empty());
        assert_eq!(reg.generation(), 3);
        assert_eq!(reg.stats().pattern_count, 0);
    }

    #[test]
    fn track_pattern_promotes_zero_generation_and_guards_in_flight_snapshots() {
        let reg = WildcardDnsRegistry::new(RegistryConfig::default()).unwrap();
        let t0 = Instant::now();

        // Register two domains while generation == 0.
        let _s_match = reg
            .register_authoritative_at("a.svc.local", &[v4(1)], 300, t0)
            .unwrap();
        let _s_other = reg
            .register_authoritative_at("other.local", &[v4(2)], 300, t0)
            .unwrap();
        assert_eq!(reg.generation(), 0);

        // First track_pattern promotes generation 0 -> 1 and upgrades all live gen==0 entries.
        let h1 = reg.track_pattern("*.svc.local").unwrap();
        assert_eq!(reg.generation(), 1);
        assert_eq!(h1.generation(), 1);
        assert_eq!(
            reg.lookup_domain_at("other.local", t0)
                .unwrap()
                .generation(),
            1
        );

        // Capture in-flight snapshot of "other.local" before tracking a matching pattern.
        let in_flight = reg.lookup_domain_at("other.local", t0).unwrap();
        assert_eq!(in_flight.generation(), 1);
        assert!(!h1.matches(&in_flight));

        // Track new pattern matching "other.local" in the SAME generation=1.
        let h2 = reg.track_pattern("other.local").unwrap();
        assert_eq!(reg.generation(), 1);
        assert_eq!(h2.generation(), 1);

        // Must NOT produce false negative on in-flight snapshot!
        assert!(h2.matches(&in_flight));
        // Updated snapshot in registry has the tag baked in and shares Arc with Auth index.
        let updated = reg.lookup_domain_at("other.local", t0).unwrap();
        let (auth, _) = reg.lookup_ip_at(v4(2), t0).unwrap();
        assert!(updated.ptr_eq(&auth));
        assert!(updated.matched_pattern_ids().contains(&h2.id()));
        assert!(h2.matches(&updated));

        // Duplicate track_pattern returns identical PatternId.
        let h2_dup = reg.track_pattern("OTHER.LOCAL.").unwrap();
        assert_eq!(h2_dup.id(), h2.id());
    }

    #[test]
    fn register_authoritative_merges_dual_stack_ips_preserves_max_ttl_and_refreshes_fallback() {
        let cfg = RegistryConfig {
            min_ttl: Duration::from_secs(60),
            max_ttl: Duration::from_secs(3_600),
            max_ips_per_entity: 2,
            zero_ttl_policy: ZeroTtlPolicy::UseMinTtl,
            ..RegistryConfig::default()
        };
        let reg = WildcardDnsRegistry::new(cfg).unwrap();
        let t0 = Instant::now();

        // Register A record with long TTL (1000s) and a fallback IP.
        let s1 = reg
            .register_authoritative_at("dual.example.com", &[v4(1)], 1_000, t0)
            .unwrap();
        reg.register_fallback_at("dual.example.com", v4(99), t0)
            .unwrap();
        assert_eq!(s1.expires_at(), t0 + Duration::from_secs(1_000));

        // Register AAAA record 1s later with shorter TTL (60s) -> merges IPs and keeps 1000s TTL.
        let t1 = t0 + Duration::from_secs(1);
        let s2 = reg
            .register_authoritative_at("dual.example.com", &[v6(1)], 60, t1)
            .unwrap();
        assert_eq!(s2.entity_id(), s1.entity_id());
        assert_eq!(s2.ips(), &[v6(1), v4(1)]);
        assert_eq!(s2.expires_at(), t0 + Duration::from_secs(1_000));

        // Both authoritative IPs and fallback IP point to the exact same new Arc.
        let (a_v4, _) = reg.lookup_ip_at(v4(1), t1).unwrap();
        let (a_v6, _) = reg.lookup_ip_at(v6(1), t1).unwrap();
        let (fb, prov) = reg.lookup_ip_at(v4(99), t1).unwrap();
        assert_eq!(prov, Provenance::FallbackMapped);
        assert!(s2.ptr_eq(&a_v4));
        assert!(s2.ptr_eq(&a_v6));
        assert!(s2.ptr_eq(&fb));

        // 3rd IP truncates oldest (v4(1)) due to max_ips_per_entity=2 and removes its auth link.
        let t2 = t0 + Duration::from_secs(2);
        let s3 = reg
            .register_authoritative_at("dual.example.com", &[v4(2)], 0, t2)
            .unwrap();
        assert_eq!(s3.ips(), &[v4(2), v6(1)]);
        assert!(reg.lookup_ip_at(v4(1), t2).is_none());
        assert!(reg.lookup_ip_at(v4(2), t2).unwrap().0.ptr_eq(&s3));

        // Empty ips refreshes live entry without dropping existing IPs.
        let t3 = t0 + Duration::from_secs(3);
        let s4 = reg
            .register_authoritative_at("dual.example.com", &[], 2_000, t3)
            .unwrap();
        assert_eq!(s4.ips(), &[v4(2), v6(1)]);
        assert_eq!(s4.expires_at(), t3 + Duration::from_secs(2_000));
    }

    #[test]
    fn fallback_throttling_trust_priority_and_bounded_fallback_ips() {
        let cfg = RegistryConfig {
            fallback_ttl: Duration::from_secs(100),
            max_ips_per_entity: 2,
            ..RegistryConfig::default()
        };
        let reg = WildcardDnsRegistry::new(cfg).unwrap();
        let t0 = Instant::now();

        reg.register_fallback_at("cdn.example.com", v4(10), t0)
            .unwrap();
        let first_snap = reg.lookup_ip_at(v4(10), t0).unwrap().0;

        // At t0 + 30s, remaining TTL is 70s > 50s (half_ttl) -> throttled (no write, same Arc).
        let t30 = t0 + Duration::from_secs(30);
        reg.register_fallback_at("cdn.example.com", v4(10), t30)
            .unwrap();
        let after_throttle = reg.lookup_ip_at(v4(10), t30).unwrap().0;
        assert!(first_snap.ptr_eq(&after_throttle));
        assert_eq!(after_throttle.expires_at(), t0 + Duration::from_secs(100));

        // At t0 + 50s, remaining TTL is 50s (NOT > 50s) -> writes and extends TTL.
        let t50 = t0 + Duration::from_secs(50);
        reg.register_fallback_at("cdn.example.com", v4(10), t50)
            .unwrap();
        let after_refresh = reg.lookup_ip_at(v4(10), t50).unwrap().0;
        assert_eq!(after_refresh.expires_at(), t50 + Duration::from_secs(100));

        // Authoritative record on same IP overrides fallback and fallback never overwrites it.
        reg.register_authoritative_at("auth.example.com", &[v4(10)], 300, t50)
            .unwrap();
        reg.register_fallback_at("spoof.example.com", v4(10), t50 + Duration::from_secs(1))
            .unwrap();
        let (winner, prov) = reg
            .lookup_ip_at(v4(10), t50 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(prov, Provenance::AuthoritativeMapped);
        assert_eq!(winner.domain(), "auth.example.com");

        // Bounding fallback_ips at max_ips_per_entity=2 evicts oldest fallback IP binding.
        reg.register_fallback_at("bounded.example", v4(21), t50)
            .unwrap();
        reg.register_fallback_at("bounded.example", v4(22), t50 + Duration::from_secs(1))
            .unwrap();
        reg.register_fallback_at("bounded.example", v4(23), t50 + Duration::from_secs(2))
            .unwrap();
        let t52 = t50 + Duration::from_secs(2);
        assert!(reg.lookup_ip_at(v4(21), t52).is_none());
        assert_eq!(
            reg.lookup_ip_at(v4(22), t52).unwrap().0.domain(),
            "bounded.example"
        );
        assert_eq!(
            reg.lookup_ip_at(v4(23), t52).unwrap().0.domain(),
            "bounded.example"
        );
    }

    #[test]
    fn cascading_eviction_dcl_prune_and_clear_preserve_invariants() {
        let cfg = RegistryConfig {
            max_canonical_entities: 2,
            fallback_ttl: Duration::from_secs(60),
            resolve_ttl: Duration::from_secs(120),
            ..RegistryConfig::default()
        };
        let reg = WildcardDnsRegistry::new(cfg).unwrap();
        let t0 = Instant::now();
        let handles = reg.sync_patterns(["a.example"]).unwrap();

        let s1 = reg
            .register_authoritative_at("a.example", &[v4(1)], 300, t0)
            .unwrap();
        reg.register_fallback_at("a.example", v4(2), t0).unwrap();
        let _s2 = reg
            .resolve_or_register_at("b.example", t0 + Duration::from_secs(1))
            .unwrap();
        assert!(reg.resolve_or_register_at("not..valid", t0).is_none());

        // Inserting 3rd domain evicts oldest ("a.example") and removes both auth and fallback links.
        let t2 = t0 + Duration::from_secs(2);
        let _s3 = reg
            .register_authoritative_at("c.example", &[v4(3)], 300, t2)
            .unwrap();
        assert_eq!(reg.stats().canonical_count, 2);
        assert!(reg.lookup_domain_at("a.example", t2).is_none());
        assert!(reg.lookup_ip_at(v4(1), t2).is_none());
        assert!(reg.lookup_ip_at(v4(2), t2).is_none());
        assert!(handles[0].matches(&s1)); // Immutable snapshot still matches after eviction.

        // Prune after TTL removes all expired entries.
        let pruned = reg.prune_expired_at(t0 + Duration::from_secs(500));
        assert!(pruned >= 2);
        assert_eq!(reg.stats().canonical_count, 0);
        assert_eq!(reg.stats().auth_secondary_count, 0);
        assert_eq!(reg.stats().fallback_secondary_count, 0);

        // clear_entities preserves patterns and generation.
        reg.register_authoritative_at("d.example", &[v4(4)], 300, t0)
            .unwrap();
        let report = reg.clear_entities();
        assert_eq!(report.canonical_cleared, 1);
        assert_eq!(report.secondary_cleared, 1);
        assert_eq!(reg.generation(), 1);
        assert_eq!(reg.stats().pattern_count, 1);
    }

    #[test]
    fn disabled_fallback_ttl_is_noop() {
        let cfg = RegistryConfig {
            fallback_ttl: Duration::ZERO,
            ..RegistryConfig::default()
        };
        let reg = WildcardDnsRegistry::new(cfg).unwrap();
        let t0 = Instant::now();
        reg.register_fallback_at("example.com", v4(1), t0).unwrap();
        assert_eq!(reg.stats().canonical_count, 0);
        assert_eq!(reg.stats().fallback_secondary_count, 0);
    }
}
