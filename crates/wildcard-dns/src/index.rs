use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use crate::snapshot::DomainSnapshot;

/// Maximum number of live candidates inspected per eviction step.
///
/// Exact for tables up to 64 keys and strictly $O(1)$ at large capacities (for example 32,768 IPs).
const EVICTION_WINDOW: usize = 64;

/// Inline single-item bucket avoiding `Vec` heap allocations for the common 1-domain-per-IP case.
#[derive(Debug)]
enum SmallBucket<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> SmallBucket<T> {
    #[inline]
    fn as_slice(&self) -> &[T] {
        match self {
            Self::One(item) => std::slice::from_ref(item),
            Self::Many(vec) => vec.as_slice(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(vec) => vec.len(),
        }
    }

    #[inline]
    fn first(&self) -> Option<&T> {
        match self {
            Self::One(item) => Some(item),
            Self::Many(vec) => vec.first(),
        }
    }

    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(item) => vec![item],
            Self::Many(vec) => vec,
        }
    }

    fn from_vec(mut vec: Vec<T>) -> Option<Self> {
        match vec.len() {
            0 => None,
            1 => Some(Self::One(vec.pop().expect("len == 1"))),
            _ => Some(Self::Many(vec)),
        }
    }
}

/// Secondary heuristic binding with an independent (typically short) TTL.
#[derive(Debug, Clone)]
pub(crate) struct FallbackBinding {
    pub(crate) snapshot: DomainSnapshot,
    pub(crate) last_seen: Instant,
    pub(crate) expires_at: Instant,
}

impl FallbackBinding {
    #[inline]
    pub(crate) fn is_live(&self, now: Instant) -> bool {
        self.expires_at > now && self.snapshot.expires_at() > now
    }

    #[inline]
    pub(crate) fn recency_key(&self) -> (Instant, u64) {
        (self.last_seen, self.snapshot.entity_id())
    }
}

/// Bounded 1:N authoritative `IpAddr -> SmallBucket<DomainSnapshot>` index split by IPv4/IPv6.
#[derive(Debug, Default)]
pub(crate) struct AuthoritativeIndex {
    v4: HashMap<Ipv4Addr, SmallBucket<DomainSnapshot>>,
    v6: HashMap<Ipv6Addr, SmallBucket<DomainSnapshot>>,
    evict_ring: VecDeque<IpAddr>,
}

impl AuthoritativeIndex {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    #[inline]
    fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.v4.contains_key(&a),
            IpAddr::V6(a) => self.v6.contains_key(&a),
        }
    }

    #[inline]
    fn get_bucket(&self, ip: IpAddr) -> Option<&SmallBucket<DomainSnapshot>> {
        match ip {
            IpAddr::V4(a) => self.v4.get(&a),
            IpAddr::V6(a) => self.v6.get(&a),
        }
    }

    fn remove_bucket(&mut self, ip: IpAddr) -> Option<SmallBucket<DomainSnapshot>> {
        match ip {
            IpAddr::V4(a) => self.v4.remove(&a),
            IpAddr::V6(a) => self.v6.remove(&a),
        }
    }

    fn insert_bucket(&mut self, ip: IpAddr, bucket: SmallBucket<DomainSnapshot>) {
        match ip {
            IpAddr::V4(a) => {
                self.v4.insert(a, bucket);
            }
            IpAddr::V6(a) => {
                self.v6.insert(a, bucket);
            }
        }
    }

    pub(crate) fn upsert(
        &mut self,
        ip: IpAddr,
        snapshot: DomainSnapshot,
        now: Instant,
        max_secondary_keys: usize,
        max_per_key: usize,
    ) {
        let is_new_key = !self.contains_ip(ip);
        if is_new_key && self.len() >= max_secondary_keys {
            self.evict_one_bucket(now);
        }

        let target_domain = snapshot.domain();
        let next_bucket = match self.remove_bucket(ip) {
            None => SmallBucket::One(snapshot),
            Some(SmallBucket::One(existing)) => {
                if existing.expires_at() <= now
                    || existing.domain() == target_domain
                    || max_per_key <= 1
                {
                    SmallBucket::One(snapshot)
                } else {
                    SmallBucket::Many(vec![snapshot, existing])
                }
            }
            Some(SmallBucket::Many(mut vec)) => {
                vec.retain(|s| s.expires_at() > now && s.domain() != target_domain);
                vec.insert(0, snapshot);
                vec.truncate(max_per_key);
                SmallBucket::from_vec(vec).expect("just inserted snapshot")
            }
        };

        self.insert_bucket(ip, next_bucket);
        if is_new_key {
            self.evict_ring.push_back(ip);
            if self.evict_ring.len() > max_secondary_keys.saturating_mul(2).max(128) {
                self.compact_ring();
            }
        }
    }

    pub(crate) fn refresh_snapshot(&mut self, ip: IpAddr, snapshot: &DomainSnapshot, now: Instant) {
        let Some(existing) = self.remove_bucket(ip) else {
            return;
        };
        let target_domain = snapshot.domain();
        let updated = match existing {
            SmallBucket::One(mut s) => {
                if s.domain() == target_domain {
                    s = snapshot.clone();
                }
                if s.expires_at() > now {
                    Some(SmallBucket::One(s))
                } else {
                    None
                }
            }
            SmallBucket::Many(mut vec) => {
                for entry in &mut vec {
                    if entry.domain() == target_domain {
                        *entry = snapshot.clone();
                    }
                }
                vec.retain(|s| s.expires_at() > now);
                SmallBucket::from_vec(vec)
            }
        };
        if let Some(bucket) = updated {
            self.insert_bucket(ip, bucket);
        }
    }

    pub(crate) fn remove_domain(&mut self, ip: IpAddr, domain: &str) {
        let Some(existing) = self.remove_bucket(ip) else {
            return;
        };
        let updated = match existing {
            SmallBucket::One(s) => {
                if s.domain() == domain {
                    None
                } else {
                    Some(SmallBucket::One(s))
                }
            }
            SmallBucket::Many(mut vec) => {
                vec.retain(|s| s.domain() != domain);
                SmallBucket::from_vec(vec)
            }
        };
        if let Some(bucket) = updated {
            self.insert_bucket(ip, bucket);
        }
    }

    #[inline]
    pub(crate) fn lookup(&self, ip: IpAddr, now: Instant) -> Option<DomainSnapshot> {
        let bucket = self.get_bucket(ip)?;
        match bucket {
            SmallBucket::One(s) => (s.expires_at() > now).then(|| s.clone()),
            SmallBucket::Many(vec) => vec
                .iter()
                .filter(|s| s.expires_at() > now)
                .max_by_key(|s| (s.last_seen(), s.entity_id()))
                .cloned(),
        }
    }

    /// Returns the currently winning live domain for `ip` without cloning the `Arc`.
    #[inline]
    pub(crate) fn top_domain(&self, ip: IpAddr, now: Instant) -> Option<&str> {
        let bucket = self.get_bucket(ip)?;
        match bucket {
            SmallBucket::One(s) => (s.expires_at() > now).then(|| s.domain()),
            SmallBucket::Many(vec) => vec
                .iter()
                .filter(|s| s.expires_at() > now)
                .max_by_key(|s| (s.last_seen(), s.entity_id()))
                .map(DomainSnapshot::domain),
        }
    }

    pub(crate) fn retag_with_map(&mut self, retagged: &HashMap<u64, DomainSnapshot>, now: Instant) {
        retag_auth_map(&mut self.v4, retagged, now);
        retag_auth_map(&mut self.v6, retagged, now);
        self.compact_ring();
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) -> u64 {
        let removed = prune_auth_map(&mut self.v4, now) + prune_auth_map(&mut self.v6, now);
        self.compact_ring();
        removed
    }

    pub(crate) fn clear(&mut self) -> u64 {
        let count: usize = self.v4.values().map(SmallBucket::len).sum::<usize>()
            + self.v6.values().map(SmallBucket::len).sum::<usize>();
        self.v4.clear();
        self.v6.clear();
        self.evict_ring.clear();
        count as u64
    }

    fn compact_ring(&mut self) {
        let v4 = &self.v4;
        let v6 = &self.v6;
        self.evict_ring.retain(|ip| match ip {
            IpAddr::V4(a) => v4.contains_key(a),
            IpAddr::V6(a) => v6.contains_key(a),
        });
    }

    fn evict_one_bucket(&mut self, now: Instant) {
        let mut live_candidates: Vec<(IpAddr, (Instant, u64))> =
            Vec::with_capacity(EVICTION_WINDOW);
        let mut expired_victim: Option<IpAddr> = None;

        while live_candidates.len() < EVICTION_WINDOW {
            let Some(ip) = self.evict_ring.pop_front() else {
                break;
            };
            let Some(bucket) = self.get_bucket(ip) else {
                continue;
            };
            let newest_live = bucket
                .as_slice()
                .iter()
                .filter(|s| s.expires_at() > now)
                .map(|s| (s.last_seen(), s.entity_id()))
                .max();
            match newest_live {
                None => {
                    expired_victim = Some(ip);
                    break;
                }
                Some(key) => {
                    live_candidates.push((ip, key));
                }
            }
        }

        if let Some(victim) = expired_victim {
            self.remove_bucket(victim);
            for (ip, _) in live_candidates {
                self.evict_ring.push_back(ip);
            }
            return;
        }

        if let Some((best_idx, &(victim, _))) = live_candidates
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, key))| *key)
        {
            self.remove_bucket(victim);
            for (idx, (ip, _)) in live_candidates.into_iter().enumerate() {
                if idx != best_idx {
                    self.evict_ring.push_back(ip);
                }
            }
            return;
        }

        // Defensive fallback if ring was empty despite non-empty map.
        if let Some(&a) = self.v4.keys().next() {
            self.v4.remove(&a);
        } else if let Some(&a) = self.v6.keys().next() {
            self.v6.remove(&a);
        }
    }
}

fn retag_auth_map<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, SmallBucket<DomainSnapshot>>,
    retagged: &HashMap<u64, DomainSnapshot>,
    now: Instant,
) {
    map.retain(|_, bucket| match bucket {
        SmallBucket::One(s) => {
            if let Some(next) = retagged.get(&s.entity_id())
                && next.expires_at() > now
            {
                *s = next.clone();
                true
            } else {
                false
            }
        }
        SmallBucket::Many(vec) => {
            let mut write = 0;
            for read in 0..vec.len() {
                if let Some(next) = retagged.get(&vec[read].entity_id())
                    && next.expires_at() > now
                {
                    vec[write] = next.clone();
                    write += 1;
                }
            }
            vec.truncate(write);
            if vec.len() == 1 {
                let single = vec.pop().expect("len == 1");
                *bucket = SmallBucket::One(single);
                true
            } else {
                !vec.is_empty()
            }
        }
    });
}

fn prune_auth_map<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, SmallBucket<DomainSnapshot>>,
    now: Instant,
) -> u64 {
    let mut removed = 0u64;
    map.retain(|_, bucket| match bucket {
        SmallBucket::One(s) => {
            if s.expires_at() > now {
                true
            } else {
                removed += 1;
                false
            }
        }
        SmallBucket::Many(vec) => {
            let before = vec.len();
            vec.retain(|s| s.expires_at() > now);
            removed += (before - vec.len()) as u64;
            if vec.len() == 1 {
                let single = vec.pop().expect("len == 1");
                *bucket = SmallBucket::One(single);
                true
            } else {
                !vec.is_empty()
            }
        }
    });
    removed
}

/// Bounded 1:N heuristic `IpAddr -> SmallBucket<FallbackBinding>` index split by IPv4/IPv6.
#[derive(Debug, Default)]
pub(crate) struct FallbackIndex {
    v4: HashMap<Ipv4Addr, SmallBucket<FallbackBinding>>,
    v6: HashMap<Ipv6Addr, SmallBucket<FallbackBinding>>,
    evict_ring: VecDeque<IpAddr>,
}

impl FallbackIndex {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    #[inline]
    fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.v4.contains_key(&a),
            IpAddr::V6(a) => self.v6.contains_key(&a),
        }
    }

    #[inline]
    fn get_bucket(&self, ip: IpAddr) -> Option<&SmallBucket<FallbackBinding>> {
        match ip {
            IpAddr::V4(a) => self.v4.get(&a),
            IpAddr::V6(a) => self.v6.get(&a),
        }
    }

    fn remove_bucket(&mut self, ip: IpAddr) -> Option<SmallBucket<FallbackBinding>> {
        match ip {
            IpAddr::V4(a) => self.v4.remove(&a),
            IpAddr::V6(a) => self.v6.remove(&a),
        }
    }

    fn insert_bucket(&mut self, ip: IpAddr, bucket: SmallBucket<FallbackBinding>) {
        match ip {
            IpAddr::V4(a) => {
                self.v4.insert(a, bucket);
            }
            IpAddr::V6(a) => {
                self.v6.insert(a, bucket);
            }
        }
    }

    #[inline]
    pub(crate) fn top(&self, ip: IpAddr) -> Option<&FallbackBinding> {
        self.get_bucket(ip).and_then(SmallBucket::first)
    }

    /// Inserts or refreshes `binding` at the front of `ip`'s bucket.
    ///
    /// Returns every `(domain, dropped_ip)` pair removed via bucket eviction,
    /// lazy expiry filtering, or truncation so `CanonicalEntry::fallback_ips` stays synced.
    pub(crate) fn upsert(
        &mut self,
        ip: IpAddr,
        binding: FallbackBinding,
        now: Instant,
        max_secondary_keys: usize,
        max_per_key: usize,
    ) -> Vec<(Arc<str>, IpAddr)> {
        let mut dropped = Vec::new();
        let is_new_key = !self.contains_ip(ip);
        if is_new_key && self.len() >= max_secondary_keys {
            self.evict_one_bucket(now, &mut dropped);
        }

        let target_domain = binding.snapshot.domain();
        let next_bucket = match self.remove_bucket(ip) {
            None => SmallBucket::One(binding),
            Some(SmallBucket::One(existing)) => {
                if existing.snapshot.domain() == target_domain {
                    SmallBucket::One(binding)
                } else if !existing.is_live(now) || max_per_key <= 1 {
                    dropped.push((existing.snapshot.domain_arc(), ip));
                    SmallBucket::One(binding)
                } else {
                    SmallBucket::Many(vec![binding, existing])
                }
            }
            Some(SmallBucket::Many(mut vec)) => {
                let mut write = 0;
                for read in 0..vec.len() {
                    if vec[read].snapshot.domain() == target_domain {
                        continue;
                    }
                    if !vec[read].is_live(now) {
                        dropped.push((vec[read].snapshot.domain_arc(), ip));
                        continue;
                    }
                    if write != read {
                        vec.swap(write, read);
                    }
                    write += 1;
                }
                vec.truncate(write);
                vec.insert(0, binding);
                if vec.len() > max_per_key {
                    for extra in vec.drain(max_per_key..) {
                        dropped.push((extra.snapshot.domain_arc(), ip));
                    }
                }
                SmallBucket::from_vec(vec).expect("just inserted binding")
            }
        };

        self.insert_bucket(ip, next_bucket);
        if is_new_key {
            self.evict_ring.push_back(ip);
            if self.evict_ring.len() > max_secondary_keys.saturating_mul(2).max(128) {
                self.compact_ring();
            }
        }
        dropped
    }

    pub(crate) fn refresh_snapshot(
        &mut self,
        ip: IpAddr,
        snapshot: &DomainSnapshot,
        now: Instant,
    ) -> Vec<(Arc<str>, IpAddr)> {
        let mut dropped = Vec::new();
        let Some(existing) = self.remove_bucket(ip) else {
            return dropped;
        };
        let target_domain = snapshot.domain();
        let updated = match existing {
            SmallBucket::One(mut b) => {
                if b.snapshot.domain() == target_domain {
                    b.snapshot = snapshot.clone();
                }
                if b.is_live(now) {
                    Some(SmallBucket::One(b))
                } else {
                    dropped.push((b.snapshot.domain_arc(), ip));
                    None
                }
            }
            SmallBucket::Many(mut vec) => {
                let mut write = 0;
                for read in 0..vec.len() {
                    if vec[read].snapshot.domain() == target_domain {
                        vec[read].snapshot = snapshot.clone();
                    }
                    if !vec[read].is_live(now) {
                        dropped.push((vec[read].snapshot.domain_arc(), ip));
                        continue;
                    }
                    if write != read {
                        vec.swap(write, read);
                    }
                    write += 1;
                }
                vec.truncate(write);
                SmallBucket::from_vec(vec)
            }
        };
        if let Some(bucket) = updated {
            self.insert_bucket(ip, bucket);
        }
        dropped
    }

    pub(crate) fn remove_domain(&mut self, ip: IpAddr, domain: &str) {
        let Some(existing) = self.remove_bucket(ip) else {
            return;
        };
        let updated = match existing {
            SmallBucket::One(b) => {
                if b.snapshot.domain() == domain {
                    None
                } else {
                    Some(SmallBucket::One(b))
                }
            }
            SmallBucket::Many(mut vec) => {
                vec.retain(|b| b.snapshot.domain() != domain);
                SmallBucket::from_vec(vec)
            }
        };
        if let Some(bucket) = updated {
            self.insert_bucket(ip, bucket);
        }
    }

    #[inline]
    pub(crate) fn lookup(&self, ip: IpAddr, now: Instant) -> Option<DomainSnapshot> {
        let bucket = self.get_bucket(ip)?;
        match bucket {
            SmallBucket::One(b) => b.is_live(now).then(|| b.snapshot.clone()),
            SmallBucket::Many(vec) => vec
                .iter()
                .filter(|b| b.is_live(now))
                .max_by_key(|b| b.recency_key())
                .map(|b| b.snapshot.clone()),
        }
    }

    pub(crate) fn retag_with_map(
        &mut self,
        retagged: &HashMap<u64, DomainSnapshot>,
        now: Instant,
    ) -> Vec<(Arc<str>, IpAddr)> {
        let mut dropped = Vec::new();
        retag_fb_map(&mut self.v4, IpAddr::V4, retagged, now, &mut dropped);
        retag_fb_map(&mut self.v6, IpAddr::V6, retagged, now, &mut dropped);
        self.compact_ring();
        dropped
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) -> (u64, Vec<(Arc<str>, IpAddr)>) {
        let mut dropped = Vec::new();
        let removed = prune_fb_map(&mut self.v4, IpAddr::V4, now, &mut dropped)
            + prune_fb_map(&mut self.v6, IpAddr::V6, now, &mut dropped);
        self.compact_ring();
        (removed, dropped)
    }

    pub(crate) fn clear(&mut self) -> u64 {
        let count: usize = self.v4.values().map(SmallBucket::len).sum::<usize>()
            + self.v6.values().map(SmallBucket::len).sum::<usize>();
        self.v4.clear();
        self.v6.clear();
        self.evict_ring.clear();
        count as u64
    }

    fn compact_ring(&mut self) {
        let v4 = &self.v4;
        let v6 = &self.v6;
        self.evict_ring.retain(|ip| match ip {
            IpAddr::V4(a) => v4.contains_key(a),
            IpAddr::V6(a) => v6.contains_key(a),
        });
    }

    fn evict_one_bucket(&mut self, now: Instant, dropped: &mut Vec<(Arc<str>, IpAddr)>) {
        let mut live_candidates: Vec<(IpAddr, (Instant, u64))> =
            Vec::with_capacity(EVICTION_WINDOW);
        let mut expired_victim: Option<IpAddr> = None;

        while live_candidates.len() < EVICTION_WINDOW {
            let Some(ip) = self.evict_ring.pop_front() else {
                break;
            };
            let Some(bucket) = self.get_bucket(ip) else {
                continue;
            };
            let newest_live = bucket
                .as_slice()
                .iter()
                .filter(|b| b.is_live(now))
                .map(FallbackBinding::recency_key)
                .max();
            match newest_live {
                None => {
                    expired_victim = Some(ip);
                    break;
                }
                Some(key) => {
                    live_candidates.push((ip, key));
                }
            }
        }

        if let Some(victim) = expired_victim {
            if let Some(bucket) = self.remove_bucket(victim) {
                for entry in bucket.into_vec() {
                    dropped.push((entry.snapshot.domain_arc(), victim));
                }
            }
            for (ip, _) in live_candidates {
                self.evict_ring.push_back(ip);
            }
            return;
        }

        if let Some((best_idx, &(victim, _))) = live_candidates
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, key))| *key)
        {
            if let Some(bucket) = self.remove_bucket(victim) {
                for entry in bucket.into_vec() {
                    dropped.push((entry.snapshot.domain_arc(), victim));
                }
            }
            for (idx, (ip, _)) in live_candidates.into_iter().enumerate() {
                if idx != best_idx {
                    self.evict_ring.push_back(ip);
                }
            }
            return;
        }

        if let Some(&a) = self.v4.keys().next()
            && let Some(bucket) = self.v4.remove(&a)
        {
            for entry in bucket.into_vec() {
                dropped.push((entry.snapshot.domain_arc(), IpAddr::V4(a)));
            }
        } else if let Some(&a) = self.v6.keys().next()
            && let Some(bucket) = self.v6.remove(&a)
        {
            for entry in bucket.into_vec() {
                dropped.push((entry.snapshot.domain_arc(), IpAddr::V6(a)));
            }
        }
    }
}

fn retag_fb_map<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, SmallBucket<FallbackBinding>>,
    wrap_ip: fn(K) -> IpAddr,
    retagged: &HashMap<u64, DomainSnapshot>,
    now: Instant,
    dropped: &mut Vec<(Arc<str>, IpAddr)>,
) {
    map.retain(|&k, bucket| {
        let ip = wrap_ip(k);
        match bucket {
            SmallBucket::One(b) => {
                if let Some(next) = retagged.get(&b.snapshot.entity_id())
                    && b.expires_at > now
                    && next.expires_at() > now
                {
                    b.snapshot = next.clone();
                    true
                } else {
                    dropped.push((b.snapshot.domain_arc(), ip));
                    false
                }
            }
            SmallBucket::Many(vec) => {
                let mut write = 0;
                for read in 0..vec.len() {
                    if let Some(next) = retagged.get(&vec[read].snapshot.entity_id())
                        && vec[read].expires_at > now
                        && next.expires_at() > now
                    {
                        vec[read].snapshot = next.clone();
                        if write != read {
                            vec.swap(write, read);
                        }
                        write += 1;
                    } else {
                        dropped.push((vec[read].snapshot.domain_arc(), ip));
                    }
                }
                vec.truncate(write);
                if vec.len() == 1 {
                    let single = vec.pop().expect("len == 1");
                    *bucket = SmallBucket::One(single);
                    true
                } else {
                    !vec.is_empty()
                }
            }
        }
    });
}

fn prune_fb_map<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, SmallBucket<FallbackBinding>>,
    wrap_ip: fn(K) -> IpAddr,
    now: Instant,
    dropped: &mut Vec<(Arc<str>, IpAddr)>,
) -> u64 {
    let mut removed = 0u64;
    map.retain(|&k, bucket| {
        let ip = wrap_ip(k);
        match bucket {
            SmallBucket::One(b) => {
                if b.is_live(now) {
                    true
                } else {
                    removed += 1;
                    dropped.push((b.snapshot.domain_arc(), ip));
                    false
                }
            }
            SmallBucket::Many(vec) => {
                let mut write = 0;
                for read in 0..vec.len() {
                    if vec[read].is_live(now) {
                        if write != read {
                            vec.swap(write, read);
                        }
                        write += 1;
                    } else {
                        removed += 1;
                        dropped.push((vec[read].snapshot.domain_arc(), ip));
                    }
                }
                vec.truncate(write);
                if vec.len() == 1 {
                    let single = vec.pop().expect("len == 1");
                    *bucket = SmallBucket::One(single);
                    true
                } else {
                    !vec.is_empty()
                }
            }
        }
    });
    removed
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::*;
    use crate::snapshot::{InlineIps, SnapshotInit, TagSet};

    fn make_snap(id: u64, domain: &str, last_seen: Instant, expires_at: Instant) -> DomainSnapshot {
        DomainSnapshot::new(SnapshotInit {
            entity_id: id,
            domain: Arc::from(domain),
            ips: InlineIps::empty(),
            expires_at,
            last_seen,
            generation: 1,
            tagged_up_to: 1,
            matched_patterns: TagSet::empty(),
        })
    }

    #[test]
    fn auth_index_recency_tie_break_truncation_and_eviction() {
        let mut idx = AuthoritativeIndex::default();
        let t0 = Instant::now();
        let ip1 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));
        let ip3 = IpAddr::V6(Ipv6Addr::LOCALHOST);

        // Same last_seen -> higher entity_id wins tie-break.
        idx.upsert(
            ip1,
            make_snap(1, "a.example", t0, t0 + Duration::from_secs(60)),
            t0,
            2,
            2,
        );
        assert_eq!(idx.top_domain(ip1, t0), Some("a.example"));
        idx.upsert(
            ip1,
            make_snap(2, "b.example", t0, t0 + Duration::from_secs(60)),
            t0,
            2,
            2,
        );
        assert_eq!(idx.lookup(ip1, t0).unwrap().domain(), "b.example");
        assert_eq!(idx.top_domain(ip1, t0), Some("b.example"));

        // Truncates at max_per_key=2 when 3rd domain inserted.
        idx.upsert(
            ip1,
            make_snap(
                3,
                "c.example",
                t0 + Duration::from_secs(1),
                t0 + Duration::from_secs(60),
            ),
            t0 + Duration::from_secs(1),
            2,
            2,
        );
        assert_eq!(
            idx.lookup(ip1, t0 + Duration::from_secs(1))
                .unwrap()
                .domain(),
            "c.example"
        );

        // Second key with shorter TTL expires at t0 + 10s, so ip3 evicts expired ip2 first.
        idx.upsert(
            ip2,
            make_snap(4, "old.example", t0, t0 + Duration::from_secs(5)),
            t0,
            2,
            2,
        );
        let t10 = t0 + Duration::from_secs(10);
        idx.upsert(
            ip3,
            make_snap(5, "v6.example", t10, t10 + Duration::from_secs(60)),
            t10,
            2,
            2,
        );
        assert_eq!(idx.len(), 2);
        assert!(idx.lookup(ip2, t10).is_none());
        assert_eq!(idx.lookup(ip1, t10).unwrap().domain(), "c.example");
        assert_eq!(idx.lookup(ip3, t10).unwrap().domain(), "v6.example");
    }

    #[test]
    fn auth_index_windowed_eviction_caps_large_tables_and_demotes_small_bucket() {
        let mut idx = AuthoritativeIndex::default();
        let t0 = Instant::now();

        for i in 0..500u32 {
            let ip = if i % 4 == 0 {
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16))
            } else {
                IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xff) as u8))
            };
            idx.upsert(
                ip,
                make_snap(
                    u64::from(i) + 1,
                    &format!("d-{i}.example"),
                    t0 + Duration::from_millis(u64::from(i)),
                    t0 + Duration::from_secs(600),
                ),
                t0 + Duration::from_millis(u64::from(i)),
                128,
                4,
            );
            assert!(idx.len() <= 128);
        }
        assert_eq!(idx.len(), 128);

        // Removing one of two domains demotes Many -> One cleanly.
        let shared = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        idx.upsert(
            shared,
            make_snap(900, "x.example", t0, t0 + Duration::from_secs(600)),
            t0,
            128,
            4,
        );
        idx.upsert(
            shared,
            make_snap(901, "y.example", t0, t0 + Duration::from_secs(600)),
            t0,
            128,
            4,
        );
        idx.remove_domain(shared, "y.example");
        assert_eq!(idx.lookup(shared, t0).unwrap().domain(), "x.example");
    }

    #[test]
    fn fallback_index_reports_dropped_links_and_checks_both_ttls() {
        let mut idx = FallbackIndex::default();
        let t0 = Instant::now();
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let s1 = make_snap(1, "a.example", t0, t0 + Duration::from_secs(300));
        let s2 = make_snap(2, "b.example", t0, t0 + Duration::from_secs(10));
        let s3 = make_snap(3, "c.example", t0, t0 + Duration::from_secs(300));

        assert!(
            idx.upsert(
                ip1,
                FallbackBinding {
                    snapshot: s1,
                    last_seen: t0,
                    expires_at: t0 + Duration::from_secs(60),
                },
                t0,
                1,
                2,
            )
            .is_empty()
        );

        assert!(
            idx.upsert(
                ip1,
                FallbackBinding {
                    snapshot: s2,
                    last_seen: t0 + Duration::from_secs(1),
                    expires_at: t0 + Duration::from_secs(60),
                },
                t0 + Duration::from_secs(1),
                1,
                2,
            )
            .is_empty()
        );

        let t15 = t0 + Duration::from_secs(15);
        assert_eq!(idx.lookup(ip1, t15).unwrap().domain(), "a.example");

        let dropped = idx.upsert(
            ip2,
            FallbackBinding {
                snapshot: s3,
                last_seen: t15,
                expires_at: t15 + Duration::from_secs(60),
            },
            t15,
            1,
            2,
        );
        assert_eq!(idx.len(), 1);
        assert_eq!(dropped.len(), 2);
        assert!(dropped.iter().all(|(_, ip)| *ip == ip1));
    }
}
