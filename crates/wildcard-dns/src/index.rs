use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

use crate::snapshot::DomainSnapshot;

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

/// Bounded 1:N authoritative `IpAddr -> Vec<DomainSnapshot>` index.
#[derive(Debug, Default)]
pub(crate) struct AuthoritativeIndex {
    buckets: HashMap<IpAddr, Vec<DomainSnapshot>>,
}

impl AuthoritativeIndex {
    pub(crate) fn len(&self) -> usize {
        self.buckets.len()
    }

    pub(crate) fn upsert(
        &mut self,
        ip: IpAddr,
        snapshot: DomainSnapshot,
        now: Instant,
        max_secondary_keys: usize,
        max_per_key: usize,
    ) {
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= max_secondary_keys {
            self.evict_one_bucket(now);
        }

        let bucket = self.buckets.entry(ip).or_default();
        let target_domain = snapshot.domain();
        bucket.retain(|s| s.expires_at() > now && s.domain() != target_domain);
        bucket.insert(0, snapshot);
        bucket.truncate(max_per_key);
    }

    pub(crate) fn refresh_snapshot(&mut self, ip: IpAddr, snapshot: &DomainSnapshot, now: Instant) {
        let Some(bucket) = self.buckets.get_mut(&ip) else {
            return;
        };
        let target_domain = snapshot.domain();
        for entry in bucket.iter_mut() {
            if entry.domain() == target_domain {
                *entry = snapshot.clone();
            }
        }
        bucket.retain(|s| s.expires_at() > now);
        if bucket.is_empty() {
            self.buckets.remove(&ip);
        }
    }

    pub(crate) fn remove_domain(&mut self, ip: IpAddr, domain: &str) {
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            bucket.retain(|s| s.domain() != domain);
            if bucket.is_empty() {
                self.buckets.remove(&ip);
            }
        }
    }

    pub(crate) fn lookup(&self, ip: IpAddr, now: Instant) -> Option<DomainSnapshot> {
        let bucket = self.buckets.get(&ip)?;
        bucket
            .iter()
            .filter(|s| s.expires_at() > now)
            .max_by_key(|s| (s.last_seen(), s.entity_id()))
            .cloned()
    }

    pub(crate) fn retag_with_map(&mut self, retagged: &HashMap<u64, DomainSnapshot>, now: Instant) {
        self.buckets.retain(|_, bucket| {
            let mut write = 0;
            for read in 0..bucket.len() {
                if let Some(next) = retagged.get(&bucket[read].entity_id())
                    && next.expires_at() > now
                {
                    bucket[write] = next.clone();
                    write += 1;
                }
            }
            bucket.truncate(write);
            !bucket.is_empty()
        });
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) -> u64 {
        let mut removed = 0u64;
        self.buckets.retain(|_, bucket| {
            let before = bucket.len();
            bucket.retain(|s| s.expires_at() > now);
            removed += (before - bucket.len()) as u64;
            !bucket.is_empty()
        });
        removed
    }

    pub(crate) fn clear(&mut self) -> u64 {
        let count: usize = self.buckets.values().map(Vec::len).sum();
        self.buckets.clear();
        count as u64
    }

    fn evict_one_bucket(&mut self, now: Instant) {
        let mut expired_victim: Option<IpAddr> = None;
        let mut oldest_live: Option<(IpAddr, (Instant, u64))> = None;

        for (&ip, bucket) in &self.buckets {
            let newest_live = bucket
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
                    if oldest_live.is_none_or(|(_, best)| key < best) {
                        oldest_live = Some((ip, key));
                    }
                }
            }
        }

        if let Some(victim) = expired_victim.or_else(|| oldest_live.map(|(ip, _)| ip)) {
            self.buckets.remove(&victim);
        }
    }
}

/// Bounded 1:N heuristic `IpAddr -> Vec<FallbackBinding>` index.
#[derive(Debug, Default)]
pub(crate) struct FallbackIndex {
    buckets: HashMap<IpAddr, Vec<FallbackBinding>>,
}

impl FallbackIndex {
    pub(crate) fn len(&self) -> usize {
        self.buckets.len()
    }

    pub(crate) fn top(&self, ip: IpAddr) -> Option<&FallbackBinding> {
        self.buckets.get(&ip).and_then(|b| b.first())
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
    ) -> Vec<(Box<str>, IpAddr)> {
        let mut dropped = Vec::new();
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= max_secondary_keys {
            self.evict_one_bucket(now, &mut dropped);
        }

        let bucket = self.buckets.entry(ip).or_default();
        let target_domain = binding.snapshot.domain();

        let mut write = 0;
        for read in 0..bucket.len() {
            if bucket[read].snapshot.domain() == target_domain {
                continue;
            }
            if !bucket[read].is_live(now) {
                dropped.push((bucket[read].snapshot.domain_boxed(), ip));
                continue;
            }
            if write != read {
                bucket.swap(write, read);
            }
            write += 1;
        }
        bucket.truncate(write);
        bucket.insert(0, binding);

        if bucket.len() > max_per_key {
            for extra in bucket.drain(max_per_key..) {
                dropped.push((extra.snapshot.domain_boxed(), ip));
            }
        }

        dropped
    }

    pub(crate) fn refresh_snapshot(
        &mut self,
        ip: IpAddr,
        snapshot: &DomainSnapshot,
        now: Instant,
    ) -> Vec<(Box<str>, IpAddr)> {
        let mut dropped = Vec::new();
        let Some(bucket) = self.buckets.get_mut(&ip) else {
            return dropped;
        };
        let target_domain = snapshot.domain();
        let mut write = 0;
        for read in 0..bucket.len() {
            if bucket[read].snapshot.domain() == target_domain {
                bucket[read].snapshot = snapshot.clone();
            }
            if !bucket[read].is_live(now) {
                dropped.push((bucket[read].snapshot.domain_boxed(), ip));
                continue;
            }
            if write != read {
                bucket.swap(write, read);
            }
            write += 1;
        }
        bucket.truncate(write);
        if bucket.is_empty() {
            self.buckets.remove(&ip);
        }
        dropped
    }

    pub(crate) fn remove_domain(&mut self, ip: IpAddr, domain: &str) {
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            bucket.retain(|b| b.snapshot.domain() != domain);
            if bucket.is_empty() {
                self.buckets.remove(&ip);
            }
        }
    }

    pub(crate) fn lookup(&self, ip: IpAddr, now: Instant) -> Option<DomainSnapshot> {
        let bucket = self.buckets.get(&ip)?;
        bucket
            .iter()
            .filter(|b| b.is_live(now))
            .max_by_key(|b| b.recency_key())
            .map(|b| b.snapshot.clone())
    }

    pub(crate) fn retag_with_map(
        &mut self,
        retagged: &HashMap<u64, DomainSnapshot>,
        now: Instant,
    ) -> Vec<(Box<str>, IpAddr)> {
        let mut dropped = Vec::new();
        self.buckets.retain(|&ip, bucket| {
            let mut write = 0;
            for read in 0..bucket.len() {
                if let Some(next) = retagged.get(&bucket[read].snapshot.entity_id())
                    && bucket[read].expires_at > now
                    && next.expires_at() > now
                {
                    bucket[read].snapshot = next.clone();
                    if write != read {
                        bucket.swap(write, read);
                    }
                    write += 1;
                } else {
                    dropped.push((bucket[read].snapshot.domain_boxed(), ip));
                }
            }
            bucket.truncate(write);
            !bucket.is_empty()
        });
        dropped
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) -> (u64, Vec<(Box<str>, IpAddr)>) {
        let mut removed = 0u64;
        let mut dropped = Vec::new();
        self.buckets.retain(|&ip, bucket| {
            let mut write = 0;
            for read in 0..bucket.len() {
                if bucket[read].is_live(now) {
                    if write != read {
                        bucket.swap(write, read);
                    }
                    write += 1;
                } else {
                    removed += 1;
                    dropped.push((bucket[read].snapshot.domain_boxed(), ip));
                }
            }
            bucket.truncate(write);
            !bucket.is_empty()
        });
        (removed, dropped)
    }

    pub(crate) fn clear(&mut self) -> u64 {
        let count: usize = self.buckets.values().map(Vec::len).sum();
        self.buckets.clear();
        count as u64
    }

    fn evict_one_bucket(&mut self, now: Instant, dropped: &mut Vec<(Box<str>, IpAddr)>) {
        let mut expired_victim: Option<IpAddr> = None;
        let mut oldest_live: Option<(IpAddr, (Instant, u64))> = None;

        for (&ip, bucket) in &self.buckets {
            let newest_live = bucket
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
                    if oldest_live.is_none_or(|(_, best)| key < best) {
                        oldest_live = Some((ip, key));
                    }
                }
            }
        }

        if let Some(victim) = expired_victim.or_else(|| oldest_live.map(|(ip, _)| ip))
            && let Some(bucket) = self.buckets.remove(&victim)
        {
            for entry in bucket {
                dropped.push((entry.snapshot.domain_boxed(), victim));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::*;
    use crate::snapshot::{SnapshotInit, TagSet};

    fn make_snap(id: u64, domain: &str, last_seen: Instant, expires_at: Instant) -> DomainSnapshot {
        DomainSnapshot::new(SnapshotInit {
            entity_id: id,
            domain: domain.into(),
            ips: Box::new([]),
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
        idx.upsert(
            ip1,
            make_snap(2, "b.example", t0, t0 + Duration::from_secs(60)),
            t0,
            2,
            2,
        );
        assert_eq!(idx.lookup(ip1, t0).unwrap().domain(), "b.example");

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

        // Binding alive until t0+60s, but canonical snapshot expires at t0+10s.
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

        // At t0+15s, s2 is expired due to snapshot.expires_at, so lookup returns s1.
        let t15 = t0 + Duration::from_secs(15);
        assert_eq!(idx.lookup(ip1, t15).unwrap().domain(), "a.example");

        // Inserting ip2 with max_secondary_keys=1 evicts ip1 and returns its dropped links.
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
