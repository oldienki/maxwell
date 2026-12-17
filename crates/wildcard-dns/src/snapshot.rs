use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::error::DomainError;
use crate::normalize::normalize_domain;
use crate::pattern::PatternId;

/// Origin of how a [`DomainSnapshot`] was attributed on the hot path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provenance {
    /// Canonical domain extracted directly from the event (for example TLS SNI or HTTP Host).
    DirectCanonical,
    /// Domain resolved from an `IpAddr` via the authoritative DNS index.
    AuthoritativeMapped,
    /// Domain resolved from an `IpAddr` via the heuristic fallback index.
    FallbackMapped,
}

/// Compact sorted set of matched [`PatternId`] values.
///
/// Encapsulated to allow future migration to a bitset without changing public APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TagSet {
    ids: Box<[PatternId]>,
}

impl TagSet {
    pub(crate) fn empty() -> Self {
        Self { ids: Box::new([]) }
    }

    pub(crate) fn from_sorted(ids: Vec<PatternId>) -> Self {
        debug_assert!(ids.windows(2).all(|w| w[0] < w[1]));
        Self {
            ids: ids.into_boxed_slice(),
        }
    }

    #[inline]
    pub(crate) fn contains(&self, id: PatternId) -> bool {
        self.ids.binary_search(&id).is_ok()
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[PatternId] {
        &self.ids
    }

    pub(crate) fn with_inserted(&self, id: PatternId) -> Self {
        match self.ids.binary_search(&id) {
            Ok(_) => self.clone(),
            Err(pos) => {
                let mut next = Vec::with_capacity(self.ids.len() + 1);
                next.extend_from_slice(&self.ids[..pos]);
                next.push(id);
                next.extend_from_slice(&self.ids[pos..]);
                Self {
                    ids: next.into_boxed_slice(),
                }
            }
        }
    }
}

struct SnapshotInner {
    entity_id: u64,
    domain: Box<str>,
    ips: Box<[IpAddr]>,
    expires_at: Instant,
    last_seen: Instant,
    generation: u64,
    tagged_up_to: u32,
    matched_patterns: TagSet,
}

pub(crate) struct SnapshotInit {
    pub(crate) entity_id: u64,
    pub(crate) domain: Box<str>,
    pub(crate) ips: Box<[IpAddr]>,
    pub(crate) expires_at: Instant,
    pub(crate) last_seen: Instant,
    pub(crate) generation: u64,
    pub(crate) tagged_up_to: u32,
    pub(crate) matched_patterns: TagSet,
}

/// Immutable, cheaply cloneable snapshot of a discovered DNS domain.
#[derive(Clone)]
pub struct DomainSnapshot {
    inner: Arc<SnapshotInner>,
}

impl DomainSnapshot {
    pub(crate) fn new(init: SnapshotInit) -> Self {
        Self {
            inner: Arc::new(SnapshotInner {
                entity_id: init.entity_id,
                domain: init.domain,
                ips: init.ips,
                expires_at: init.expires_at,
                last_seen: init.last_seen,
                generation: init.generation,
                tagged_up_to: init.tagged_up_to,
                matched_patterns: init.matched_patterns,
            }),
        }
    }

    /// Creates a synthetic uncached snapshot for dry-run evaluation and diagnostics.
    ///
    /// Uses `entity_id = 0`, `generation = 0`, and `tagged_up_to = 0`, so
    /// [`crate::PatternHandle::matches`] always evaluates the safe fallback matcher
    /// without mutating or reading any registry state.
    pub fn for_dry_run(domain: &str) -> Result<Self, DomainError> {
        let norm = normalize_domain(domain)?;
        let now = Instant::now();
        Ok(Self::new(SnapshotInit {
            entity_id: 0,
            domain: norm.into_owned().into_boxed_str(),
            ips: Box::new([]),
            expires_at: now,
            last_seen: now,
            generation: 0,
            tagged_up_to: 0,
            matched_patterns: TagSet::empty(),
        }))
    }

    /// Returns the monotonic entity identifier (`0` for synthetic dry-run snapshots).
    #[inline]
    pub fn entity_id(&self) -> u64 {
        self.inner.entity_id
    }

    /// Returns the normalized canonical FQDN.
    #[inline]
    pub fn domain(&self) -> &str {
        &self.inner.domain
    }

    /// Returns known authoritative IP addresses for this domain.
    #[inline]
    pub fn ips(&self) -> &[IpAddr] {
        &self.inner.ips
    }

    /// Returns the monotonic expiration timestamp.
    #[inline]
    pub fn expires_at(&self) -> Instant {
        self.inner.expires_at
    }

    /// Returns the monotonic timestamp of the latest observation.
    #[inline]
    pub fn last_seen(&self) -> Instant {
        self.inner.last_seen
    }

    /// Returns the registry generation for which `matched_pattern_ids` was computed.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    /// Returns the sorted slice of pre-computed matching [`PatternId`] tags.
    #[inline]
    pub fn matched_pattern_ids(&self) -> &[PatternId] {
        self.inner.matched_patterns.as_slice()
    }

    /// Returns `true` if `self` and `other` point to the exact same immutable allocation.
    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    #[inline]
    pub(crate) fn tagged_up_to(&self) -> u32 {
        self.inner.tagged_up_to
    }

    #[inline]
    pub(crate) fn contains_pattern(&self, id: PatternId) -> bool {
        self.inner.matched_patterns.contains(id)
    }

    #[inline]
    pub(crate) fn tag_set(&self) -> &TagSet {
        &self.inner.matched_patterns
    }

    #[inline]
    pub(crate) fn ips_boxed(&self) -> Box<[IpAddr]> {
        self.inner.ips.clone()
    }

    #[inline]
    pub(crate) fn domain_boxed(&self) -> Box<str> {
        self.inner.domain.clone()
    }
}

impl fmt::Debug for DomainSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainSnapshot")
            .field("entity_id", &self.inner.entity_id)
            .field("domain", &self.inner.domain)
            .field("ips", &self.inner.ips)
            .field("expires_at", &self.inner.expires_at)
            .field("last_seen", &self.inner.last_seen)
            .field("generation", &self.inner.generation)
            .field("tagged_up_to", &self.inner.tagged_up_to)
            .field("matched_patterns", &self.inner.matched_patterns.as_slice())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn pid(v: u32) -> PatternId {
        PatternId::from_non_zero(NonZeroU32::new(v).unwrap())
    }

    #[test]
    fn tag_set_inserts_in_sorted_order_and_deduplicates() {
        let tags = TagSet::empty()
            .with_inserted(pid(5))
            .with_inserted(pid(2))
            .with_inserted(pid(9))
            .with_inserted(pid(5));

        assert_eq!(tags.as_slice(), &[pid(2), pid(5), pid(9)]);
        assert!(tags.contains(pid(2)));
        assert!(tags.contains(pid(5)));
        assert!(tags.contains(pid(9)));
        assert!(!tags.contains(pid(4)));
    }

    #[test]
    fn dry_run_snapshot_normalizes_valid_and_rejects_invalid_domains() {
        let snap = DomainSnapshot::for_dry_run("Sub.Example.COM.").unwrap();
        assert_eq!(snap.domain(), "sub.example.com");
        assert_eq!(snap.entity_id(), 0);
        assert_eq!(snap.generation(), 0);
        assert_eq!(snap.tagged_up_to(), 0);
        assert!(snap.ips().is_empty());
        assert!(snap.matched_pattern_ids().is_empty());

        assert_eq!(
            DomainSnapshot::for_dry_run(".example.com").unwrap_err(),
            DomainError::EmptyLabel
        );
    }
}
