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

const INLINE_TAG_CAP: usize = 4;

/// Compact sorted set of matched [`PatternId`] values.
///
/// Stores up to 4 tags inline inside [`DomainSnapshot`] with zero extra heap allocation
/// and spills to a sorted `Box<[PatternId]>` when a domain matches more than 4 patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TagSet {
    Inline {
        len: u8,
        ids: [PatternId; INLINE_TAG_CAP],
    },
    Heap(Box<[PatternId]>),
}

impl TagSet {
    #[inline]
    pub(crate) const fn empty() -> Self {
        Self::Inline {
            len: 0,
            ids: [PatternId::MIN; INLINE_TAG_CAP],
        }
    }

    /// Inserts `id` in sorted order, deduplicating if already present.
    pub(crate) fn push_sorted(&mut self, id: PatternId) {
        match self {
            Self::Inline { len, ids } => {
                let n = usize::from(*len);
                for &existing in &ids[..n] {
                    if existing == id {
                        return;
                    }
                }
                if n < INLINE_TAG_CAP {
                    let mut pos = n;
                    while pos > 0 && ids[pos - 1] > id {
                        ids[pos] = ids[pos - 1];
                        pos -= 1;
                    }
                    ids[pos] = id;
                    *len = (n + 1) as u8;
                } else {
                    let mut vec = Vec::with_capacity(INLINE_TAG_CAP + 1);
                    let mut inserted = false;
                    for &existing in &ids[..n] {
                        if !inserted && id < existing {
                            vec.push(id);
                            inserted = true;
                        }
                        vec.push(existing);
                    }
                    if !inserted {
                        vec.push(id);
                    }
                    *self = Self::Heap(vec.into_boxed_slice());
                }
            }
            Self::Heap(slice) => {
                if let Err(pos) = slice.binary_search(&id) {
                    let mut next = Vec::with_capacity(slice.len() + 1);
                    next.extend_from_slice(&slice[..pos]);
                    next.push(id);
                    next.extend_from_slice(&slice[pos..]);
                    *slice = next.into_boxed_slice();
                }
            }
        }
    }

    #[inline]
    pub(crate) fn contains(&self, id: PatternId) -> bool {
        match self {
            Self::Inline { len, ids } => ids[..usize::from(*len)].contains(&id),
            Self::Heap(slice) => slice.binary_search(&id).is_ok(),
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[PatternId] {
        match self {
            Self::Inline { len, ids } => &ids[..usize::from(*len)],
            Self::Heap(slice) => slice,
        }
    }

    pub(crate) fn with_inserted(&self, id: PatternId) -> Self {
        let mut next = self.clone();
        next.push_sorted(id);
        next
    }
}

/// Inline storage for 0 or 1 IP address, spilling to `Box<[IpAddr]>` for 2+ IPs.
#[derive(Debug, Clone)]
pub(crate) enum InlineIps {
    Empty,
    One([IpAddr; 1]),
    Heap(Box<[IpAddr]>),
}

impl InlineIps {
    #[inline]
    pub(crate) const fn empty() -> Self {
        Self::Empty
    }

    pub(crate) fn from_vec(ips: Vec<IpAddr>) -> Self {
        match ips.len() {
            0 => Self::Empty,
            1 => Self::One([ips[0]]),
            _ => Self::Heap(ips.into_boxed_slice()),
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[IpAddr] {
        match self {
            Self::Empty => &[],
            Self::One(one) => one,
            Self::Heap(many) => many,
        }
    }
}

struct SnapshotInner {
    entity_id: u64,
    domain: Arc<str>,
    ips: InlineIps,
    expires_at: Instant,
    last_seen: Instant,
    generation: u64,
    tagged_up_to: u32,
    matched_patterns: TagSet,
}

pub(crate) struct SnapshotInit {
    pub(crate) entity_id: u64,
    pub(crate) domain: Arc<str>,
    pub(crate) ips: InlineIps,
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
            domain: Arc::from(norm.as_ref()),
            ips: InlineIps::empty(),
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
        self.inner.ips.as_slice()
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
    pub(crate) fn ips_inline(&self) -> InlineIps {
        self.inner.ips.clone()
    }

    #[inline]
    pub(crate) fn domain_arc(&self) -> Arc<str> {
        Arc::clone(&self.inner.domain)
    }
}

impl fmt::Debug for DomainSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainSnapshot")
            .field("entity_id", &self.inner.entity_id)
            .field("domain", &self.inner.domain)
            .field("ips", &self.inner.ips.as_slice())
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
    use std::net::Ipv4Addr;
    use std::num::NonZeroU32;

    use super::*;

    fn pid(v: u32) -> PatternId {
        PatternId::from_non_zero(NonZeroU32::new(v).unwrap())
    }

    #[test]
    fn tag_set_stays_inline_up_to_four_and_spills_to_heap_sorted() {
        let mut tags = TagSet::empty();
        tags.push_sorted(pid(5));
        tags.push_sorted(pid(2));
        tags.push_sorted(pid(9));
        tags.push_sorted(pid(5)); // duplicate
        tags.push_sorted(pid(1));
        assert!(matches!(tags, TagSet::Inline { len: 4, .. }));
        assert_eq!(tags.as_slice(), &[pid(1), pid(2), pid(5), pid(9)]);

        // 5th distinct tag spills cleanly to Heap in sorted order.
        let spilled = tags.with_inserted(pid(4)).with_inserted(pid(12));
        assert!(matches!(spilled, TagSet::Heap(_)));
        assert_eq!(
            spilled.as_slice(),
            &[pid(1), pid(2), pid(4), pid(5), pid(9), pid(12)]
        );
        for v in [1, 2, 4, 5, 9, 12] {
            assert!(spilled.contains(pid(v)));
        }
        assert!(!spilled.contains(pid(7)));
    }

    #[test]
    fn inline_ips_handles_zero_one_and_many() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));

        let empty = InlineIps::from_vec(vec![]);
        assert!(matches!(empty, InlineIps::Empty));
        assert!(empty.as_slice().is_empty());

        let one = InlineIps::from_vec(vec![ip1]);
        assert!(matches!(one, InlineIps::One(_)));
        assert_eq!(one.as_slice(), &[ip1]);

        let many = InlineIps::from_vec(vec![ip1, ip2]);
        assert!(matches!(many, InlineIps::Heap(_)));
        assert_eq!(many.as_slice(), &[ip1, ip2]);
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
