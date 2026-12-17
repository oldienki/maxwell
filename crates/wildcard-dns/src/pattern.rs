use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;

use crate::matcher::{CompiledMatcher, PatternIndexKind};
use crate::snapshot::DomainSnapshot;

/// Compact interned identifier for a registered pattern (`>= 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PatternId(NonZeroU32);

impl PatternId {
    /// Minimum valid `PatternId` (`1`), used as sentinel padding in inline tag arrays.
    pub(crate) const MIN: Self = Self(NonZeroU32::MIN);

    /// Creates a `PatternId` from a raw non-zero `u32`.
    #[inline]
    pub(crate) fn from_non_zero(id: NonZeroU32) -> Self {
        Self(id)
    }

    /// Returns the raw numeric identifier (`>= 1`).
    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for PatternId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

struct PatternInner {
    id: PatternId,
    normalized_text: Box<str>,
    matcher: CompiledMatcher,
    generation: u64,
}

/// Immutable, cheaply cloneable handle to a compiled pattern stored inside rules.
#[derive(Clone)]
pub struct PatternHandle {
    inner: Arc<PatternInner>,
}

impl PatternHandle {
    pub(crate) fn new(
        id: PatternId,
        normalized_text: Box<str>,
        matcher: CompiledMatcher,
        generation: u64,
    ) -> Self {
        Self {
            inner: Arc::new(PatternInner {
                id,
                normalized_text,
                matcher,
                generation,
            }),
        }
    }

    /// Returns the interned [`PatternId`].
    #[inline]
    pub fn id(&self) -> PatternId {
        self.inner.id
    }

    /// Returns the canonical normalized pattern text.
    #[inline]
    pub fn normalized_text(&self) -> &str {
        &self.inner.normalized_text
    }

    /// Returns the registry generation in which this handle was issued.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    /// Evaluates whether this pattern matches `snapshot`.
    ///
    /// Takes zero locks and performs zero heap allocations on both fast and fallback paths.
    #[inline]
    pub fn matches(&self, snapshot: &DomainSnapshot) -> bool {
        if snapshot.generation() != 0
            && snapshot.generation() == self.inner.generation
            && self.inner.id.get() <= snapshot.tagged_up_to()
        {
            snapshot.contains_pattern(self.inner.id)
        } else {
            self.inner.matcher.matches_raw(snapshot.domain())
        }
    }

    /// Evaluates the underlying matcher directly against an already-normalized ASCII domain.
    #[inline]
    pub(crate) fn matches_normalized(&self, normalized_domain: &str) -> bool {
        self.inner.matcher.matches_raw(normalized_domain)
    }

    /// Returns the index classification of this pattern for structured pre-tagging.
    #[inline]
    pub(crate) fn index_kind(&self) -> PatternIndexKind<'_> {
        self.inner.matcher.index_kind()
    }
}

impl fmt::Debug for PatternHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PatternHandle")
            .field("id", &self.inner.id)
            .field("normalized_text", &self.inner.normalized_text)
            .field("generation", &self.inner.generation)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::snapshot::{InlineIps, SnapshotInit, TagSet};

    fn make_handle(id: u32, pat: &str, generation: u64) -> PatternHandle {
        let parsed = CompiledMatcher::parse(pat).unwrap();
        PatternHandle::new(
            PatternId::from_non_zero(NonZeroU32::new(id).unwrap()),
            parsed.normalized_text,
            parsed.matcher,
            generation,
        )
    }

    #[test]
    fn fast_path_uses_precomputed_tags_when_generation_and_watermark_match() {
        let now = Instant::now();
        let h1 = make_handle(1, "*.example.com", 2);
        let h2 = make_handle(2, "other.org", 2);

        let snap = DomainSnapshot::new(SnapshotInit {
            entity_id: 10,
            domain: Arc::from("api.example.com"),
            ips: InlineIps::empty(),
            expires_at: now + Duration::from_secs(60),
            last_seen: now,
            generation: 2,
            tagged_up_to: 2,
            matched_patterns: TagSet::empty().with_inserted(h1.id()),
        });

        assert!(h1.matches(&snap));
        assert!(!h2.matches(&snap));
    }

    #[test]
    fn fallback_handles_stale_generation_dry_run_and_track_pattern_watermark() {
        let now = Instant::now();
        let h_new_gen = make_handle(1, "*.example.com", 3);
        let h_tracked = make_handle(5, "api.example.com", 2);

        // Snapshot from gen 2 with tagged_up_to = 3 (before pattern id=5 was tracked).
        let snap_gen2 = DomainSnapshot::new(SnapshotInit {
            entity_id: 10,
            domain: Arc::from("api.example.com"),
            ips: InlineIps::empty(),
            expires_at: now + Duration::from_secs(60),
            last_seen: now,
            generation: 2,
            tagged_up_to: 3,
            matched_patterns: TagSet::empty(),
        });

        // Different generation -> fallback matches raw domain.
        assert!(h_new_gen.matches(&snap_gen2));
        // Same generation, but id=5 > tagged_up_to=3 -> fallback avoids false negative!
        assert!(h_tracked.matches(&snap_gen2));

        // Synthetic dry-run snapshot (gen=0, tagged_up_to=0) -> always falls back.
        let dry = DomainSnapshot::for_dry_run("API.EXAMPLE.COM.").unwrap();
        assert_eq!(dry.generation(), 0);
        assert_eq!(dry.entity_id(), 0);
        assert!(h_new_gen.matches(&dry));
        assert!(h_tracked.matches(&dry));

        // Even a hypothetical handle with generation=0 must fall back for dry-run snapshots.
        let h_gen0 = make_handle(1, "api.example.com", 0);
        assert!(h_gen0.matches(&dry));
    }
}
