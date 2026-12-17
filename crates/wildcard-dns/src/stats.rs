/// Point-in-time occupancy and generation statistics for `WildcardDnsRegistry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryStats {
    /// Number of active compiled patterns in the current generation.
    pub pattern_count: usize,
    /// Number of canonical domain entries currently stored.
    pub canonical_count: usize,
    /// Number of distinct `IpAddr` buckets in the authoritative index.
    pub auth_secondary_count: usize,
    /// Number of distinct `IpAddr` buckets in the fallback index.
    pub fallback_secondary_count: usize,
    /// Current monotonic pattern generation.
    pub generation: u64,
}

/// Counts reported by `WildcardDnsRegistry::clear_entities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearReport {
    /// Number of canonical domain entries removed.
    pub canonical_cleared: u64,
    /// Number of secondary index entries removed across authoritative and fallback indices.
    pub secondary_cleared: u64,
}
