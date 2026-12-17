use thiserror::Error;

/// Error returned when validating [`crate::RegistryConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// `min_ttl` must be strictly greater than zero.
    #[error("min_ttl must be greater than zero")]
    ZeroMinTtl,
    /// `min_ttl` must not exceed `max_ttl`.
    #[error("min_ttl must not exceed max_ttl")]
    MinTtlExceedsMaxTtl,
    /// `resolve_ttl` must be strictly greater than zero.
    #[error("resolve_ttl must be greater than zero")]
    ZeroResolveTtl,
    /// Capacity limit must be strictly greater than zero.
    #[error("{0} must be greater than zero")]
    ZeroCapacity(&'static str),
}

/// Error returned when normalizing or validating a DNS domain name.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// Input domain name is empty or consists only of a trailing dot.
    #[error("domain name is empty")]
    Empty,
    /// Normalized domain name exceeds 253 bytes.
    #[error("domain name exceeds 253 bytes")]
    TooLong,
    /// Domain name contains an empty label (leading dot, double trailing dot, or `..`).
    #[error("domain name contains an empty label")]
    EmptyLabel,
    /// A single DNS label exceeds 63 bytes.
    #[error("domain label exceeds 63 bytes")]
    LabelTooLong,
    /// A DNS label starts or ends with a hyphen (`-`).
    #[error("domain label must not start or end with '-'")]
    InvalidHyphen,
    /// Domain name contains an unsupported byte outside ASCII `[a-zA-Z0-9-_.]`.
    #[error("domain name contains invalid character")]
    InvalidCharacter,
}

/// Error returned when parsing, validating, or registering a wildcard pattern.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PatternError {
    /// Pattern input is empty or consists only of a trailing dot.
    #[error("pattern is empty")]
    Empty,
    /// Canonical pattern exceeds 253 bytes.
    #[error("pattern exceeds 253 bytes")]
    TooLong,
    /// Pattern contains an empty label (`..` or double trailing dot).
    #[error("pattern contains an empty label")]
    EmptyLabel,
    /// Leading-dot exact pattern cannot contain wildcard characters (`*` or `?`).
    #[error("exact pattern starting with '.' cannot contain wildcards")]
    WildcardWithLeadingDot,
    /// Pattern contains a byte outside ASCII `[a-zA-Z0-9-_.*?]`.
    #[error("pattern contains invalid character")]
    InvalidCharacter,
    /// Non-wildcard domain portion failed DNS domain validation.
    #[error("invalid domain in pattern: {0}")]
    InvalidDomain(#[from] DomainError),
    /// Internal `u32` pattern identifier space is exhausted.
    #[error("pattern ID space exhausted")]
    IdSpaceExhausted,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_distinct_errors() {
        assert_eq!(
            ConfigError::ZeroMinTtl.to_string(),
            "min_ttl must be greater than zero"
        );
        assert_eq!(
            ConfigError::ZeroCapacity("max_canonical_entities").to_string(),
            "max_canonical_entities must be greater than zero"
        );
        assert_eq!(
            DomainError::EmptyLabel.to_string(),
            "domain name contains an empty label"
        );
        let wrapped: PatternError = DomainError::InvalidHyphen.into();
        assert_eq!(
            wrapped.to_string(),
            "invalid domain in pattern: domain label must not start or end with '-'"
        );
        assert_eq!(
            PatternError::IdSpaceExhausted.to_string(),
            "pattern ID space exhausted"
        );
    }
}
