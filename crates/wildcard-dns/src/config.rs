use std::time::Duration;

use crate::error::ConfigError;

/// Policy applied when an authoritative DNS answer specifies `ttl_secs == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ZeroTtlPolicy {
    /// Treat `ttl_secs == 0` as `max_ttl`.
    #[default]
    UseMaxTtl,
    /// Treat `ttl_secs == 0` as `min_ttl`.
    UseMinTtl,
}

/// Configuration parameters and memory caps for `WildcardDnsRegistry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryConfig {
    /// Lower bound for clamped authoritative TTLs.
    pub min_ttl: Duration,
    /// Upper bound for clamped authoritative TTLs.
    pub max_ttl: Duration,
    /// TTL assigned by `resolve_or_register` for direct canonical lookups.
    pub resolve_ttl: Duration,
    /// TTL assigned to heuristic fallback bindings. `Duration::ZERO` disables fallback indexing.
    pub fallback_ttl: Duration,
    /// Policy for authoritative records with `ttl_secs == 0`.
    pub zero_ttl_policy: ZeroTtlPolicy,
    /// Maximum number of canonical domains retained in `CanonicalStore`.
    pub max_canonical_entities: usize,
    /// Maximum number of `IpAddr` buckets retained in each secondary index.
    pub max_secondary_keys: usize,
    /// Maximum number of entities retained per `IpAddr` bucket.
    pub max_entities_per_secondary_key: usize,
    /// Maximum number of authoritative IPs (and fallback reverse IPs) tracked per canonical domain.
    pub max_ips_per_entity: usize,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            min_ttl: Duration::from_secs(60),
            max_ttl: Duration::from_secs(3_600),
            resolve_ttl: Duration::from_secs(300),
            fallback_ttl: Duration::from_secs(120),
            zero_ttl_policy: ZeroTtlPolicy::UseMaxTtl,
            max_canonical_entities: 16_384,
            max_secondary_keys: 32_768,
            max_entities_per_secondary_key: 8,
            max_ips_per_entity: 32,
        }
    }
}

impl RegistryConfig {
    /// Validates all TTL invariants and capacity bounds.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.min_ttl.is_zero() {
            return Err(ConfigError::ZeroMinTtl);
        }
        if self.min_ttl > self.max_ttl {
            return Err(ConfigError::MinTtlExceedsMaxTtl);
        }
        if self.resolve_ttl.is_zero() {
            return Err(ConfigError::ZeroResolveTtl);
        }
        if self.max_canonical_entities == 0 {
            return Err(ConfigError::ZeroCapacity("max_canonical_entities"));
        }
        if self.max_secondary_keys == 0 {
            return Err(ConfigError::ZeroCapacity("max_secondary_keys"));
        }
        if self.max_entities_per_secondary_key == 0 {
            return Err(ConfigError::ZeroCapacity("max_entities_per_secondary_key"));
        }
        if self.max_ips_per_entity == 0 {
            return Err(ConfigError::ZeroCapacity("max_ips_per_entity"));
        }
        Ok(())
    }

    /// Clamps a raw DNS TTL (in seconds) into `[min_ttl, max_ttl]`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn clamp_authoritative_ttl(&self, ttl_secs: u32) -> Duration {
        if ttl_secs == 0 {
            match self.zero_ttl_policy {
                ZeroTtlPolicy::UseMaxTtl => self.max_ttl,
                ZeroTtlPolicy::UseMinTtl => self.min_ttl,
            }
        } else {
            Duration::from_secs(u64::from(ttl_secs)).clamp(self.min_ttl, self.max_ttl)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = RegistryConfig::default();
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn zero_fallback_ttl_is_allowed_and_min_eq_max_is_allowed() {
        let cfg = RegistryConfig {
            min_ttl: Duration::from_secs(60),
            max_ttl: Duration::from_secs(60),
            fallback_ttl: Duration::ZERO,
            ..RegistryConfig::default()
        };
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn clamps_authoritative_ttl_and_zero_policy() {
        let mut cfg = RegistryConfig::default();
        assert_eq!(cfg.clamp_authoritative_ttl(0), Duration::from_secs(3_600));
        assert_eq!(cfg.clamp_authoritative_ttl(5), Duration::from_secs(60));
        assert_eq!(cfg.clamp_authoritative_ttl(300), Duration::from_secs(300));
        assert_eq!(
            cfg.clamp_authoritative_ttl(99_999),
            Duration::from_secs(3_600)
        );

        cfg.zero_ttl_policy = ZeroTtlPolicy::UseMinTtl;
        assert_eq!(cfg.clamp_authoritative_ttl(0), Duration::from_secs(60));
    }

    #[test]
    fn rejects_invalid_ttls_and_zero_capacities() {
        assert_eq!(
            RegistryConfig {
                min_ttl: Duration::ZERO,
                ..RegistryConfig::default()
            }
            .validate(),
            Err(ConfigError::ZeroMinTtl)
        );
        assert_eq!(
            RegistryConfig {
                min_ttl: Duration::from_secs(120),
                max_ttl: Duration::from_secs(60),
                ..RegistryConfig::default()
            }
            .validate(),
            Err(ConfigError::MinTtlExceedsMaxTtl)
        );
        assert_eq!(
            RegistryConfig {
                resolve_ttl: Duration::ZERO,
                ..RegistryConfig::default()
            }
            .validate(),
            Err(ConfigError::ZeroResolveTtl)
        );
        assert_eq!(
            RegistryConfig {
                max_canonical_entities: 0,
                ..RegistryConfig::default()
            }
            .validate(),
            Err(ConfigError::ZeroCapacity("max_canonical_entities"))
        );
        assert_eq!(
            RegistryConfig {
                max_secondary_keys: 0,
                ..RegistryConfig::default()
            }
            .validate(),
            Err(ConfigError::ZeroCapacity("max_secondary_keys"))
        );
        assert_eq!(
            RegistryConfig {
                max_entities_per_secondary_key: 0,
                ..RegistryConfig::default()
            }
            .validate(),
            Err(ConfigError::ZeroCapacity("max_entities_per_secondary_key"))
        );
        assert_eq!(
            RegistryConfig {
                max_ips_per_entity: 0,
                ..RegistryConfig::default()
            }
            .validate(),
            Err(ConfigError::ZeroCapacity("max_ips_per_entity"))
        );
    }
}
