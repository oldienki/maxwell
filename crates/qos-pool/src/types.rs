use std::borrow::Borrow;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use crate::error::PoolError;

/// Bandwidth limits for a flow or group of flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Qos {
    /// Inbound traffic limit (egress on the LAN interface, e.g., `"br-lan"`), in kbps.
    /// `None` means unlimited (traffic falls back to `default 1:ffff`).
    pub download_kbps: Option<u32>,
    /// Outbound traffic limit (egress on WAN interfaces), in kbps.
    /// `None` means unlimited.
    pub upload_kbps: Option<u32>,
}

impl Qos {
    pub const UNLIMITED: Self = Self {
        download_kbps: None,
        upload_kbps: None,
    };

    pub const fn is_unlimited(&self) -> bool {
        self.download_kbps.is_none() && self.upload_kbps.is_none()
    }

    pub fn validate(&self) -> Result<(), PoolError> {
        if self.download_kbps == Some(0) || self.upload_kbps == Some(0) {
            return Err(PoolError::InvalidRate);
        }
        Ok(())
    }
}

/// WAN interface identifier (interface name, e.g., `"eth0"`, `"pppoe-wan"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WanId(pub Arc<str>);

impl From<&str> for WanId {
    fn from(s: &str) -> Self {
        Self(Arc::from(s))
    }
}

impl From<String> for WanId {
    fn from(s: String) -> Self {
        Self(Arc::from(s))
    }
}

impl AsRef<str> for WanId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for WanId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Client key (defaults to the local LAN host IP address).
pub type ClientKey = IpAddr;

/// Validated HTB minor ID in `1..=65534` (`0x0001..=0xFFFE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClassId(NonZeroU16);

impl ClassId {
    pub const MAX: u16 = 0xFFFE;
    pub const DEFAULT_MINOR: u16 = 0xFFFF;

    pub fn new(raw: u16) -> Option<Self> {
        (1..=Self::MAX)
            .contains(&raw)
            .then(|| NonZeroU16::new(raw))
            .flatten()
            .map(Self)
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// Value formatted for `skb->priority` (`1:<class_id>`).
    pub const fn as_tc_handle(self) -> u32 {
        0x0001_0000 | (self.0.get() as u32)
    }
}

/// Logical rule or bucket scope identifier.
/// Separates distinct policies sharing the same rate (e.g., Streaming 20M vs Games 20M).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct ScopeId(pub u64);

impl ScopeId {
    /// Default anonymous scope used by flat `allocate` and rate-only sharing.
    pub const ANONYMOUS: Self = Self(0);
}

/// A single bandwidth-limiting tier for one traffic direction (Download or Upload).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RateTier<K = ClientKey> {
    /// Logical rule or policy scope identifier.
    pub scope: ScopeId,
    /// `None` for a LAN-wide shared pool; `Some(k)` for per-client isolation.
    pub client: Option<K>,
    /// Maximum rate (`ceil`) in kbps (strictly `> 0`).
    pub ceil_kbps: u32,
    /// Optional explicit burst/cburst in KiB (`None` recommended for child tiers).
    pub burst_kb: Option<u32>,
}

impl<K> RateTier<K> {
    pub fn validate(&self) -> Result<(), PoolError> {
        if self.ceil_kbps == 0 {
            return Err(PoolError::InvalidRate);
        }
        Ok(())
    }
}

/// Compile-time-safe HTB chain description for a single traffic direction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum DirChain<K = ClientKey> {
    /// Unlimited in this direction (falls back to `default 1:ffff`).
    #[default]
    Unlimited,
    /// Single flat leaf directly under `root 1:` (zero `Inner` classes).
    Flat(RateTier<K>),
    /// One or more `Inner` parents (outermost to innermost) plus a terminal leaf:
    /// - `leaf: Some(t)` attaches a dedicated child leaf under `parents.last()`.
    /// - `leaf: None` attaches a shared default leaf under `parents.last()` inheriting its ceil.
    Hierarchical {
        parents: Vec<RateTier<K>>,
        leaf: Option<RateTier<K>>,
    },
}

impl<K> DirChain<K> {
    pub fn is_unlimited(&self) -> bool {
        matches!(self, Self::Unlimited)
    }

    /// Actual HTB depth created in the Linux kernel (`0` = unlimited, `1` = flat leaf,
    /// `parents.len() + 1` = hierarchical inner chain plus terminal leaf).
    pub fn kernel_depth(&self) -> usize {
        match self {
            Self::Unlimited => 0,
            Self::Flat(_) => 1,
            Self::Hierarchical { parents, .. } => parents.len() + 1,
        }
    }

    pub fn validate(&self, max_depth: u8) -> Result<(), PoolError> {
        match self {
            Self::Unlimited => Ok(()),
            Self::Flat(tier) => {
                if max_depth < 1 {
                    return Err(PoolError::InvalidHierarchy("max_depth must be >= 1"));
                }
                tier.validate()
            }
            Self::Hierarchical { parents, leaf } => {
                if parents.is_empty() {
                    return Err(PoolError::InvalidHierarchy(
                        "hierarchical chain must specify at least one parent",
                    ));
                }
                if self.kernel_depth() > usize::from(max_depth) {
                    return Err(PoolError::InvalidHierarchy(
                        "hierarchical chain exceeds configured max_depth",
                    ));
                }
                for parent in parents {
                    parent.validate()?;
                }
                if let Some(leaf_tier) = leaf {
                    leaf_tier.validate()?;
                }
                Ok(())
            }
        }
    }
}

/// Asymmetric hierarchical shaping plan across Download (LAN) and Upload (WAN).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HierarchicalQos<K = ClientKey> {
    /// Download shaping chain (egress on `lan_iface`).
    pub download: DirChain<K>,
    /// Upload shaping chain (egress on WAN interfaces).
    pub upload: DirChain<K>,
}

impl<K> Default for HierarchicalQos<K> {
    fn default() -> Self {
        Self {
            download: DirChain::Unlimited,
            upload: DirChain::Unlimited,
        }
    }
}

impl<K> HierarchicalQos<K> {
    pub fn is_unlimited(&self) -> bool {
        self.download.is_unlimited() && self.upload.is_unlimited()
    }

    pub fn validate(&self, max_depth: u8) -> Result<(), PoolError> {
        self.download.validate(max_depth)?;
        self.upload.validate(max_depth)?;
        Ok(())
    }
}

/// Pool configuration including the managed `ClassId` sub-range (`min_class..=max_class`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    /// Name of the LAN interface for download shaping (e.g., `"br-lan"`).
    pub lan_iface: String,
    /// Default list of WAN interfaces (used when `wans == None` in `allocate`).
    pub default_wans: Vec<WanId>,
    /// Inclusive lower bound of the managed `ClassId` range (`>= 1`).
    pub min_class: u16,
    /// Inclusive upper bound of the managed `ClassId` range (`<= ClassId::MAX`).
    pub max_class: u16,
    /// Maximum kernel HTB depth (`1..=8`, matching Linux `TC_HTB_MAXDEPTH`; default: `3`).
    pub max_depth: u8,
    /// Upper bound on guaranteed `rate_kbps` for nested `Inner` children (default: `1_000`).
    pub inner_child_base_rate_kbps: u32,
    /// Upper bound on guaranteed `rate_kbps` for `Leaf` children (default: `100`).
    pub leaf_child_base_rate_kbps: u32,
    /// Background garbage collection interval (e.g., `2s`).
    pub gc_interval: Duration,
    /// Grace period to retain an idle (`refcount == 0`) class before kernel removal (e.g., `20s`).
    pub idle_grace: Duration,
    /// Failsafe state reconciliation interval with the kernel (e.g., `30s`).
    pub reconcile_interval: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            lan_iface: "br-lan".to_owned(),
            default_wans: Vec::new(),
            min_class: 1,
            max_class: 0x3FFF,
            max_depth: 3,
            inner_child_base_rate_kbps: 1_000,
            leaf_child_base_rate_kbps: 100,
            gc_interval: Duration::from_secs(2),
            idle_grace: Duration::from_secs(20),
            reconcile_interval: Duration::from_secs(30),
        }
    }
}

impl PoolConfig {
    /// Linux `sch_htb` hard depth cap (`TC_HTB_MAXDEPTH`).
    pub const MAX_HTB_DEPTH: u8 = 8;

    /// Computes guaranteed child `rate_kbps` under a parent so `sum(child.rate) <= parent.ceil`
    /// for up to 16 simultaneous children while avoiding small-quantum `dmesg` warnings on typical links.
    pub fn child_rate_kbps(
        &self,
        parent_rate_kbps: u32,
        eff_ceil_kbps: u32,
        is_inner: bool,
    ) -> u32 {
        let base_cap = if is_inner {
            self.inner_child_base_rate_kbps
        } else {
            self.leaf_child_base_rate_kbps
        };
        let fair_floor = (parent_rate_kbps / 16).max(1);
        fair_floor.min(base_cap).min(eff_ceil_kbps).max(1)
    }

    pub fn validate(&self) -> Result<(), PoolError> {
        if self.lan_iface.trim().is_empty() {
            return Err(PoolError::InvalidConfig("lan_iface must not be empty"));
        }
        if self.min_class < 1 {
            return Err(PoolError::InvalidConfig("min_class must be >= 1"));
        }
        if self.max_class > ClassId::MAX {
            return Err(PoolError::InvalidConfig("max_class must be <= 65534"));
        }
        if self.min_class > self.max_class {
            return Err(PoolError::InvalidConfig("min_class must be <= max_class"));
        }
        if !(1..=Self::MAX_HTB_DEPTH).contains(&self.max_depth) {
            return Err(PoolError::InvalidConfig("max_depth must be in 1..=8"));
        }
        if self.inner_child_base_rate_kbps == 0 {
            return Err(PoolError::InvalidConfig(
                "inner_child_base_rate_kbps must be >= 1",
            ));
        }
        if self.leaf_child_base_rate_kbps == 0 {
            return Err(PoolError::InvalidConfig(
                "leaf_child_base_rate_kbps must be >= 1",
            ));
        }
        if self.gc_interval.is_zero() {
            return Err(PoolError::InvalidConfig("gc_interval must be > 0"));
        }
        if self.idle_grace.is_zero() {
            return Err(PoolError::InvalidConfig("idle_grace must be > 0"));
        }
        if self.reconcile_interval.is_zero() {
            return Err(PoolError::InvalidConfig("reconcile_interval must be > 0"));
        }
        Ok(())
    }
}

/// Point-in-time snapshot of pool usage and background worker counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolMetrics {
    pub active_classes: usize,
    pub idle_classes: usize,
    pub active_inner_classes: usize,
    pub idle_inner_classes: usize,
    pub allocated_total: u64,
    pub evictions: u64,
    pub reconcile_runs: u64,
    pub reconcile_repairs: u64,
    pub overruns: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn class_id_valid_and_invalid_bounds() {
        let min = ClassId::new(1).expect("1 is valid");
        assert_eq!(min.get(), 1);
        assert_eq!(min.as_tc_handle(), 0x0001_0001);

        let max = ClassId::new(ClassId::MAX).expect("0xFFFE is valid");
        assert_eq!(max.get(), 0xFFFE);
        assert_eq!(max.as_tc_handle(), 0x0001_FFFE);

        assert!(ClassId::new(0).is_none());
        assert!(ClassId::new(ClassId::DEFAULT_MINOR).is_none());
    }

    #[test]
    fn qos_unlimited_and_rate_validation() {
        assert!(Qos::UNLIMITED.is_unlimited());
        assert!(Qos::UNLIMITED.validate().is_ok());

        let valid = Qos {
            download_kbps: Some(5_000),
            upload_kbps: None,
        };
        assert!(!valid.is_unlimited());
        assert!(valid.validate().is_ok());

        let zero_dl = Qos {
            download_kbps: Some(0),
            upload_kbps: Some(1_000),
        };
        assert!(matches!(zero_dl.validate(), Err(PoolError::InvalidRate)));

        let zero_ul = Qos {
            download_kbps: None,
            upload_kbps: Some(0),
        };
        assert!(matches!(zero_ul.validate(), Err(PoolError::InvalidRate)));
    }

    #[test]
    fn wan_id_conversions_and_borrow_lookup() {
        let a = WanId::from("eth0");
        let b = WanId::from(String::from("pppoe-wan"));
        assert_eq!(a.as_ref(), "eth0");
        assert_eq!(b.to_string(), "pppoe-wan");
        assert!(a < b);

        let mut map = HashMap::new();
        map.insert(a, 10u32);
        assert_eq!(map.get("eth0"), Some(&10));
    }

    #[test]
    fn pool_config_validation_happy_edge_and_negative() {
        assert!(PoolConfig::default().validate().is_ok());

        let single_slot = PoolConfig {
            min_class: 100,
            max_class: 100,
            ..PoolConfig::default()
        };
        assert!(single_slot.validate().is_ok());

        let full_range = PoolConfig {
            min_class: 1,
            max_class: ClassId::MAX,
            ..PoolConfig::default()
        };
        assert!(full_range.validate().is_ok());

        let bad_cases = [
            PoolConfig {
                lan_iface: "   ".into(),
                ..PoolConfig::default()
            },
            PoolConfig {
                min_class: 0,
                ..PoolConfig::default()
            },
            PoolConfig {
                max_class: ClassId::DEFAULT_MINOR,
                ..PoolConfig::default()
            },
            PoolConfig {
                min_class: 200,
                max_class: 100,
                ..PoolConfig::default()
            },
            PoolConfig {
                gc_interval: Duration::ZERO,
                ..PoolConfig::default()
            },
            PoolConfig {
                idle_grace: Duration::ZERO,
                ..PoolConfig::default()
            },
            PoolConfig {
                reconcile_interval: Duration::ZERO,
                ..PoolConfig::default()
            },
            PoolConfig {
                max_depth: 0,
                ..PoolConfig::default()
            },
            PoolConfig {
                max_depth: 9,
                ..PoolConfig::default()
            },
            PoolConfig {
                inner_child_base_rate_kbps: 0,
                ..PoolConfig::default()
            },
            PoolConfig {
                leaf_child_base_rate_kbps: 0,
                ..PoolConfig::default()
            },
        ];

        for cfg in bad_cases {
            assert!(matches!(cfg.validate(), Err(PoolError::InvalidConfig(_))));
        }
    }

    #[test]
    fn dir_chain_and_hierarchical_qos_validation_triad() {
        let tier = |scope: u64, ceil: u32| RateTier::<IpAddr> {
            scope: ScopeId(scope),
            client: None,
            ceil_kbps: ceil,
            burst_kb: None,
        };

        // Happy path: Unlimited, Flat, 2-level (default & dedicated), 3-level
        let unlim = HierarchicalQos::<IpAddr>::default();
        assert!(unlim.is_unlimited());
        assert_eq!(unlim.download.kernel_depth(), 0);
        assert!(unlim.validate(3).is_ok());

        let flat = DirChain::Flat(tier(1, 5_000));
        assert_eq!(flat.kernel_depth(), 1);
        assert!(flat.validate(1).is_ok());

        let two_level_default = DirChain::Hierarchical {
            parents: vec![tier(1, 30_000)],
            leaf: None,
        };
        assert_eq!(two_level_default.kernel_depth(), 2);
        assert!(two_level_default.validate(3).is_ok());

        let three_level = DirChain::Hierarchical {
            parents: vec![tier(1, 100_000), tier(2, 20_000)],
            leaf: Some(tier(3, 5_000)),
        };
        assert_eq!(three_level.kernel_depth(), 3);
        assert!(three_level.validate(3).is_ok());

        // Edge cases: max_depth = 1 rejects 1-parent hierarchical; max_depth = 8 allows 7 parents, rejects 8
        assert!(matches!(
            two_level_default.validate(1),
            Err(PoolError::InvalidHierarchy(_))
        ));
        let depth_8 = DirChain::Hierarchical {
            parents: (1..=7).map(|i| tier(i, 10_000)).collect(),
            leaf: None,
        };
        assert_eq!(depth_8.kernel_depth(), 8);
        assert!(depth_8.validate(8).is_ok());

        let depth_9 = DirChain::Hierarchical {
            parents: (1..=8).map(|i| tier(i, 10_000)).collect(),
            leaf: None,
        };
        assert_eq!(depth_9.kernel_depth(), 9);
        assert!(matches!(
            depth_9.validate(8),
            Err(PoolError::InvalidHierarchy(_))
        ));

        // Negative cases: empty parents, zero ceil in flat/parent/leaf
        let empty_parents = DirChain::<IpAddr>::Hierarchical {
            parents: Vec::new(),
            leaf: Some(tier(1, 5_000)),
        };
        assert!(matches!(
            empty_parents.validate(3),
            Err(PoolError::InvalidHierarchy(_))
        ));
        assert!(matches!(
            DirChain::Flat(tier(1, 0)).validate(3),
            Err(PoolError::InvalidRate)
        ));
        assert!(matches!(
            DirChain::Hierarchical {
                parents: vec![tier(1, 0)],
                leaf: None,
            }
            .validate(3),
            Err(PoolError::InvalidRate)
        ));
        assert!(matches!(
            DirChain::Hierarchical {
                parents: vec![tier(1, 10_000)],
                leaf: Some(tier(2, 0)),
            }
            .validate(3),
            Err(PoolError::InvalidRate)
        ));
    }

    #[test]
    fn child_rate_kbps_bounds_and_slow_links() {
        let cfg = PoolConfig::default();

        // Standard home rates: 100 kbps leaf (quantum 1250 B >= 1000 B), 1000 kbps depth-1 inner
        assert_eq!(cfg.child_rate_kbps(30_000, 10_000, false), 100);
        assert_eq!(cfg.child_rate_kbps(100_000, 20_000, true), 1_000);
        // Depth-2 leaf under 1_000 kbps inner: 1000 / 16 = 62 kbps (16 children <= 1000)
        assert_eq!(cfg.child_rate_kbps(1_000, 5_000, false), 62);
        // Slow parent (800 kbps): 800 / 16 = 50 kbps
        assert_eq!(cfg.child_rate_kbps(800, 500, false), 50);
        // Child ceil smaller than base rate clamps to child ceil
        assert_eq!(cfg.child_rate_kbps(30_000, 40, false), 40);
        // Tiny parent never returns 0
        assert_eq!(cfg.child_rate_kbps(10, 10, false), 1);
    }
}
