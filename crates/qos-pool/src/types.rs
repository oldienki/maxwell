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
            gc_interval: Duration::from_secs(2),
            idle_grace: Duration::from_secs(20),
            reconcile_interval: Duration::from_secs(30),
        }
    }
}

impl PoolConfig {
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
        ];

        for cfg in bad_cases {
            assert!(matches!(cfg.validate(), Err(PoolError::InvalidConfig(_))));
        }
    }
}
