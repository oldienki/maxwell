//! `wildcard-dns`: Synchronous, zero-unsafe Deferred Pattern Resolution Registry (DPRR)
//! for DNS wildcard matching and `IpAddr` to FQDN attribution.
//!
//! # Pattern Syntax
//!
//! | Pattern | Kind | Matches |
//! | :--- | :--- | :--- |
//! | `example.com` | Site | `example.com` and all subdomains (`a.example.com`, `a.b.example.com`) |
//! | `.example.com` | Exact | Only `example.com` |
//! | `*.example.com` | Subdomain | Only subdomains (`a.example.com`, `a.b.example.com`) |
//! | `*` | MatchAll | Every valid normalized domain |
//! | `cdn.*` | Prefix | Any domain starting with `cdn.` |
//! | `*cdn.net` | Suffix | Any domain ending with `cdn.net` |
//! | `api.*.v?.example.com` | Glob | General `*` / `?` wildcard match |
//!
//! # Quick Example
//!
//! ```
//! use std::net::{IpAddr, Ipv4Addr};
//! use wildcard_dns::{Provenance, RegistryConfig, WildcardDnsRegistry};
//!
//! let registry = WildcardDnsRegistry::new(RegistryConfig::default()).unwrap();
//! let handles = registry.sync_patterns(["example.com", ".example.com", "*.example.com"]).unwrap();
//!
//! let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
//! registry.register_authoritative("api.example.com", &[ip], 300).unwrap();
//!
//! let (snapshot, provenance) = registry.lookup_ip(ip).unwrap();
//! assert_eq!(provenance, Provenance::AuthoritativeMapped);
//! assert!(handles[0].matches(&snapshot));  // Site: matches apex + subdomains
//! assert!(!handles[1].matches(&snapshot)); // Exact: apex only
//! assert!(handles[2].matches(&snapshot));  // Subdomain: subdomains only
//! ```

#![forbid(unsafe_code)]

mod config;
mod error;
mod index;
mod matcher;
mod normalize;
mod pattern;
mod registry;
mod snapshot;
mod stats;

pub use config::{RegistryConfig, ZeroTtlPolicy};
pub use error::{ConfigError, DomainError, PatternError};
pub use pattern::{PatternHandle, PatternId};
pub use registry::WildcardDnsRegistry;
pub use snapshot::{DomainSnapshot, Provenance};
pub use stats::{ClearReport, RegistryStats};
