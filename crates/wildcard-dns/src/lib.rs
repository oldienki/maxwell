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

#![forbid(unsafe_code)]

mod config;
mod error;
#[cfg_attr(not(test), allow(dead_code))]
mod matcher;
#[cfg_attr(not(test), allow(dead_code))]
mod normalize;

pub use config::{RegistryConfig, ZeroTtlPolicy};
pub use error::{ConfigError, DomainError, PatternError};
