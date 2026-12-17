use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use wildcard_dns::{
    DomainError, DomainSnapshot, PatternError, Provenance, RegistryConfig, WildcardDnsRegistry,
    ZeroTtlPolicy,
};

fn v4(c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, c, d))
}

fn v6(d: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, d))
}

#[test]
fn full_cold_warm_hot_lifecycle_reload_and_dry_run() {
    let cfg = RegistryConfig {
        min_ttl: Duration::from_secs(30),
        max_ttl: Duration::from_secs(1_800),
        resolve_ttl: Duration::from_secs(180),
        fallback_ttl: Duration::from_secs(90),
        zero_ttl_policy: ZeroTtlPolicy::UseMaxTtl,
        max_canonical_entities: 64,
        max_secondary_keys: 64,
        max_entities_per_secondary_key: 4,
        max_ips_per_entity: 8,
    };
    let registry = WildcardDnsRegistry::new(cfg).unwrap();
    let t0 = Instant::now();

    // Cold path: compile initial firewall domain rules.
    let rules_v1 = registry
        .sync_patterns([
            "video.example",
            ".video.example",
            "*.video.example",
            "cdn.*",
            "*metrics.net",
            "api.*.v?.internal",
        ])
        .unwrap();
    assert_eq!(registry.generation(), 1);

    // Warm path: DNS A and AAAA responses arrive separately for the same FQDN.
    let snap_a = registry
        .register_authoritative_at("Edge.Video.Example.", &[v4(100, 1)], 900, t0)
        .unwrap();
    let snap_aaaa = registry
        .register_authoritative_at(
            "edge.video.example",
            &[v6(1)],
            45, // Shorter TTL must not shrink the live 900s A TTL.
            t0 + Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(snap_a.entity_id(), snap_aaaa.entity_id());
    assert_eq!(snap_aaaa.ips(), &[v6(1), v4(100, 1)]);
    assert_eq!(snap_aaaa.expires_at(), t0 + Duration::from_secs(900));

    // Warm path: DPI observes TLS SNI on a separate CDN IP (fallback).
    registry
        .register_fallback_at(
            "edge.video.example",
            v4(100, 50),
            t0 + Duration::from_secs(2),
        )
        .unwrap();

    // Hot path: IP lookup resolves authoritative and fallback with correct provenance.
    let t2 = t0 + Duration::from_secs(2);
    let (auth_snap, auth_prov) = registry.lookup_ip_at(v4(100, 1), t2).unwrap();
    let (fb_snap, fb_prov) = registry.lookup_ip_at(v4(100, 50), t2).unwrap();
    assert_eq!(auth_prov, Provenance::AuthoritativeMapped);
    assert_eq!(fb_prov, Provenance::FallbackMapped);
    assert!(auth_snap.ptr_eq(&fb_snap));

    // Rule evaluation on hot path.
    assert!(rules_v1[0].matches(&auth_snap)); // Site: video.example
    assert!(!rules_v1[1].matches(&auth_snap)); // Exact: .video.example
    assert!(rules_v1[2].matches(&auth_snap)); // Subdomain: *.video.example
    assert!(!rules_v1[3].matches(&auth_snap)); // Prefix: cdn.*

    // Direct canonical lookup via resolve_or_register.
    let direct = registry
        .resolve_or_register_at("api.eu.v2.internal", t2)
        .unwrap();
    assert!(rules_v1[5].matches(&direct));

    // Hold an in-flight snapshot across a failed reload and a valid hot reload.
    let in_flight = auth_snap.clone();
    assert_eq!(
        registry
            .sync_patterns(["ok.example", ".bad.*.pattern"])
            .unwrap_err(),
        PatternError::WildcardWithLeadingDot
    );
    assert_eq!(registry.generation(), 1);

    let rules_v2 = registry
        .sync_patterns(["*.video.example", "edge.video.example"])
        .unwrap();
    assert_eq!(registry.generation(), 2);
    assert_eq!(rules_v2[0].id(), rules_v1[2].id()); // Preserved PatternId.
    assert!(rules_v2[0].matches(&in_flight)); // Safe fallback on gen=1 snapshot.
    assert!(rules_v2[1].matches(&in_flight));

    // Incremental track_pattern while another in-flight snapshot is held in gen=2.
    let in_flight_g2 = registry.lookup_domain_at("api.eu.v2.internal", t2).unwrap();
    assert_eq!(in_flight_g2.generation(), 2);
    let tracked = registry.track_pattern("*.v2.internal").unwrap();
    assert_eq!(registry.generation(), 2);
    assert!(tracked.matches(&in_flight_g2)); // Watermark guard prevents false negative.

    // Dry-run diagnostic snapshot matches without mutating registry.
    let before = registry.stats();
    let dry = DomainSnapshot::for_dry_run("VIDEO.EXAMPLE.").unwrap();
    assert!(rules_v1[0].matches(&dry));
    assert!(rules_v1[1].matches(&dry));
    assert!(!rules_v1[2].matches(&dry));
    assert_eq!(registry.stats(), before);
    assert_eq!(
        DomainSnapshot::for_dry_run("bad..domain").unwrap_err(),
        DomainError::EmptyLabel
    );
}

#[test]
fn exhaustive_fast_path_equals_fallback_path_across_all_variants() {
    let patterns = [
        "example.com",           // Site
        ".example.com",          // Exact
        "*.example.com",         // Subdomain
        "*",                     // MatchAll
        "cdn.*",                 // Prefix
        "*edge.net",             // Suffix
        "api.*.v?.example.com",  // Glob
        "_443._https.svc.local", // Underscore labels (Site)
    ];

    let domains = [
        "example.com",
        "a.example.com",
        "a.b.example.com",
        "myexample.com",
        "cdn.example.com",
        "cdn.other.org",
        "mycdn.example.com",
        "edge.net",
        "fast-edge.net",
        "a.edge.net",
        "api.eu.v1.example.com",
        "api.us.east.v9.example.com",
        "api.eu.v10.example.com",
        "_443._https.svc.local",
        "sub._443._https.svc.local",
        "localhost",
    ];

    let registry = WildcardDnsRegistry::new(RegistryConfig::default()).unwrap();
    let t0 = Instant::now();

    let handles = registry.sync_patterns(patterns).unwrap();

    // Register every domain and verify fast-path cached snapshot == dry-run fallback snapshot.
    for (idx, &dom) in domains.iter().enumerate() {
        let cached = registry
            .register_authoritative_at(dom, &[v4(10, idx as u8)], 300, t0)
            .unwrap();
        let dry = DomainSnapshot::for_dry_run(dom).unwrap();

        for h in &handles {
            assert_eq!(
                h.matches(&cached),
                h.matches(&dry),
                "mismatch for pattern={} domain={}",
                h.normalized_text(),
                dom
            );
        }
    }

    // Also add an incremental pattern via track_pattern and verify equivalence on both
    // pre-existing cached snapshots and fresh snapshots.
    let stale_snaps: Vec<_> = domains
        .iter()
        .map(|d| registry.lookup_domain_at(d, t0).unwrap())
        .collect();
    let extra = registry.track_pattern("*.v?.example.com").unwrap();

    for (dom, stale) in domains.iter().zip(stale_snaps.iter()) {
        let dry = DomainSnapshot::for_dry_run(dom).unwrap();
        let fresh = registry.lookup_domain_at(dom, t0).unwrap();
        assert_eq!(extra.matches(stale), extra.matches(&dry));
        assert_eq!(extra.matches(&fresh), extra.matches(&dry));
    }
}

#[test]
fn bounded_memory_and_cascading_eviction_under_cardinality_burst() {
    let cfg = RegistryConfig {
        min_ttl: Duration::from_secs(60),
        max_ttl: Duration::from_secs(300),
        resolve_ttl: Duration::from_secs(120),
        fallback_ttl: Duration::from_secs(60),
        zero_ttl_policy: ZeroTtlPolicy::UseMaxTtl,
        max_canonical_entities: 16,
        max_secondary_keys: 12,
        max_entities_per_secondary_key: 3,
        max_ips_per_entity: 4,
    };
    let registry = WildcardDnsRegistry::new(cfg.clone()).unwrap();
    let t0 = Instant::now();

    // Flood 200 distinct domains and IPs.
    for i in 0..200u32 {
        let now = t0 + Duration::from_millis(u64::from(i));
        let dom = format!("host-{i}.flood.example");
        let ip = v4((i / 200) as u8, (i % 200) as u8);
        registry
            .register_authoritative_at(&dom, &[ip], 120, now)
            .unwrap();
        registry
            .register_fallback_at("shared-sni.example", ip, now)
            .unwrap();

        let stats = registry.stats();
        assert!(stats.canonical_count <= cfg.max_canonical_entities);
        assert!(stats.auth_secondary_count <= cfg.max_secondary_keys);
        assert!(stats.fallback_secondary_count <= cfg.max_secondary_keys);
    }

    // Expire everything and verify prune leaves zero remnants.
    registry.prune_expired_at(t0 + Duration::from_secs(1_000));
    let stats = registry.stats();
    assert_eq!(stats.canonical_count, 0);
    assert_eq!(stats.auth_secondary_count, 0);
    assert_eq!(stats.fallback_secondary_count, 0);
}

#[test]
fn concurrent_readers_writers_reloaders_and_pruners_stress() {
    let cfg = RegistryConfig {
        min_ttl: Duration::from_secs(30),
        max_ttl: Duration::from_secs(300),
        resolve_ttl: Duration::from_secs(60),
        fallback_ttl: Duration::from_secs(60),
        zero_ttl_policy: ZeroTtlPolicy::UseMaxTtl,
        max_canonical_entities: 32,
        max_secondary_keys: 24,
        max_entities_per_secondary_key: 4,
        max_ips_per_entity: 6,
    };
    let registry = Arc::new(WildcardDnsRegistry::new(cfg.clone()).unwrap());
    let initial_handles = Arc::new(
        registry
            .sync_patterns(["svc.local", "*.cdn.example", ".exact.example", "api.*.net"])
            .unwrap(),
    );

    let mut threads = Vec::new();

    // 2 authoritative DNS writers
    for tid in 0..2u8 {
        let reg = Arc::clone(&registry);
        threads.push(thread::spawn(move || {
            for i in 0..250u32 {
                let dom = format!("node-{}.cdn.example", (i + u32::from(tid) * 7) % 48);
                let ip = v4(tid + 1, (i % 40) as u8);
                let _ = reg.register_authoritative(&dom, &[ip], 60);
            }
        }));
    }

    // 2 DPI fallback + resolve writers
    for tid in 0..2u8 {
        let reg = Arc::clone(&registry);
        threads.push(thread::spawn(move || {
            for i in 0..250u32 {
                let dom = format!("api.r{}.net", (i + u32::from(tid) * 3) % 30);
                let ip = v4(tid + 10, (i % 40) as u8);
                let _ = reg.register_fallback(&dom, ip);
                let _ = reg.resolve_or_register(&dom);
            }
        }));
    }

    // 2 hot-path readers verifying fast-vs-fallback consistency
    for tid in 0..2u8 {
        let reg = Arc::clone(&registry);
        let handles = Arc::clone(&initial_handles);
        threads.push(thread::spawn(move || {
            for i in 0..300u32 {
                let ip = v4((i % 2) as u8 + 1, (i % 40) as u8);
                if let Some((snap, _)) = reg.lookup_ip(ip) {
                    let dry = DomainSnapshot::for_dry_run(snap.domain()).unwrap();
                    for h in handles.iter() {
                        assert_eq!(h.matches(&snap), h.matches(&dry));
                    }
                }
                let dom = format!("node-{}.cdn.example", (i + u32::from(tid)) % 48);
                if let Some(snap) = reg.lookup_domain(&dom) {
                    let dry = DomainSnapshot::for_dry_run(snap.domain()).unwrap();
                    for h in handles.iter() {
                        assert_eq!(h.matches(&snap), h.matches(&dry));
                    }
                }
            }
        }));
    }

    // 1 reloader + pruner
    {
        let reg = Arc::clone(&registry);
        threads.push(thread::spawn(move || {
            for round in 0..30u32 {
                if round % 3 == 0 {
                    let _ = reg.sync_patterns(["svc.local", "*.cdn.example", "api.*.net"]);
                } else if round % 3 == 1 {
                    let _ = reg.track_pattern(&format!("node-{}.cdn.example", round % 10));
                } else {
                    let _ = reg.prune_expired();
                }
            }
        }));
    }

    for handle in threads {
        handle.join().expect("worker thread must not panic");
    }

    let stats = registry.stats();
    assert!(stats.canonical_count <= cfg.max_canonical_entities);
    assert!(stats.auth_secondary_count <= cfg.max_secondary_keys);
    assert!(stats.fallback_secondary_count <= cfg.max_secondary_keys);
    assert!(stats.generation >= 1);
}

#[test]
fn large_indexed_pattern_set_and_fast_skip_equivalence() {
    let mut patterns = Vec::with_capacity(1_050);
    for i in 0..300 {
        patterns.push(format!("site-{i}.example.net"));
        patterns.push(format!(".exact-{i}.example.com"));
        patterns.push(format!("*.sub-{i}.example.org"));
    }
    for i in 0..50 {
        patterns.push(format!("pref-{i}.*"));
        patterns.push(format!("*suf-{i}.net"));
        patterns.push(format!("api.*.v?.glob-{i}.net"));
    }

    let cfg = RegistryConfig {
        max_canonical_entities: 128,
        max_secondary_keys: 128,
        ..RegistryConfig::default()
    };
    let registry = WildcardDnsRegistry::new(cfg).unwrap();
    let t0 = Instant::now();
    let handles = registry.sync_patterns(&patterns).unwrap();

    // Test 200 domains (mix of matches, multi-matches, and non-matches, triggering windowed eviction > 64).
    let sample_domains = [
        "site-42.example.net",
        "a.b.site-42.example.net",
        "exact-42.example.com",
        "sub.exact-42.example.com",
        "sub-42.example.org",
        "edge.sub-42.example.org",
        "pref-10.anything.invalid",
        "x-suf-10.net",
        "api.eu.v3.glob-10.net",
        "clean-host.unmatched.invalid",
    ];

    for (idx, dom) in sample_domains.iter().enumerate() {
        let snap = registry
            .register_authoritative_at(dom, &[v4(20, idx as u8)], 300, t0)
            .unwrap();
        let dry = DomainSnapshot::for_dry_run(dom).unwrap();

        let mut any_match = false;
        for h in &handles {
            let m_cached = h.matches(&snap);
            let m_dry = h.matches(&dry);
            assert_eq!(
                m_cached,
                m_dry,
                "mismatch for {} on {}",
                h.normalized_text(),
                dom
            );
            any_match |= m_cached;
        }
        assert_eq!(registry.is_definitely_unmatched(&snap), !any_match);
    }

    // Flood 200 more domains to exercise windowed canonical eviction (> 64) with zero cap breach.
    for i in 0..200u32 {
        let dom = format!("evict-{i}.clean.invalid");
        let ip = v4(30, (i % 200) as u8);
        registry
            .register_authoritative_at(&dom, &[ip], 300, t0 + Duration::from_millis(u64::from(i)))
            .unwrap();
        assert!(registry.stats().canonical_count <= 128);
        assert!(registry.stats().auth_secondary_count <= 128);
    }
}
