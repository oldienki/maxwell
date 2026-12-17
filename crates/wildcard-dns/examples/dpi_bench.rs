//! Standalone zero-dependency DPI benchmark for `wildcard-dns`.
//!
//! Runs on both dev hosts (`x86_64`) and OpenWrt routers (`aarch64-unknown-linux-musl`).
//!
//! Usage:
//!   cargo run --release -p wildcard-dns --example dpi_bench -- [--profile home|soho|adblock|cap|all] [--threads N] [--iters N]

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use wildcard_dns::{DomainSnapshot, PatternHandle, RegistryConfig, WildcardDnsRegistry};

#[derive(Debug, Clone, Copy)]
struct Profile {
    name: &'static str,
    patterns: usize,
    domains: usize,
    auth_ips: usize,
    fallback_ips: usize,
    rules_per_flow: usize,
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "home",
        patterns: 200,
        domains: 1_500,
        auth_ips: 2_500,
        fallback_ips: 1_000,
        rules_per_flow: 50,
    },
    Profile {
        name: "soho",
        patterns: 1_000,
        domains: 6_000,
        auth_ips: 10_000,
        fallback_ips: 4_000,
        rules_per_flow: 100,
    },
    Profile {
        name: "adblock",
        patterns: 10_000,
        domains: 5_000,
        auth_ips: 8_000,
        fallback_ips: 2_000,
        rules_per_flow: 100,
    },
    Profile {
        name: "cap",
        patterns: 1_000,
        domains: 16_384,
        auth_ips: 32_768,
        fallback_ips: 16_384,
        rules_per_flow: 100,
    },
];

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[inline]
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct MemSample {
    rss_kib: u64,
    hwm_kib: u64,
}

fn read_proc_mem() -> Option<MemSample> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let mut sample = MemSample::default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            sample.rss_kib = parse_kib(rest);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            sample.hwm_kib = parse_kib(rest);
        }
    }
    Some(sample)
}

fn parse_kib(s: &str) -> u64 {
    s.split_whitespace()
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

fn format_mib(kib: u64) -> String {
    format!("{:.2} MiB ({kib} KiB)", kib as f64 / 1024.0)
}

fn ipv4_from_idx(idx: usize, net_a: u8) -> IpAddr {
    let b = ((idx >> 16) & 0xff) as u8;
    let c = ((idx >> 8) & 0xff) as u8;
    let d = (idx & 0xff) as u8;
    IpAddr::V4(Ipv4Addr::new(net_a, b, c, d))
}

fn ipv6_from_idx(idx: usize) -> IpAddr {
    let hi = ((idx >> 16) & 0xffff) as u16;
    let lo = (idx & 0xffff) as u16;
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, hi, lo))
}

/// Generates realistic firewall patterns:
/// 65% Site (`domain.tld`), 25% Subdomain (`*.domain.tld`), 5% Exact (`.domain.tld`),
/// 5% Prefix / Suffix / Glob.
fn generate_patterns(count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let m = i % 20;
        let pat = if m < 13 {
            format!("svc-{i}.example.net")
        } else if m < 18 {
            format!("*.cdn-{i}.example.org")
        } else if m == 18 {
            format!(".apex-{i}.example.com")
        } else {
            match (i / 20) % 3 {
                0 => format!("edge-{i}.*"),
                1 => format!("*track-{i}.net"),
                _ => format!("api.*.v?.zone-{i}.net"),
            }
        };
        out.push(pat);
    }
    out
}

/// Generates realistic FQDNs where ~15% match the generated rules and ~85% do not.
fn generate_domains(count: usize, pattern_count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let dom = if pattern_count > 0 && i % 7 == 0 {
            let p = (i / 7) % pattern_count;
            let m = p % 20;
            if m < 13 {
                format!("edge-{i}.svc-{p}.example.net")
            } else if m < 18 {
                format!("r{i}.cdn-{p}.example.org")
            } else if m == 18 {
                format!("apex-{p}.example.com")
            } else {
                format!("api.eu.v1.zone-{p}.net")
            }
        } else {
            format!("host-{i}.app-{}.normal.invalid", i % 97)
        };
        out.push(dom);
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct LatencyStats {
    mean_ns: f64,
    p50_ns: f64,
    p95_ns: f64,
    p99_ns: f64,
}

fn measure_batched<F>(samples: usize, batch_size: usize, mut f: F) -> LatencyStats
where
    F: FnMut(usize),
{
    let mut per_op_ns = Vec::with_capacity(samples);
    let mut counter = 0usize;
    // Warmup
    for _ in 0..batch_size.min(500) {
        f(counter);
        counter = counter.wrapping_add(1);
    }

    for _ in 0..samples {
        let start = Instant::now();
        for _ in 0..batch_size {
            f(counter);
            counter = counter.wrapping_add(1);
        }
        let elapsed = start.elapsed().as_nanos() as f64;
        per_op_ns.push(elapsed / batch_size as f64);
    }

    per_op_ns.sort_by(f64::total_cmp);
    let mean_ns = per_op_ns.iter().sum::<f64>() / per_op_ns.len() as f64;
    let p50_ns = per_op_ns[per_op_ns.len() / 2];
    let p95_ns = per_op_ns[(per_op_ns.len() * 95) / 100];
    let p99_ns = per_op_ns[(per_op_ns.len() * 99) / 100];
    LatencyStats {
        mean_ns,
        p50_ns,
        p95_ns,
        p99_ns,
    }
}

fn print_stat(label: &str, stats: LatencyStats) {
    let ops_sec = if stats.mean_ns > 0.0 {
        1e9 / stats.mean_ns
    } else {
        0.0
    };
    println!(
        "  {label:<40} mean={:>8.1} ns  p50={:>8.1} ns  p95={:>8.1} ns  p99={:>8.1} ns  ({:>9.0} ops/s)",
        stats.mean_ns, stats.p50_ns, stats.p95_ns, stats.p99_ns, ops_sec
    );
}

fn run_profile(profile: Profile, threads: usize, iters: usize) {
    println!();
    println!(
        "======================================================================================"
    );
    println!(
        "Profile: {:<8} | patterns={} domains={} auth_ips={} fallback_ips={} rules/flow={}",
        profile.name,
        profile.patterns,
        profile.domains,
        profile.auth_ips,
        profile.fallback_ips,
        profile.rules_per_flow
    );
    println!(
        "======================================================================================"
    );

    let mem_start = read_proc_mem();

    let cfg = RegistryConfig {
        max_canonical_entities: profile.domains.max(16_384),
        max_secondary_keys: profile.auth_ips.max(profile.fallback_ips).max(32_768),
        ..RegistryConfig::default()
    };
    let registry = Arc::new(WildcardDnsRegistry::new(cfg).expect("valid config"));

    let pattern_strings = generate_patterns(profile.patterns);
    let t_sync0 = Instant::now();
    let handles: Vec<PatternHandle> = registry
        .sync_patterns(&pattern_strings)
        .expect("patterns valid");
    let initial_sync_ms = t_sync0.elapsed().as_secs_f64() * 1e3;
    let mem_patterns = read_proc_mem();

    let domains = generate_domains(profile.domains, profile.patterns);
    let base_now = Instant::now();

    // Populate authoritative domains + IPs.
    let t_pop = Instant::now();
    for (i, dom) in domains.iter().enumerate() {
        let ip1 = ipv4_from_idx(i % profile.auth_ips, 10);
        let ip2 = ipv4_from_idx((i + profile.domains) % profile.auth_ips, 10);
        registry
            .register_authoritative_at(dom, &[ip1, ip2], 600, base_now)
            .expect("valid domain");
    }

    // Build one saturated 8-domain CDN IP bucket for worst-case bucket lookup measurement.
    let cdn_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
    for (k, dom) in domains.iter().take(8).enumerate() {
        registry
            .register_authoritative_at(
                dom,
                &[cdn_ip],
                600,
                base_now + Duration::from_millis(k as u64),
            )
            .expect("valid domain");
    }

    // Populate fallback IPs.
    for i in 0..profile.fallback_ips {
        let dom = &domains[i % domains.len()];
        let ip = ipv4_from_idx(i, 100);
        registry
            .register_fallback_at(dom, ip, base_now)
            .expect("valid fallback");
    }
    let populate_ms = t_pop.elapsed().as_secs_f64() * 1e3;
    let mem_populated = read_proc_mem();

    let reg_stats = registry.stats();
    println!(
        "Setup: initial sync_patterns={initial_sync_ms:.2} ms | populate={populate_ms:.2} ms | stats={reg_stats:?}"
    );
    if let (Some(m0), Some(mp), Some(md)) = (mem_start, mem_patterns, mem_populated) {
        println!(
            "Memory (/proc/self/status): start={} | +patterns={} (delta {:+} KiB) | +entities={} (delta {:+} KiB) | peak={}",
            format_mib(m0.rss_kib),
            format_mib(mp.rss_kib),
            mp.rss_kib as i64 - m0.rss_kib as i64,
            format_mib(md.rss_kib),
            md.rss_kib as i64 - m0.rss_kib as i64,
            format_mib(md.hwm_kib)
        );
    }

    // Prepare sample snapshots and handles for microbenchmarks.
    let matched_snap = registry
        .lookup_domain_at(&domains[0], base_now)
        .expect("domain 0 exists");
    let unmatched_snap = registry
        .lookup_domain_at(&domains[1], base_now)
        .expect("domain 1 exists");
    let dry_snap = DomainSnapshot::for_dry_run(&domains[0]).expect("valid dry run");
    let hit_handle = handles
        .iter()
        .find(|h| h.matches(&matched_snap))
        .cloned()
        .unwrap_or_else(|| handles[0].clone());
    let miss_handle = handles
        .iter()
        .find(|h| !h.matches(&unmatched_snap))
        .cloned()
        .unwrap_or_else(|| handles[0].clone());
    let glob_handle = handles
        .iter()
        .find(|h| h.normalized_text().contains('*') && h.normalized_text().contains('?'))
        .cloned()
        .unwrap_or_else(|| handles[0].clone());

    let rule_slice: Vec<PatternHandle> = handles
        .iter()
        .take(profile.rules_per_flow.min(handles.len()))
        .cloned()
        .collect();

    let batch_fast = (iters / 200).clamp(100, 2_000);
    let batch_med = (iters / 500).clamp(20, 500);
    let samples = 200;

    println!("\nMicrobenchmarks (single-threaded):");
    print_stat(
        "PatternHandle::matches (fast hit)",
        measure_batched(samples, batch_fast, |_| {
            black_box(hit_handle.matches(black_box(&matched_snap)));
        }),
    );
    print_stat(
        "PatternHandle::matches (fast miss)",
        measure_batched(samples, batch_fast, |_| {
            black_box(miss_handle.matches(black_box(&unmatched_snap)));
        }),
    );
    print_stat(
        "PatternHandle::matches (dry-run glob)",
        measure_batched(samples, batch_med, |_| {
            black_box(glob_handle.matches(black_box(&dry_snap)));
        }),
    );
    print_stat(
        &format!("Rule loop ({} rules, matched)", rule_slice.len()),
        measure_batched(samples, batch_med / 2, |_| {
            let mut hits = 0u32;
            for h in &rule_slice {
                if h.matches(black_box(&matched_snap)) {
                    hits += 1;
                }
            }
            black_box(hits);
        }),
    );

    let auth_ip_1 = ipv4_from_idx(0, 10);
    let fb_ip_1 = ipv4_from_idx(0, 100);
    let miss_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 255, 254));
    let upper_domain = format!("{}.", domains[0].to_ascii_uppercase());

    print_stat(
        "lookup_ip (auth hit, 1-2 doms)",
        measure_batched(samples, batch_med, |i| {
            let ip = ipv4_from_idx(i % profile.auth_ips, 10);
            black_box(registry.lookup_ip_at(black_box(ip), base_now));
        }),
    );
    print_stat(
        "lookup_ip (auth hit, 8-dom CDN bucket)",
        measure_batched(samples, batch_med, |_| {
            black_box(registry.lookup_ip_at(black_box(cdn_ip), base_now));
        }),
    );
    print_stat(
        "lookup_ip (fallback hit)",
        measure_batched(samples, batch_med, |i| {
            let ip = ipv4_from_idx(i % profile.fallback_ips, 100);
            black_box(registry.lookup_ip_at(black_box(ip), base_now));
        }),
    );
    print_stat(
        "lookup_ip (miss)",
        measure_batched(samples, batch_med, |_| {
            black_box(registry.lookup_ip_at(black_box(miss_ip), base_now));
        }),
    );
    print_stat(
        "lookup_domain (borrowed lowercase)",
        measure_batched(samples, batch_med, |i| {
            let d = &domains[i % domains.len()];
            black_box(registry.lookup_domain_at(black_box(d), base_now));
        }),
    );
    print_stat(
        "lookup_domain (UPPERCASE + trailing .)",
        measure_batched(samples, batch_med, |_| {
            black_box(registry.lookup_domain_at(black_box(&upper_domain), base_now));
        }),
    );

    let t_throttle = base_now + Duration::from_secs(10);
    print_stat(
        "register_fallback (Half-TTL throttled)",
        measure_batched(samples, batch_med, |_| {
            let _ = black_box(registry.register_fallback_at(&domains[0], fb_ip_1, t_throttle));
        }),
    );

    let mut fb_write_tick = 0u64;
    print_stat(
        "register_fallback (actual write)",
        measure_batched(100, 10, |i| {
            fb_write_tick += 80;
            let now = base_now + Duration::from_secs(fb_write_tick);
            let _ =
                black_box(registry.register_fallback_at(&domains[i % domains.len()], fb_ip_1, now));
        }),
    );

    print_stat(
        "register_authoritative (throttled)",
        measure_batched(samples, batch_med, |_| {
            let _ = black_box(registry.register_authoritative_at(
                &domains[0],
                &[auth_ip_1],
                600,
                t_throttle,
            ));
        }),
    );

    print_stat(
        "register_authoritative (live renewal)",
        measure_batched(100, 20, |i| {
            let dom = &domains[i % domains.len()];
            let _ = black_box(registry.register_authoritative_at(dom, &[auth_ip_1], 600, base_now));
        }),
    );

    let mut new_dom_seq = 0usize;
    let new_domains: Vec<String> = (0..1_200)
        .map(|k| format!("fresh-{k}.probe.invalid"))
        .collect();
    print_stat(
        "register_authoritative (brand-new dom)",
        measure_batched(100, 5, |_| {
            let dom = &new_domains[new_dom_seq % new_domains.len()];
            let ip = ipv6_from_idx(new_dom_seq);
            new_dom_seq += 1;
            let _ = black_box(registry.register_authoritative_at(dom, &[ip], 600, base_now));
        }),
    );

    // Hot reload benchmark (3 runs to report median/mean).
    let mut reload_ms = Vec::with_capacity(3);
    for _ in 0..3 {
        let s = Instant::now();
        let _ = black_box(
            registry
                .sync_patterns(&pattern_strings)
                .expect("reload valid"),
        );
        reload_ms.push(s.elapsed().as_secs_f64() * 1e3);
    }
    reload_ms.sort_by(f64::total_cmp);
    println!(
        "  {:<40} median={:>7.2} ms  min={:>7.2} ms  max={:>7.2} ms  (N={} x P={})",
        "sync_patterns (CoW hot reload)",
        reload_ms[1],
        reload_ms[0],
        reload_ms[2],
        registry.stats().canonical_count,
        profile.patterns
    );

    // Realistic mixed DPI simulation (1 thread, and N threads if threads > 1).
    println!(
        "\nMixed DPI workload (65% lookup_ip+rules, 20% lookup_domain+rules, 10% fallback, 5% auth DNS):"
    );
    run_mixed_sim(&registry, &domains, &rule_slice, profile, 1, iters, false);
    if threads > 1 {
        run_mixed_sim(
            &registry,
            &domains,
            &rule_slice,
            profile,
            threads,
            iters,
            false,
        );
    }
    println!("Mixed DPI workload with fast-skip (`is_definitely_unmatched`):");
    run_mixed_sim(&registry, &domains, &rule_slice, profile, 1, iters, true);
    if threads > 1 {
        run_mixed_sim(
            &registry,
            &domains,
            &rule_slice,
            profile,
            threads,
            iters,
            true,
        );
    }
}

fn run_mixed_sim(
    registry: &Arc<WildcardDnsRegistry>,
    domains: &[String],
    rules: &[PatternHandle],
    profile: Profile,
    thread_count: usize,
    total_events: usize,
    use_fast_skip: bool,
) {
    let per_thread = (total_events / thread_count).max(1_000);
    let domains = Arc::new(domains.to_vec());
    let rules = Arc::new(rules.to_vec());
    let barrier = Arc::new(Barrier::new(thread_count));

    let mut handles = Vec::with_capacity(thread_count);
    let start_wall = Instant::now();

    for tid in 0..thread_count {
        let reg = Arc::clone(registry);
        let doms = Arc::clone(&domains);
        let rls = Arc::clone(&rules);
        let bar = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15 ^ (tid as u64 + 1));
            let mut matched_count = 0u64;
            bar.wait();
            let t0 = Instant::now();
            for step in 0..per_thread {
                let roll = rng.next_usize(100);
                if roll < 65 {
                    let ip = if roll < 50 {
                        ipv4_from_idx(rng.next_usize(profile.auth_ips), 10)
                    } else {
                        ipv4_from_idx(rng.next_usize(profile.fallback_ips), 100)
                    };
                    if let Some((snap, _)) = reg.lookup_ip(ip)
                        && !(use_fast_skip && reg.is_definitely_unmatched(&snap))
                    {
                        for h in rls.iter() {
                            if h.matches(&snap) {
                                matched_count += 1;
                            }
                        }
                    }
                } else if roll < 85 {
                    let dom = &doms[rng.next_usize(doms.len())];
                    if let Some(snap) = reg.resolve_or_register(dom)
                        && !(use_fast_skip && reg.is_definitely_unmatched(&snap))
                    {
                        for h in rls.iter() {
                            if h.matches(&snap) {
                                matched_count += 1;
                            }
                        }
                    }
                } else if roll < 95 {
                    let idx = rng.next_usize(profile.fallback_ips);
                    let dom = &doms[idx % doms.len()];
                    let ip = ipv4_from_idx(idx, 100);
                    let _ = reg.register_fallback(dom, ip);
                } else {
                    let idx = rng.next_usize(doms.len());
                    let ip = ipv4_from_idx((idx + step) % profile.auth_ips, 10);
                    let _ = reg.register_authoritative(&doms[idx], &[ip], 600);
                }
            }
            let elapsed = t0.elapsed();
            black_box(matched_count);
            elapsed
        }));
    }

    let mut sum_thread_ns = 0.0f64;
    for h in handles {
        sum_thread_ns += h.join().expect("worker panicked").as_nanos() as f64;
    }
    let wall_sec = start_wall.elapsed().as_secs_f64();
    let executed = per_thread * thread_count;
    let throughput = executed as f64 / wall_sec;
    let cpu_ns_per_event = sum_thread_ns / executed as f64;

    let cpu_pct_200 = (200.0 * cpu_ns_per_event / 1e9) * 100.0;
    let cpu_pct_5k = (5_000.0 * cpu_ns_per_event / 1e9) * 100.0;
    let cpu_pct_20k = (20_000.0 * cpu_ns_per_event / 1e9) * 100.0;

    println!(
        "  threads={thread_count:<2} | throughput={throughput:>10.0} ev/s | cpu/ev={cpu_ns_per_event:>7.0} ns | 1-core CPU: @200/s={cpu_pct_200:.3}%  @5k/s={cpu_pct_5k:.2}%  @20k/s={cpu_pct_20k:.2}%"
    );
}

fn parse_args() -> (String, usize, usize) {
    let mut profile = String::from("home");
    let mut threads = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(4);
    let mut iters = 100_000usize;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--profile" => {
                if let Some(v) = args.next() {
                    profile = v;
                }
            }
            "--threads" => {
                if let Some(v) = args.next()
                    && let Ok(n) = v.parse::<usize>()
                {
                    threads = n.max(1);
                }
            }
            "--iters" => {
                if let Some(v) = args.next()
                    && let Ok(n) = v.parse::<usize>()
                {
                    iters = n.max(1_000);
                }
            }
            "-h" | "--help" => {
                println!(
                    "Usage: dpi_bench [--profile home|soho|adblock|cap|all] [--threads N] [--iters N]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    (profile, threads, iters)
}

fn main() {
    let (profile_name, threads, iters) = parse_args();
    let cores = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    println!(
        "wildcard-dns DPI benchmark | arch={} os={} logical_cores={} bench_threads={} iters={}",
        env::consts::ARCH,
        env::consts::OS,
        cores,
        threads,
        iters
    );

    if profile_name == "all" {
        for &p in PROFILES {
            run_profile(p, threads, iters);
        }
    } else if let Some(&p) = PROFILES.iter().find(|p| p.name == profile_name) {
        run_profile(p, threads, iters);
    } else {
        eprintln!("Unknown profile '{profile_name}'. Choose one of: home, soho, adblock, cap, all");
        std::process::exit(2);
    }
}
