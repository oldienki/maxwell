use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use nlink_tc::{HtbClassSpec, HtbObservedClass, TcSocket};
use qos_pool::{
    DirChain, HierarchicalQos, PoolConfig, PoolError, Qos, QosPool, RateTier, ScopeId, WanId,
};
use tokio::time::{Instant, sleep};

struct DummyIface(&'static str);

impl DummyIface {
    fn create(name: &'static str) -> Self {
        Self::create_with_mtu(name, None)
    }

    fn create_with_mtu(name: &'static str, mtu: Option<u32>) -> Self {
        let _ = Command::new("ip").args(["link", "del", name]).status();

        let status = Command::new("ip")
            .args(["link", "add", name, "type", "dummy"])
            .status()
            .expect("iproute2 `ip` must be installed");
        assert!(status.success(), "failed to create dummy interface {name}");

        if let Some(mtu) = mtu {
            let mtu_str = mtu.to_string();
            let status = Command::new("ip")
                .args(["link", "set", "dev", name, "mtu", &mtu_str])
                .status()
                .unwrap();
            assert!(status.success(), "failed to set MTU {mtu} on {name}");
        }

        let status = Command::new("ip")
            .args(["link", "set", name, "up"])
            .status()
            .unwrap();
        assert!(status.success(), "failed to bring {name} up");

        Self(name)
    }
}

impl Drop for DummyIface {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", self.0]).status();
    }
}

async fn sorted_classes(sock: &TcSocket, ifindex: u32) -> Vec<u16> {
    let mut classes = sock.dump_htb_classes(ifindex).await.unwrap();
    classes.sort_unstable();
    classes
}

async fn sorted_observed(sock: &TcSocket, ifindex: u32) -> Vec<HtbObservedClass> {
    let mut classes = sock.dump_htb_classes_with_parent(ifindex).await.unwrap();
    classes.sort_by_key(|c| c.class_id);
    classes
}

async fn wait_until<F, Fut>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {desc}");
        sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn allocation_dedup_mtu_rate_change_reuse_and_gc() {
    let _lan = DummyIface::create("dummy-lan");
    let _wan0 = DummyIface::create_with_mtu("dummy-wan0", Some(1420));
    let _wan1 = DummyIface::create("dummy-wan1");

    let sock = TcSocket::connect().expect("TcSocket::connect");
    let lan_link = sock.get_link_by_name("dummy-lan").await.unwrap().unwrap();
    let wan0_link = sock.get_link_by_name("dummy-wan0").await.unwrap().unwrap();
    let wan1_link = sock.get_link_by_name("dummy-wan1").await.unwrap().unwrap();
    assert_eq!(wan0_link.mtu, 1420);

    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: vec![WanId::from("dummy-wan0")],
        min_class: 100,
        max_class: 110,
        gc_interval: Duration::from_millis(80),
        idle_grace: Duration::from_millis(250),
        reconcile_interval: Duration::from_secs(30),
        ..PoolConfig::default()
    };
    let pool = QosPool::start(cfg).await.expect("QosPool::start");

    assert!(sock.has_htb_root(lan_link.ifindex).await.unwrap());
    assert!(sock.has_htb_root(wan0_link.ifindex).await.unwrap());
    assert!(!sock.has_htb_root(wan1_link.ifindex).await.unwrap());

    // 1. Shared bucket allocation + deduplication
    let qos_10m = Qos {
        download_kbps: Some(10_000),
        upload_kbps: Some(2_000),
    };
    let tok_a = pool.allocate(qos_10m, None, None).await.unwrap();
    let tok_b = pool.allocate(qos_10m, None, None).await.unwrap();
    assert_eq!(tok_a.class_id(), 100);
    assert_eq!(tok_b.class_id(), 100);

    // 2. Per-client isolation gets a separate class ID
    let client: IpAddr = "10.0.0.42".parse().unwrap();
    let tok_client = pool.allocate(qos_10m, None, Some(client)).await.unwrap();
    assert_eq!(tok_client.class_id(), 101);

    // 3. Rate change reserves a fresh class ID without overwriting 100/101
    let qos_20m = Qos {
        download_kbps: Some(20_000),
        upload_kbps: Some(2_000),
    };
    let tok_20m = pool.allocate(qos_20m, None, None).await.unwrap();
    assert_eq!(tok_20m.class_id(), 102);

    assert_eq!(
        sorted_classes(&sock, lan_link.ifindex).await,
        vec![100, 101, 102]
    );
    assert_eq!(
        sorted_classes(&sock, wan0_link.ifindex).await,
        vec![100, 101, 102]
    );
    assert!(!sock.has_htb_root(wan1_link.ifindex).await.unwrap());

    // Verify HTB classes on dummy-wan0 exist in `tc class show` output
    let tc_out = Command::new("tc")
        .args(["class", "show", "dev", "dummy-wan0"])
        .output()
        .expect("iproute2 `tc` must be installed");
    assert!(tc_out.status.success());
    let tc_stdout = String::from_utf8_lossy(&tc_out.stdout);
    assert!(
        tc_stdout.contains("1:64"),
        "expected class 1:64 (100) in tc output: {tc_stdout}"
    );

    // 4. Short-pause reuse before idle_grace expires
    drop(tok_a);
    drop(tok_b);
    sleep(Duration::from_millis(40)).await;
    let tok_reused = pool.allocate(qos_10m, None, None).await.unwrap();
    assert_eq!(tok_reused.class_id(), 100);
    assert_eq!(pool.metrics().allocated_total, 3);

    // 5. Missing/down WAN during allocate is tolerated without failing LAN provisioning
    let missing_wan = [WanId::from("dummy-missing")];
    let tok_missing = pool
        .allocate(
            Qos {
                download_kbps: Some(5_000),
                upload_kbps: Some(1_000),
            },
            Some(&missing_wan),
            None,
        )
        .await
        .expect("missing WAN should not abort allocate");
    assert_eq!(tok_missing.class_id(), 103);
    assert!(sorted_classes(&sock, lan_link.ifindex).await.contains(&103));

    // 6. Dropping all tokens lets background GC batch-delete expired classes after idle_grace
    drop(tok_reused);
    drop(tok_client);
    drop(tok_20m);
    drop(tok_missing);

    wait_until(
        Duration::from_secs(3),
        "GC deletes all idle classes",
        || async {
            let m = pool.metrics();
            m.active_classes == 0
                && m.idle_classes == 0
                && sorted_classes(&sock, lan_link.ifindex).await.is_empty()
                && sorted_classes(&sock, wan0_link.ifindex).await.is_empty()
        },
    )
    .await;

    pool.shutdown().await;
    assert!(matches!(
        pool.allocate(qos_10m, None, None).await,
        Err(PoolError::Shutdown)
    ));
}

#[tokio::test]
async fn emergency_eviction_stale_wan_cleanup_and_exhausted() {
    let _lan = DummyIface::create("dummy-lan");
    let _wan0 = DummyIface::create("dummy-wan0");
    let _wan1 = DummyIface::create("dummy-wan1");

    let sock = TcSocket::connect().unwrap();
    let lan_idx = sock
        .get_link_by_name("dummy-lan")
        .await
        .unwrap()
        .unwrap()
        .ifindex;
    let wan0_idx = sock
        .get_link_by_name("dummy-wan0")
        .await
        .unwrap()
        .unwrap()
        .ifindex;
    let wan1_idx = sock
        .get_link_by_name("dummy-wan1")
        .await
        .unwrap()
        .unwrap()
        .ifindex;

    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: vec![WanId::from("dummy-wan0")],
        min_class: 100,
        max_class: 101,
        gc_interval: Duration::from_secs(60),
        idle_grace: Duration::from_secs(60),
        reconcile_interval: Duration::from_secs(60),
        ..PoolConfig::default()
    };
    let pool: QosPool = QosPool::start(cfg).await.unwrap();

    let wan0_only = [WanId::from("dummy-wan0")];
    let wan1_only = [WanId::from("dummy-wan1")];

    let tok1 = pool
        .allocate(
            Qos {
                download_kbps: None,
                upload_kbps: Some(5_000),
            },
            Some(&wan0_only),
            None,
        )
        .await
        .unwrap();
    let tok2 = pool
        .allocate(
            Qos {
                download_kbps: Some(10_000),
                upload_kbps: None,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok1.class_id(), 100);
    assert_eq!(tok2.class_id(), 101);

    // Exhausted when all slots have active tokens
    let err = pool
        .allocate(
            Qos {
                download_kbps: Some(15_000),
                upload_kbps: None,
            },
            None,
            None,
        )
        .await;
    assert!(matches!(err, Err(PoolError::Exhausted)));

    // Drop tok1 first so class 100 has the earliest idle_since
    drop(tok1);
    sleep(Duration::from_millis(15)).await;
    drop(tok2);

    // Allocate on wan1 only -> must evict class 100, delete stale 100 from wan0, and install on wan1
    let tok3 = pool
        .allocate(
            Qos {
                download_kbps: None,
                upload_kbps: Some(8_000),
            },
            Some(&wan1_only),
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok3.class_id(), 100);
    assert_eq!(pool.metrics().evictions, 1);

    assert!(sorted_classes(&sock, wan0_idx).await.is_empty());
    assert_eq!(sorted_classes(&sock, wan1_idx).await, vec![100]);
    assert_eq!(sorted_classes(&sock, lan_idx).await, vec![101]);

    drop(tok3);
    pool.shutdown().await;
}

#[tokio::test]
async fn default_wans_failover_preserves_static_and_explicit_classes() {
    let _lan = DummyIface::create("dummy-lan");
    let _wan0 = DummyIface::create("dummy-wan0");
    let _wan1 = DummyIface::create("dummy-wan1");

    let sock = TcSocket::connect().unwrap();
    let lan_idx = sock
        .get_link_by_name("dummy-lan")
        .await
        .unwrap()
        .unwrap()
        .ifindex;
    let wan0_idx = sock
        .get_link_by_name("dummy-wan0")
        .await
        .unwrap()
        .unwrap()
        .ifindex;
    let wan1_idx = sock
        .get_link_by_name("dummy-wan1")
        .await
        .unwrap()
        .unwrap()
        .ifindex;

    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: vec![WanId::from("dummy-wan0")],
        min_class: 100,
        max_class: 200,
        gc_interval: Duration::from_secs(60),
        idle_grace: Duration::from_secs(60),
        reconcile_interval: Duration::from_millis(120),
        ..PoolConfig::default()
    };
    let pool: QosPool = QosPool::start(cfg).await.unwrap();

    // Install external static HTB classes outside min_class..=max_class plus one in-range orphan
    for (idx, cid) in [
        (lan_idx, 50),
        (lan_idx, 150),
        (lan_idx, 20_000),
        (wan0_idx, 50),
        (wan0_idx, 20_000),
    ] {
        sock.upsert_htb_class(
            idx,
            HtbClassSpec {
                class_id: cid,
                parent_class_id: None,
                rate_kbps: 1_000,
                ceil_kbps: 1_000,
                burst_kb: None,
                mtu: 1500,
            },
        )
        .await
        .unwrap();
    }

    let tok_default = pool
        .allocate(
            Qos {
                download_kbps: Some(12_000),
                upload_kbps: Some(4_000),
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok_default.class_id(), 100);

    let wan0_explicit = [WanId::from("dummy-wan0")];
    let tok_explicit = pool
        .allocate(
            Qos {
                download_kbps: None,
                upload_kbps: Some(6_000),
            },
            Some(&wan0_explicit),
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok_explicit.class_id(), 101);

    // Fail over default WANs from dummy-wan0 to dummy-wan1
    pool.set_default_wans(vec![WanId::from("dummy-wan1")])
        .await
        .unwrap();

    // wan1 receives Default bucket 100; wan0 drops Default 100 while keeping Explicit 101 & static 50/20000
    assert_eq!(sorted_classes(&sock, wan1_idx).await, vec![100]);
    assert_eq!(sorted_classes(&sock, wan0_idx).await, vec![50, 101, 20_000]);

    // Periodic reconciliation cleans in-range orphan 150 on dummy-lan while preserving static 50 and 20000
    wait_until(
        Duration::from_secs(3),
        "reconcile deletes in-range orphan 150 but keeps static 50 and 20000",
        || async { sorted_classes(&sock, lan_idx).await == vec![50, 100, 20_000] },
    )
    .await;

    drop(tok_default);
    drop(tok_explicit);
    pool.shutdown().await;

    // Shutdown leaves kernel HTB qdiscs and classes intact
    assert!(sock.has_htb_root(lan_idx).await.unwrap());
    assert!(sock.has_htb_root(wan1_idx).await.unwrap());
    assert_eq!(sorted_classes(&sock, lan_idx).await, vec![50, 100, 20_000]);
    assert_eq!(sorted_classes(&sock, wan1_idx).await, vec![100]);
}

#[tokio::test]
async fn monitor_self_heals_qdisc_delete_and_link_flap() {
    let _lan = DummyIface::create("dummy-lan");
    let _wan0 = DummyIface::create("dummy-wan0");

    let sock = TcSocket::connect().unwrap();
    let lan_idx = sock
        .get_link_by_name("dummy-lan")
        .await
        .unwrap()
        .unwrap()
        .ifindex;
    let wan0_idx = sock
        .get_link_by_name("dummy-wan0")
        .await
        .unwrap()
        .unwrap()
        .ifindex;

    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: vec![WanId::from("dummy-wan0")],
        min_class: 100,
        max_class: 110,
        gc_interval: Duration::from_secs(60),
        idle_grace: Duration::from_secs(60),
        reconcile_interval: Duration::from_secs(60),
        ..PoolConfig::default()
    };
    let pool: QosPool = QosPool::start(cfg).await.unwrap();

    let tok = pool
        .allocate(
            Qos {
                download_kbps: Some(8_000),
                upload_kbps: Some(3_000),
            },
            None,
            None,
        )
        .await
        .unwrap();
    let cid = tok.class_id();
    assert_eq!(sorted_classes(&sock, lan_idx).await, vec![cid]);
    assert_eq!(sorted_classes(&sock, wan0_idx).await, vec![cid]);

    // 1. Simulate external root qdisc deletion on dummy-lan
    let st = Command::new("tc")
        .args(["qdisc", "del", "dev", "dummy-lan", "root"])
        .status()
        .unwrap();
    assert!(st.success());

    wait_until(
        Duration::from_secs(3),
        "worker restores htb 1: and class on dummy-lan after qdisc delete",
        || async {
            sock.has_htb_root(lan_idx).await.unwrap_or(false)
                && sorted_classes(&sock, lan_idx).await == vec![cid]
        },
    )
    .await;
    assert!(pool.metrics().reconcile_repairs >= 1);

    // 2. Simulate interface down -> qdisc cleared -> interface up flap on dummy-wan0
    let st = Command::new("ip")
        .args(["link", "set", "dummy-wan0", "down"])
        .status()
        .unwrap();
    assert!(st.success());
    let _ = Command::new("tc")
        .args(["qdisc", "del", "dev", "dummy-wan0", "root"])
        .status();
    let st = Command::new("ip")
        .args(["link", "set", "dummy-wan0", "up"])
        .status()
        .unwrap();
    assert!(st.success());

    wait_until(
        Duration::from_secs(3),
        "worker restores htb 1: and class on dummy-wan0 after link up flap",
        || async {
            sock.has_htb_root(wan0_idx).await.unwrap_or(false)
                && sorted_classes(&sock, wan0_idx).await == vec![cid]
        },
    )
    .await;

    drop(tok);
    pool.shutdown().await;
}

#[tokio::test]
async fn hierarchical_asymmetric_download_upload_single_class_id() {
    let _lan = DummyIface::create("dummy-lan");
    let _wan0 = DummyIface::create("dummy-wan0");

    let sock = TcSocket::connect().unwrap();
    let lan_idx = sock
        .get_link_by_name("dummy-lan")
        .await
        .unwrap()
        .unwrap()
        .ifindex;
    let wan0_idx = sock
        .get_link_by_name("dummy-wan0")
        .await
        .unwrap()
        .unwrap()
        .ifindex;

    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: vec![WanId::from("dummy-wan0")],
        min_class: 100,
        max_class: 120,
        gc_interval: Duration::from_secs(60),
        idle_grace: Duration::from_secs(60),
        reconcile_interval: Duration::from_secs(60),
        ..PoolConfig::default()
    };
    let pool: QosPool = QosPool::start(cfg).await.unwrap();

    let kid: IpAddr = "10.0.0.15".parse().unwrap();
    let lan_streaming = RateTier {
        scope: ScopeId(1),
        client: None,
        ceil_kbps: 30_000,
        burst_kb: None,
    };
    let kid_streaming_dl = RateTier {
        scope: ScopeId(2),
        client: Some(kid),
        ceil_kbps: 10_000,
        burst_kb: None,
    };
    let kid_streaming_ul = RateTier {
        scope: ScopeId(2),
        client: Some(kid),
        ceil_kbps: 2_000,
        burst_kb: None,
    };

    // Depth-2 on Download (LAN Streaming -> Kid Streaming), Depth-1 Flat on Upload (WAN)
    let tok_kid = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![lan_streaming.clone()],
                    leaf: Some(kid_streaming_dl),
                },
                upload: DirChain::Flat(kid_streaming_ul),
            },
            None,
        )
        .await
        .unwrap();

    // Depth-2 on Download (shared default sibling under LAN Streaming), Unlimited on Upload
    let tok_dad = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![lan_streaming],
                    leaf: None,
                },
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await
        .unwrap();

    assert_ne!(tok_kid.class_id(), tok_dad.class_id());

    let lan_obs = sorted_observed(&sock, lan_idx).await;
    let wan_obs = sorted_observed(&sock, wan0_idx).await;

    // On LAN: 100 is inner parent (parent=None); tok_kid (101) and tok_dad (102) are sibling leaves under 100
    assert_eq!(
        lan_obs,
        vec![
            HtbObservedClass {
                class_id: 100,
                parent_class_id: None,
            },
            HtbObservedClass {
                class_id: tok_kid.class_id(),
                parent_class_id: Some(100),
            },
            HtbObservedClass {
                class_id: tok_dad.class_id(),
                parent_class_id: Some(100),
            },
        ]
    );

    // On WAN: only tok_kid exists as a root-level flat leaf (parent=None); tok_dad is Unlimited
    assert_eq!(
        wan_obs,
        vec![HtbObservedClass {
            class_id: tok_kid.class_id(),
            parent_class_id: None,
        }]
    );

    // Verify `tc class show` reports parent 1:64 (100) for child leaf on dummy-lan
    let tc_out = Command::new("tc")
        .args(["class", "show", "dev", "dummy-lan"])
        .output()
        .expect("iproute2 `tc` must be installed");
    assert!(tc_out.status.success());
    let tc_stdout = String::from_utf8_lossy(&tc_out.stdout);
    assert!(
        tc_stdout.contains("parent 1:64"),
        "expected child leaf attached to parent 1:64 (100) in tc output: {tc_stdout}"
    );

    drop(tok_kid);
    drop(tok_dad);
    pool.shutdown().await;
}

#[tokio::test]
async fn hierarchical_shared_parent_arrival_order_and_gc() {
    let _lan = DummyIface::create("dummy-lan");
    let _wan0 = DummyIface::create("dummy-wan0");

    let sock = TcSocket::connect().unwrap();
    let lan_idx = sock
        .get_link_by_name("dummy-lan")
        .await
        .unwrap()
        .unwrap()
        .ifindex;

    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: vec![WanId::from("dummy-wan0")],
        min_class: 100,
        max_class: 120,
        gc_interval: Duration::from_millis(80),
        idle_grace: Duration::from_millis(200),
        reconcile_interval: Duration::from_secs(60),
        ..PoolConfig::default()
    };
    let pool: QosPool = QosPool::start(cfg).await.unwrap();

    let kid: IpAddr = "10.0.0.22".parse().unwrap();
    let shared_parent = RateTier {
        scope: ScopeId(10),
        client: None,
        ceil_kbps: 25_000,
        burst_kb: None,
    };

    // Reverse arrival order: default leaf (Dad) arrives first, then dedicated leaf (Kid)
    let tok_dad = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![shared_parent.clone()],
                    leaf: None,
                },
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await
        .unwrap();

    let tok_kid = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![shared_parent],
                    leaf: Some(RateTier {
                        scope: ScopeId(11),
                        client: Some(kid),
                        ceil_kbps: 8_000,
                        burst_kb: None,
                    }),
                },
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await
        .unwrap();

    let obs = sorted_observed(&sock, lan_idx).await;
    assert_eq!(obs.len(), 3);
    let parent_id = obs
        .iter()
        .find(|c| c.parent_class_id.is_none())
        .unwrap()
        .class_id;
    assert_eq!(
        obs.iter()
            .filter(|c| c.parent_class_id == Some(parent_id))
            .count(),
        2
    );

    // Drop Dad first; GC removes Dad's leaf while keeping parent + Kid alive (zero EBUSY)
    drop(tok_dad);
    wait_until(
        Duration::from_secs(3),
        "GC removes Dad's leaf while keeping shared parent and Kid's leaf",
        || async {
            let cur = sorted_observed(&sock, lan_idx).await;
            cur.len() == 2
                && cur.iter().any(|c| c.class_id == parent_id)
                && cur.iter().any(|c| {
                    c.class_id == tok_kid.class_id() && c.parent_class_id == Some(parent_id)
                })
        },
    )
    .await;

    // Drop Kid; GC removes Kid's leaf first, then the now-empty parent after its idle_grace
    drop(tok_kid);
    wait_until(
        Duration::from_secs(3),
        "GC removes remaining leaf then inner parent cleanly",
        || async {
            let m = pool.metrics();
            m.active_classes == 0
                && m.idle_classes == 0
                && sorted_observed(&sock, lan_idx).await.is_empty()
        },
    )
    .await;

    pool.shutdown().await;
}

#[tokio::test]
async fn hierarchical_eviction_reparent_and_role_switch() {
    let _lan = DummyIface::create("dummy-lan");

    let sock = TcSocket::connect().unwrap();
    let lan_idx = sock
        .get_link_by_name("dummy-lan")
        .await
        .unwrap()
        .unwrap()
        .ifindex;

    // Tight 2-slot pool: 100 and 101
    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: Vec::new(),
        min_class: 100,
        max_class: 101,
        gc_interval: Duration::from_secs(60),
        idle_grace: Duration::from_secs(60),
        reconcile_interval: Duration::from_secs(60),
        ..PoolConfig::default()
    };
    let pool: QosPool = QosPool::start(cfg).await.unwrap();

    // Fill both slots with 100 (inner parent) + 101 (child leaf under 100)
    let tok_hier = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![RateTier {
                        scope: ScopeId(1),
                        client: None,
                        ceil_kbps: 20_000,
                        burst_kb: None,
                    }],
                    leaf: None,
                },
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok_hier.class_id(), 101);
    assert_eq!(
        sorted_observed(&sock, lan_idx).await,
        vec![
            HtbObservedClass {
                class_id: 100,
                parent_class_id: None,
            },
            HtbObservedClass {
                class_id: 101,
                parent_class_id: Some(100),
            },
        ]
    );

    // Drop hierarchical leaf -> 101 is idle (100 still has child_slots == 1)
    drop(tok_hier);

    // Allocate a root-level Flat leaf: must evict 101 (formerly child of 100), delete it,
    // and recreate 101 directly under root 1: (parent=None) without kernel reparent error.
    let tok_flat = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Flat(RateTier {
                    scope: ScopeId(2),
                    client: None,
                    ceil_kbps: 5_000,
                    burst_kb: None,
                }),
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok_flat.class_id(), 101);

    // Now 100 has child_slots == 0 (idle inner). Allocate another Flat leaf: must evict 100
    // (formerly inner class) and recreate 100 as a root-level leaf with fq_codel.
    let tok_flat2 = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Flat(RateTier {
                    scope: ScopeId(3),
                    client: None,
                    ceil_kbps: 7_000,
                    burst_kb: None,
                }),
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok_flat2.class_id(), 100);
    assert_eq!(pool.metrics().evictions, 2);

    assert_eq!(
        sorted_observed(&sock, lan_idx).await,
        vec![
            HtbObservedClass {
                class_id: 100,
                parent_class_id: None,
            },
            HtbObservedClass {
                class_id: 101,
                parent_class_id: None,
            },
        ]
    );

    drop(tok_flat);
    drop(tok_flat2);
    pool.shutdown().await;
}

#[tokio::test]
async fn hierarchical_reconcile_repairs_parent_drift_and_preserves_static() {
    let _lan = DummyIface::create("dummy-lan");

    let sock = TcSocket::connect().unwrap();
    let lan_idx = sock
        .get_link_by_name("dummy-lan")
        .await
        .unwrap()
        .unwrap()
        .ifindex;

    let cfg = PoolConfig {
        lan_iface: "dummy-lan".into(),
        default_wans: Vec::new(),
        min_class: 100,
        max_class: 200,
        gc_interval: Duration::from_secs(60),
        idle_grace: Duration::from_secs(60),
        reconcile_interval: Duration::from_millis(120),
        ..PoolConfig::default()
    };
    let pool: QosPool = QosPool::start(cfg).await.unwrap();

    // Create external static classes outside 100..=200 + an in-range orphan subtree (150 -> 151)
    sock.upsert_htb_class(
        lan_idx,
        HtbClassSpec {
            class_id: 50,
            parent_class_id: None,
            rate_kbps: 1_000,
            ceil_kbps: 1_000,
            burst_kb: None,
            mtu: 1500,
        },
    )
    .await
    .unwrap();
    sock.upsert_htb_parent_class(
        lan_idx,
        HtbClassSpec {
            class_id: 150,
            parent_class_id: None,
            rate_kbps: 10_000,
            ceil_kbps: 10_000,
            burst_kb: None,
            mtu: 1500,
        },
    )
    .await
    .unwrap();
    sock.upsert_htb_class(
        lan_idx,
        HtbClassSpec {
            class_id: 151,
            parent_class_id: Some(150),
            rate_kbps: 100,
            ceil_kbps: 5_000,
            burst_kb: None,
            mtu: 1500,
        },
    )
    .await
    .unwrap();

    let tok = pool
        .allocate_hierarchical(
            HierarchicalQos {
                download: DirChain::Hierarchical {
                    parents: vec![RateTier {
                        scope: ScopeId(1),
                        client: None,
                        ceil_kbps: 30_000,
                        burst_kb: None,
                    }],
                    leaf: None,
                },
                upload: DirChain::Unlimited,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(tok.class_id(), 101);

    // Periodic reconciliation deletes orphan subtree (151 then 150) while keeping 50, 100 -> 101
    wait_until(
        Duration::from_secs(3),
        "reconcile deletes orphan subtree 150/151 and keeps static 50 and managed 100->101",
        || async {
            sorted_observed(&sock, lan_idx).await
                == vec![
                    HtbObservedClass {
                        class_id: 50,
                        parent_class_id: None,
                    },
                    HtbObservedClass {
                        class_id: 100,
                        parent_class_id: None,
                    },
                    HtbObservedClass {
                        class_id: 101,
                        parent_class_id: Some(100),
                    },
                ]
        },
    )
    .await;

    // External qdisc deletion wipes everything; worker must restore 100 (inner) -> 101 (leaf)
    let st = Command::new("tc")
        .args(["qdisc", "del", "dev", "dummy-lan", "root"])
        .status()
        .unwrap();
    assert!(st.success());

    wait_until(
        Duration::from_secs(3),
        "worker restores full HTB hierarchy 100->101 after qdisc delete",
        || async {
            sock.has_htb_root(lan_idx).await.unwrap_or(false)
                && sorted_observed(&sock, lan_idx).await
                    == vec![
                        HtbObservedClass {
                            class_id: 100,
                            parent_class_id: None,
                        },
                        HtbObservedClass {
                            class_id: 101,
                            parent_class_id: Some(100),
                        },
                    ]
        },
    )
    .await;

    drop(tok);
    pool.shutdown().await;
}
