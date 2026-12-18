use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use nlink_tc::{HtbClassSpec, TcSocket};
use qos_pool::{PoolConfig, PoolError, Qos, QosPool, WanId};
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
