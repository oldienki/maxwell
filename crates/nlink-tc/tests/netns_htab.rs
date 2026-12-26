use nlink_tc::{HtbClassSpec, HtbObservedClass, TcEvent, TcMonitor, TcSocket};
use std::process::Command;
use std::time::Duration;
use tokio::time::timeout;

struct DummyIface(&'static str);

impl DummyIface {
    fn create(name: &'static str) -> Self {
        let _ = Command::new("ip").args(["link", "del", name]).status();
        let status = Command::new("ip")
            .args(["link", "add", name, "type", "dummy"])
            .status()
            .expect("iproute2 `ip` must be installed");
        assert!(status.success(), "failed to create dummy interface {name}");

        let status = Command::new("ip")
            .args(["link", "set", name, "up"])
            .status()
            .unwrap();
        assert!(status.success());
        Self(name)
    }
}

impl Drop for DummyIface {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", self.0]).status();
    }
}

#[tokio::test]
async fn htb_lifecycle_root_classes_and_dump() {
    let iface = "dummy-tc0";
    let _dummy = DummyIface::create(iface);

    let sock = TcSocket::connect().expect("TcSocket::connect");
    let link = sock
        .get_link_by_name(iface)
        .await
        .unwrap()
        .expect("dummy-tc0 should exist");
    assert!(link.is_up);
    assert_eq!(link.mtu, 1500);

    let st = Command::new("ip")
        .args(["link", "set", "dev", iface, "mtu", "1420"])
        .status()
        .unwrap();
    assert!(st.success());
    let updated_link = sock
        .get_link_by_name(iface)
        .await
        .unwrap()
        .expect("dummy-tc0 should exist");
    assert_eq!(updated_link.mtu, 1420);

    // 1. Install root HTB 1: default ffff (idempotent)
    assert!(!sock.has_htb_root(link.ifindex).await.unwrap());
    sock.ensure_htb_root(link.ifindex, 0xFFFF).await.unwrap();
    sock.ensure_htb_root(link.ifindex, 0xFFFF).await.unwrap();
    assert!(sock.has_htb_root(link.ifindex).await.unwrap());

    // 2. Create several rate classes (including > 34 Gbps using RATE64 and class_id > 16383)
    sock.upsert_htb_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 10,
            rate_kbps: 5_000,
            ceil_kbps: 10_000,
            parent_class_id: None,
            burst_kb: None,
            mtu: updated_link.mtu,
        },
    )
    .await
    .unwrap();

    sock.upsert_htb_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 42,
            rate_kbps: 40_000_000, // 40 Gbps -> enables TCA_HTB_RATE64 / CEIL64
            ceil_kbps: 40_000_000,
            parent_class_id: None,
            burst_kb: None,
            mtu: updated_link.mtu,
        },
    )
    .await
    .unwrap();

    sock.upsert_htb_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 20_000,
            rate_kbps: 25_000,
            ceil_kbps: 25_000,
            parent_class_id: None,
            burst_kb: None,
            mtu: updated_link.mtu,
        },
    )
    .await
    .unwrap();

    // 3. Verify kernel class dump
    let mut classes = sock.dump_htb_classes(link.ifindex).await.unwrap();
    classes.sort_unstable();
    assert_eq!(classes, vec![10, 42, 20_000]);

    // 4. Update rate in-place (replace)
    sock.upsert_htb_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 10,
            rate_kbps: 15_000,
            ceil_kbps: 20_000,
            parent_class_id: None,
            burst_kb: None,
            mtu: updated_link.mtu,
        },
    )
    .await
    .unwrap();

    // 5. Batch delete and verify no classes remain
    sock.delete_htb_classes_batch(link.ifindex, &[10, 42, 20_000])
        .await
        .unwrap();
    assert!(
        sock.dump_htb_classes(link.ifindex)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn monitor_detects_link_flap_and_qdisc_reset() {
    let iface = "dummy-mon0";
    let _dummy = DummyIface::create(iface);

    let sock = TcSocket::connect().unwrap();
    let link = sock.get_link_by_name(iface).await.unwrap().unwrap();
    sock.ensure_htb_root(link.ifindex, 0xFFFF).await.unwrap();

    let mut monitor = TcMonitor::connect().unwrap();

    // Simulate external qdisc reset (`tc qdisc del dev dummy-mon0 root`)
    let st = Command::new("tc")
        .args(["qdisc", "del", "dev", iface, "root"])
        .status()
        .unwrap();
    assert!(st.success());

    let mut saw_qdisc_del = false;
    for _ in 0..32 {
        if let Ok(Ok(TcEvent::QdiscDeleted { ifindex, handle })) =
            timeout(Duration::from_millis(500), monitor.next_event()).await
        {
            if ifindex == link.ifindex && handle == 0x0001_0000 {
                saw_qdisc_del = true;
                break;
            }
        } else {
            break;
        }
    }
    assert!(saw_qdisc_del, "TcMonitor must report RTM_DELQDISC for 1:");

    // Simulate interface down -> up flap
    let st = Command::new("ip")
        .args(["link", "set", iface, "down"])
        .status()
        .unwrap();
    assert!(st.success());
    let st = Command::new("ip")
        .args(["link", "set", iface, "up"])
        .status()
        .unwrap();
    assert!(st.success());

    let mut saw_up = false;
    for _ in 0..32 {
        if let Ok(Ok(TcEvent::LinkUpdated(info))) =
            timeout(Duration::from_millis(500), monitor.next_event()).await
        {
            if info.ifindex == link.ifindex && info.is_up {
                saw_up = true;
                break;
            }
        } else {
            break;
        }
    }
    assert!(saw_up, "TcMonitor must report LinkUpdated(is_up=true)");
}

#[tokio::test]
async fn htb_parent_cap_child_leaves_and_ordered_deletion() {
    let iface = "dummy-hier0";
    let _dummy = DummyIface::create(iface);

    let sock = TcSocket::connect().expect("TcSocket::connect");
    let link = sock.get_link_by_name(iface).await.unwrap().unwrap();
    sock.ensure_htb_root(link.ifindex, 0xFFFF).await.unwrap();

    // 1. Create inner parent cap 1:ff00 without fq_codel
    sock.upsert_htb_parent_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 0xFF00,
            parent_class_id: None,
            rate_kbps: 50_000,
            ceil_kbps: 50_000,
            burst_kb: Some(64),
            mtu: link.mtu,
        },
    )
    .await
    .unwrap();

    // 2. Attach policy leaf 1:10 and default leaf 1:ffff under parent 1:ff00
    sock.upsert_htb_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 10,
            parent_class_id: Some(0xFF00),
            rate_kbps: 5_000,
            ceil_kbps: 10_000,
            burst_kb: Some(32),
            mtu: link.mtu,
        },
    )
    .await
    .unwrap();
    sock.upsert_htb_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 0xFFFF,
            parent_class_id: Some(0xFF00),
            rate_kbps: 50_000,
            ceil_kbps: 50_000,
            burst_kb: None,
            mtu: link.mtu,
        },
    )
    .await
    .unwrap();

    let mut observed = sock
        .dump_htb_classes_with_parent(link.ifindex)
        .await
        .unwrap();
    observed.sort_by_key(|c| c.class_id);
    assert_eq!(
        observed,
        vec![
            HtbObservedClass {
                class_id: 10,
                parent_class_id: Some(0xFF00),
            },
            HtbObservedClass {
                class_id: 0xFF00,
                parent_class_id: None,
            },
            HtbObservedClass {
                class_id: 0xFFFF,
                parent_class_id: Some(0xFF00),
            },
        ]
    );

    // Negative check: deleting parent while children exist must return EBUSY error
    assert!(sock.delete_htb_class(link.ifindex, 0xFF00).await.is_err());

    // Batch deleting child leaves first and parent second succeeds
    sock.delete_htb_classes_batch(link.ifindex, &[10, 0xFFFF])
        .await
        .unwrap();
    sock.delete_htb_classes_batch(link.ifindex, &[0xFF00])
        .await
        .unwrap();

    assert!(
        sock.dump_htb_classes_with_parent(link.ifindex)
            .await
            .unwrap()
            .is_empty()
    );
}

fn small_class(class_id: u16) -> HtbClassSpec {
    HtbClassSpec {
        class_id,
        parent_class_id: None,
        rate_kbps: 1_000,
        ceil_kbps: 2_000,
        burst_kb: None,
        mtu: 1500,
    }
}

async fn classes_on_dummy(sock: &TcSocket, iface: &str, ids: &[u16]) -> u32 {
    let ifindex = sock
        .get_link_by_name(iface)
        .await
        .unwrap()
        .expect("dummy interface should exist")
        .ifindex;
    sock.ensure_htb_root(ifindex, 0xFFFF).await.unwrap();
    for &id in ids {
        sock.upsert_htb_class(ifindex, small_class(id))
            .await
            .unwrap();
    }
    ifindex
}

#[tokio::test]
async fn htb_delete_batch_larger_than_receive_buffer() {
    let iface = "dummy-bulk0";
    let _dummy = DummyIface::create(iface);
    let sock = TcSocket::connect().expect("TcSocket::connect");
    let ids: Vec<u16> = (1..=1000).collect();
    let ifindex = classes_on_dummy(&sock, iface, &ids).await;

    // An empty batch sends nothing.
    sock.delete_htb_classes_batch(ifindex, &[]).await.unwrap();
    assert_eq!(sock.dump_htb_classes(ifindex).await.unwrap().len(), 1000);

    sock.delete_htb_classes_batch(ifindex, &ids)
        .await
        .expect("every class is deleted, so the batch succeeds");
    assert!(sock.dump_htb_classes(ifindex).await.unwrap().is_empty());
}

#[tokio::test]
async fn htb_delete_batch_reports_missing_class_and_deletes_the_rest() {
    let iface = "dummy-bulk1";
    let _dummy = DummyIface::create(iface);
    let sock = TcSocket::connect().expect("TcSocket::connect");
    let mut ids: Vec<u16> = (1..=300).collect();
    let ifindex = classes_on_dummy(&sock, iface, &ids).await;

    // The missing class is in the first chunk, so later chunks must still run.
    ids.insert(5, 0x2000);
    let err = sock
        .delete_htb_classes_batch(ifindex, &ids)
        .await
        .expect_err("class 1:2000 does not exist");
    assert!(err.is_missing_object(), "unexpected error: {err}");
    assert!(sock.dump_htb_classes(ifindex).await.unwrap().is_empty());
}
