//! Integration tests executed inside isolated rootless `unshare -Urn` network namespaces.

use nlink_nft::*;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::Command;
use std::time::Duration;

fn nft_list_table(family: &str, table: &str) -> String {
    let out = Command::new("nft")
        .args(["list", "table", family, table])
        .output()
        .expect("nft binary must be installed");
    assert!(
        out.status.success(),
        "nft list table failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
#[ignore = "requires netns"]
fn test_batch_create_ruleset_and_bridge_filter() {
    let st = Command::new("ip")
        .args(["link", "add", "name", "br-lan", "type", "bridge"])
        .status()
        .expect("iproute2 binary must be installed");
    assert!(st.success(), "failed to create dummy bridge br-lan");

    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();

    batch.add_table(Family::Inet, "dpi_test");
    batch.add_set(
        Family::Inet,
        "dpi_test",
        &SetSpec {
            name: "blocked_v4".into(),
            key: KeyType::Concat(vec![
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::InetProto,
            ]),
            size: 1024,
            dynamic: true,
            interval: false,
            timeout: Some(Duration::from_secs(120)),
        },
    );
    batch.add_chain(
        Family::Inet,
        "dpi_test",
        &ChainSpec {
            name: "forward_dpi".into(),
            hook: Hook::Forward,
            priority: -10,
            policy_accept: true,
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchIifName {
                    name: "br-lan".into(),
                    invert: true,
                },
                Stmt::MatchOifName {
                    name: "br-lan".into(),
                    invert: true,
                },
                Stmt::Return,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::LookupSet {
                    fields: vec![
                        PacketField::Ipv4Src,
                        PacketField::L4SrcPort,
                        PacketField::Ipv4Dst,
                        PacketField::L4DstPort,
                        PacketField::L4Proto,
                    ],
                    set_name: "blocked_v4".into(),
                },
                Stmt::Drop,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchCtMark {
                    mask: 0x0f,
                    value: 0x01,
                },
                Stmt::Accept,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchL4ProtoSet(vec![6, 17]),
                Stmt::Queue {
                    num: 0,
                    total: 4,
                    bypass: true,
                    fanout: true,
                },
            ],
        },
    );
    batch.commit().expect("batch commit failed");

    let dump = nft_list_table("inet", "dpi_test");
    assert!(dump.contains("flags dynamic,timeout"), "dump:\n{dump}");
    assert!(dump.contains("timeout 2m"), "dump:\n{dump}");
    assert!(
        dump.contains(r#"iifname != "br-lan" oifname != "br-lan" return"#),
        "dump:\n{dump}"
    );
    assert!(dump.contains("@blocked_v4 drop"), "dump:\n{dump}");
    assert!(
        dump.contains("ct mark & 0x0000000f == 0x00000001 accept"),
        "dump:\n{dump}"
    );
    assert!(
        dump.contains("queue flags bypass,fanout to 0-3"),
        "dump:\n{dump}"
    );
}

#[test]
#[ignore = "requires netns"]
fn test_set_elem_concat_ttl_expiry() {
    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();
    batch.add_table(Family::Inet, "dpi_ttl");
    batch.add_set(
        Family::Inet,
        "dpi_ttl",
        &SetSpec {
            name: "blocked_v4".into(),
            key: KeyType::Concat(vec![
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::InetProto,
            ]),
            size: 128,
            dynamic: true,
            interval: false,
            timeout: Some(Duration::from_secs(60)),
        },
    );
    batch.commit().expect("batch commit failed");

    let key = KeyValue::Concat(vec![
        KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
        KeyValue::Port(41234),
        KeyValue::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
        KeyValue::Port(443),
        KeyValue::Proto(6),
    ]);

    let mut batch = sock.batch();
    batch.add_set_elem(
        Family::Inet,
        "dpi_ttl",
        "blocked_v4",
        &key,
        Some(Duration::from_millis(200)),
    );
    batch.commit().expect("failed to insert set element");

    let dump = nft_list_table("inet", "dpi_ttl");
    assert!(
        dump.contains("10.0.0.2 . 41234 . 1.1.1.1 . 443 . tcp"),
        "element missing after insert:\n{dump}"
    );

    std::thread::sleep(Duration::from_millis(250));
    let dump_after = nft_list_table("inet", "dpi_ttl");
    assert!(
        !dump_after.contains("10.0.0.2"),
        "element did not expire:\n{dump_after}"
    );
}

#[test]
#[ignore = "requires netns"]
fn test_real_udp_flow_drop_and_unban() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("failed to bind rx socket");
    rx.set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let dst = rx.local_addr().unwrap();

    let tx = UdpSocket::bind("127.0.0.1:0").expect("failed to bind tx socket");
    let src = tx.local_addr().unwrap();

    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();
    batch.add_table(Family::Inet, "dpi_e2e");
    batch.add_set(
        Family::Inet,
        "dpi_e2e",
        &SetSpec {
            name: "blocked_v4".into(),
            key: KeyType::Concat(vec![
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::InetProto,
            ]),
            size: 128,
            dynamic: true,
            interval: false,
            timeout: Some(Duration::from_secs(60)),
        },
    );
    batch.add_chain(
        Family::Inet,
        "dpi_e2e",
        &ChainSpec {
            name: "out_filter".into(),
            hook: Hook::Output,
            priority: 0,
            policy_accept: true,
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_e2e",
        "out_filter",
        &RuleSpec {
            stmts: vec![
                Stmt::LookupSet {
                    fields: vec![
                        PacketField::Ipv4Src,
                        PacketField::L4SrcPort,
                        PacketField::Ipv4Dst,
                        PacketField::L4DstPort,
                        PacketField::L4Proto,
                    ],
                    set_name: "blocked_v4".into(),
                },
                Stmt::Drop,
            ],
        },
    );
    batch.commit().expect("batch commit failed");

    // 1. Traffic passes before adding the 5-tuple to the set
    tx.send_to(b"ping", dst).expect("initial send failed");
    let mut buf = [0u8; 16];
    assert_eq!(rx.recv(&mut buf).expect("initial recv failed"), 4);

    // 2. Insert 5-tuple into blocked_v4
    let key = KeyValue::Concat(vec![
        KeyValue::Ipv4(Ipv4Addr::LOCALHOST),
        KeyValue::Port(src.port()),
        KeyValue::Ipv4(Ipv4Addr::LOCALHOST),
        KeyValue::Port(dst.port()),
        KeyValue::Proto(17),
    ]);
    let mut batch = sock.batch();
    batch.add_set_elem(Family::Inet, "dpi_e2e", "blocked_v4", &key, None);
    batch.commit().expect("failed to ban tuple");

    // 3. Kernel drops subsequent packets on Output hook with EPERM
    let err = tx
        .send_to(b"blocked", dst)
        .expect_err("expected EPERM after tuple ban");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));

    // 4. Delete tuple from set -> traffic flows again
    let mut batch = sock.batch();
    batch.del_set_elem(Family::Inet, "dpi_e2e", "blocked_v4", &key);
    batch.commit().expect("failed to unban tuple");

    tx.send_to(b"pong", dst)
        .expect("send failed after tuple removal");
    assert_eq!(rx.recv(&mut buf).expect("recv failed after unban"), 4);
}

#[test]
#[ignore = "requires netns"]
fn test_batch_rollback_and_ext_ack() {
    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();
    batch.add_table(Family::Inet, "dpi_rollback");
    batch.add_chain(
        Family::Inet,
        "dpi_rollback",
        &ChainSpec {
            name: "c1".into(),
            hook: Hook::Output,
            priority: 0,
            policy_accept: true,
        },
    );
    // Reference a non-existent set to force a kernel error and batch rollback
    batch.add_rule(
        Family::Inet,
        "dpi_rollback",
        "c1",
        &RuleSpec {
            stmts: vec![
                Stmt::LookupSet {
                    fields: vec![PacketField::Ipv4Src],
                    set_name: "nonexistent_set".into(),
                },
                Stmt::Drop,
            ],
        },
    );

    let err = batch.commit().expect_err("expected batch to fail");
    match err {
        NftError::Kernel {
            errno,
            offset,
            ext_ack,
        } => {
            assert_eq!(errno, libc::ENOENT);
            assert!(offset.is_some(), "expected ext_ack attribute offset");
            assert!(!ext_ack.is_empty(), "expected non-empty ext_ack message");
        }
        other => panic!("unexpected error variant: {other:?}"),
    }

    // Verify atomic rollback: table `dpi_rollback` must not exist
    let out = Command::new("nft")
        .args(["list", "table", "inet", "dpi_rollback"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "table should have been rolled back on batch failure"
    );
}

#[test]
#[ignore = "requires netns"]
fn test_destroy_table_absent_and_present_and_mark_priority_netlink_decode() {
    let mut sock = NftSocket::open().expect("failed to open netfilter socket");

    // 1. destroy_table succeeds atomically even when the target table does not exist yet
    let mut batch = sock.batch();
    batch.destroy_table(Family::Inet, "k4dpi_stmt_test");
    batch.add_table(Family::Inet, "k4dpi_stmt_test");
    batch.add_chain(
        Family::Inet,
        "k4dpi_stmt_test",
        &ChainSpec {
            name: "forward_post".into(),
            hook: Hook::Forward,
            priority: -9,
            policy_accept: true,
        },
    );
    batch.add_chain(
        Family::Inet,
        "k4dpi_stmt_test",
        &ChainSpec {
            name: "postrouting".into(),
            hook: Hook::Postrouting,
            priority: -150,
            policy_accept: true,
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_stmt_test",
        "forward_post",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchCtMark {
                    mask: 0x4000_0000,
                    value: 0x4000_0000,
                },
                Stmt::MatchL4Proto(6),
                Stmt::RejectTcpReset,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_stmt_test",
        "postrouting",
        &RuleSpec {
            stmts: vec![Stmt::CtMarkClassToPriority {
                class_mask: 0x3FFF_0000,
                class_shift: 16,
                major: 1,
            }],
        },
    );
    batch.commit().expect("initial table batch failed");

    // 2. destroy_table + add_table cleanly replaces an existing table with zero duplicate rules
    let mut batch2 = sock.batch();
    batch2.destroy_table(Family::Inet, "k4dpi_stmt_test");
    batch2.add_table(Family::Inet, "k4dpi_stmt_test");
    batch2.add_chain(
        Family::Inet,
        "k4dpi_stmt_test",
        &ChainSpec {
            name: "forward_post".into(),
            hook: Hook::Forward,
            priority: -9,
            policy_accept: true,
        },
    );
    batch2.add_chain(
        Family::Inet,
        "k4dpi_stmt_test",
        &ChainSpec {
            name: "postrouting".into(),
            hook: Hook::Postrouting,
            priority: -150,
            policy_accept: true,
        },
    );
    batch2.add_rule(
        Family::Inet,
        "k4dpi_stmt_test",
        "forward_post",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchCtMark {
                    mask: 0x4000_0000,
                    value: 0x4000_0000,
                },
                Stmt::MatchL4Proto(6),
                Stmt::RejectTcpReset,
            ],
        },
    );
    batch2.add_rule(
        Family::Inet,
        "k4dpi_stmt_test",
        "postrouting",
        &RuleSpec {
            stmts: vec![Stmt::CtMarkClassToPriority {
                class_mask: 0x3FFF_0000,
                class_shift: 16,
                major: 1,
            }],
        },
    );
    batch2.commit().expect("recreate table batch failed");

    let out = Command::new("nft")
        .args([
            "--debug=netlink",
            "list",
            "table",
            "inet",
            "k4dpi_stmt_test",
        ])
        .output()
        .expect("nft binary must be installed");
    assert!(
        out.status.success(),
        "nft --debug=netlink list table failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dump = String::from_utf8_lossy(&out.stdout);
    assert!(
        dump.contains("reject with tcp reset"),
        "missing reject:\n{dump}"
    );
    assert!(
        dump.contains("meta set priority"),
        "missing meta set priority:\n{dump}"
    );
    assert!(
        dump.contains("bitwise"),
        "missing bitwise expressions:\n{dump}"
    );
    assert_eq!(
        dump.matches("reject with tcp reset").count(),
        1,
        "unexpected duplicate rules after destroy_table:\n{dump}"
    );
}

#[test]
#[ignore = "requires netns"]
fn test_copy_meta_mark_to_ct_mark_preserves_lower_bits() {
    use std::os::fd::AsRawFd;

    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let dst = rx.local_addr().unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");

    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();
    batch.destroy_table(Family::Inet, "k4dpi_copymark_test");
    batch.add_table(Family::Inet, "k4dpi_copymark_test");
    batch.add_chain(
        Family::Inet,
        "k4dpi_copymark_test",
        &ChainSpec {
            name: "out_copy".into(),
            hook: Hook::Output,
            priority: 0,
            policy_accept: true,
        },
    );
    // Preset lower 16 bits (0x0305) when ct mark is 0
    batch.add_rule(
        Family::Inet,
        "k4dpi_copymark_test",
        "out_copy",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchL4Proto(17),
                Stmt::MatchCtMark {
                    mask: u32::MAX,
                    value: 0,
                },
                Stmt::SetCtMark {
                    mask: u32::MAX,
                    value: 0x0000_0305,
                },
            ],
        },
    );
    // Copy non-zero upper bits from meta mark into ct mark while preserving 0x0305
    batch.add_rule(
        Family::Inet,
        "k4dpi_copymark_test",
        "out_copy",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchL4Proto(17),
                Stmt::CopyMetaMarkToCtMark { mask: 0xFFFF_0000 },
            ],
        },
    );
    // Drop only when exact merged 32-bit ct mark == 0x8002_0305
    batch.add_rule(
        Family::Inet,
        "k4dpi_copymark_test",
        "out_copy",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchL4Proto(17),
                Stmt::MatchCtMark {
                    mask: u32::MAX,
                    value: 0x8002_0305,
                },
                Stmt::Drop,
            ],
        },
    );
    batch.commit().expect("copy meta mark table batch failed");

    // Packet 1 with SO_MARK = 0: preset 0x0305 only, upper bits stay 0, packet passes
    tx.send_to(b"p1", dst).expect("pkt1 send failed");
    let mut buf = [0u8; 16];
    assert_eq!(rx.recv(&mut buf).expect("pkt1 recv failed"), 2);

    // Packet 2 with SO_MARK = 0x8002_0000: merges 0x8002_0000 + 0x0305 -> 0x8002_0305 -> Drop (EPERM)
    let mark: libc::c_uint = 0x8002_0000;
    let rc = unsafe {
        libc::setsockopt(
            tx.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "setsockopt SO_MARK failed");
    let err = tx
        .send_to(b"p2", dst)
        .expect_err("expected EPERM after merged ct mark");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));

    // Packet 3 with SO_MARK reset to 0: proves ct mark 0x8002_0305 persisted in conntrack
    let zero_mark: libc::c_uint = 0;
    let rc0 = unsafe {
        libc::setsockopt(
            tx.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &zero_mark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    assert_eq!(rc0, 0);
    let err3 = tx
        .send_to(b"p3", dst)
        .expect_err("expected EPERM on persisted ct mark");
    assert_eq!(err3.raw_os_error(), Some(libc::EPERM));

    let mut cleanup = sock.batch();
    cleanup.destroy_table(Family::Inet, "k4dpi_copymark_test");
    cleanup.commit().expect("cleanup table failed");
}

#[test]
#[ignore = "requires netns"]
fn test_static_chains_interval_sets_safeguard_and_rejects() {
    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();

    batch.destroy_table(Family::Inet, "k4dpi_static_e2e");
    batch.add_table(Family::Inet, "k4dpi_static_e2e");
    batch.add_set(
        Family::Inet,
        "k4dpi_static_e2e",
        &SetSpec {
            name: "st_ips".into(),
            key: KeyType::Ipv4Addr,
            size: 0,
            dynamic: false,
            interval: true,
            timeout: None,
        },
    );
    batch
        .add_interval_elems(
            Family::Inet,
            "k4dpi_static_e2e",
            "st_ips",
            &[
                (
                    KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 0)),
                    KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 255)),
                ),
                (
                    KeyValue::Ipv4(Ipv4Addr::new(192, 168, 1, 5)),
                    KeyValue::Ipv4(Ipv4Addr::new(192, 168, 1, 5)),
                ),
                (
                    KeyValue::Ipv4(Ipv4Addr::new(255, 255, 255, 255)),
                    KeyValue::Ipv4(Ipv4Addr::new(255, 255, 255, 255)),
                ),
            ],
        )
        .expect("ipv4 intervals");
    batch.add_set(
        Family::Inet,
        "k4dpi_static_e2e",
        &SetSpec {
            name: "st_ports".into(),
            key: KeyType::InetService,
            size: 0,
            dynamic: false,
            interval: true,
            timeout: None,
        },
    );
    batch
        .add_interval_elems(
            Family::Inet,
            "k4dpi_static_e2e",
            "st_ports",
            &[
                (KeyValue::Port(80), KeyValue::Port(80)),
                (KeyValue::Port(1000), KeyValue::Port(2000)),
                (KeyValue::Port(65535), KeyValue::Port(65535)),
            ],
        )
        .expect("port intervals");

    batch.add_chain(
        Family::Inet,
        "k4dpi_static_e2e",
        &ChainSpec {
            name: "forward".into(),
            hook: Hook::Forward,
            priority: -10,
            policy_accept: true,
        },
    );
    batch.add_plain_chain(
        Family::Inet,
        "k4dpi_static_e2e",
        &PlainChainSpec {
            name: "static_rules".into(),
        },
    );
    batch.add_plain_chain(
        Family::Inet,
        "k4dpi_static_e2e",
        &PlainChainSpec {
            name: "st_act_block".into(),
        },
    );

    batch.add_rule(
        Family::Inet,
        "k4dpi_static_e2e",
        "forward",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchNfProto(10),
                Stmt::MatchL4Proto(6),
                Stmt::Counter,
                Stmt::RejectTcpReset,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_static_e2e",
        "forward",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchNfProto(10),
                Stmt::Counter,
                Stmt::RejectIcmpUnreach,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_static_e2e",
        "forward",
        &RuleSpec {
            stmts: vec![Stmt::Jump {
                chain: "static_rules".into(),
            }],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_static_e2e",
        "static_rules",
        &RuleSpec {
            stmts: vec![
                Stmt::LookupSet {
                    fields: vec![PacketField::Ipv4Dst],
                    set_name: "st_ips".into(),
                },
                Stmt::MatchL4Proto(6),
                Stmt::LookupSet {
                    fields: vec![PacketField::L4DstPort],
                    set_name: "st_ports".into(),
                },
                Stmt::Counter,
                Stmt::Goto {
                    chain: "st_act_block".into(),
                },
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_static_e2e",
        "st_act_block",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchL4ProtoSet(vec![6, 17]),
                Stmt::MatchCtPacketsLte(5),
                Stmt::Return,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_static_e2e",
        "st_act_block",
        &RuleSpec {
            stmts: vec![Stmt::Counter, Stmt::RejectIcmpUnreach],
        },
    );
    batch.commit().expect("static rules batch failed");

    let dump = nft_list_table("inet", "k4dpi_static_e2e");
    assert!(dump.contains("flags interval"), "missing interval:\n{dump}");
    assert!(dump.contains("10.0.0.0/24"), "missing cidr:\n{dump}");
    assert!(dump.contains("192.168.1.5"), "missing host ip:\n{dump}");
    assert!(dump.contains("255.255.255.255"), "missing max ip:\n{dump}");
    assert!(dump.contains("1000-2000"), "missing port range:\n{dump}");
    assert!(dump.contains("65535"), "missing max port:\n{dump}");
    assert!(dump.contains("jump static_rules"), "missing jump:\n{dump}");
    assert!(dump.contains("goto st_act_block"), "missing goto:\n{dump}");
    assert!(
        dump.contains("ct packets <= 5 return"),
        "missing ct lte:\n{dump}"
    );
    assert!(
        dump.contains("meta nfproto ipv6"),
        "missing ipv6 match:\n{dump}"
    );

    let jout = Command::new("nft")
        .args(["-j", "list", "table", "inet", "k4dpi_static_e2e"])
        .output()
        .expect("nft -j list table");
    assert!(jout.status.success());

    let mut cleanup = sock.batch();
    cleanup.destroy_table(Family::Inet, "k4dpi_static_e2e");
    cleanup.commit().expect("cleanup failed");
}

#[test]
#[ignore = "requires netns"]
fn test_interval_full_range_resync_and_ct_packets_lte_live_udp() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    let dst = rx.local_addr().unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");

    let mut sock = NftSocket::open().expect("open socket");
    let mut batch = sock.batch();
    batch.destroy_table(Family::Inet, "k4dpi_resync_e2e");
    batch.add_table(Family::Inet, "k4dpi_resync_e2e");
    batch.add_set(
        Family::Inet,
        "k4dpi_resync_e2e",
        &SetSpec {
            name: "st_all_v4".into(),
            key: KeyType::Ipv4Addr,
            size: 0,
            dynamic: false,
            interval: true,
            timeout: None,
        },
    );
    batch
        .add_interval_elems(
            Family::Inet,
            "k4dpi_resync_e2e",
            "st_all_v4",
            &[(
                KeyValue::Ipv4(Ipv4Addr::new(0, 0, 0, 0)),
                KeyValue::Ipv4(Ipv4Addr::new(255, 255, 255, 255)),
            )],
        )
        .unwrap();
    batch.add_set(
        Family::Inet,
        "k4dpi_resync_e2e",
        &SetSpec {
            name: "st_all_ports".into(),
            key: KeyType::InetService,
            size: 0,
            dynamic: false,
            interval: true,
            timeout: None,
        },
    );
    batch
        .add_interval_elems(
            Family::Inet,
            "k4dpi_resync_e2e",
            "st_all_ports",
            &[(KeyValue::Port(0), KeyValue::Port(65535))],
        )
        .unwrap();
    batch.add_set(
        Family::Inet,
        "k4dpi_resync_e2e",
        &SetSpec {
            name: "st_old_set".into(),
            key: KeyType::Ipv4Addr,
            size: 16,
            dynamic: false,
            interval: true,
            timeout: None,
        },
    );
    batch.add_chain(
        Family::Inet,
        "k4dpi_resync_e2e",
        &ChainSpec {
            name: "out".into(),
            hook: Hook::Output,
            priority: 0,
            policy_accept: true,
        },
    );
    batch.add_plain_chain(
        Family::Inet,
        "k4dpi_resync_e2e",
        &PlainChainSpec {
            name: "static_rules".into(),
        },
    );
    batch.add_plain_chain(
        Family::Inet,
        "k4dpi_resync_e2e",
        &PlainChainSpec {
            name: "st_old_chain".into(),
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_resync_e2e",
        "out",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchL4Proto(17),
                Stmt::LookupSet {
                    fields: vec![PacketField::Ipv4Dst],
                    set_name: "st_all_v4".into(),
                },
                Stmt::LookupSet {
                    fields: vec![PacketField::L4DstPort],
                    set_name: "st_all_ports".into(),
                },
                Stmt::Jump {
                    chain: "static_rules".into(),
                },
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_resync_e2e",
        "static_rules",
        &RuleSpec {
            stmts: vec![Stmt::Goto {
                chain: "st_old_chain".into(),
            }],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_resync_e2e",
        "st_old_chain",
        &RuleSpec {
            stmts: vec![Stmt::Accept],
        },
    );
    batch.commit().expect("initial resync table failed");

    // Atomic resync: flush static_rules, remove st_old_chain & st_old_set, install safeguard (<=2 return then Drop)
    let mut batch2 = sock.batch();
    batch2.flush_chain_rules(Family::Inet, "k4dpi_resync_e2e", "static_rules");
    batch2.flush_chain_rules(Family::Inet, "k4dpi_resync_e2e", "st_old_chain");
    batch2.destroy_chain(Family::Inet, "k4dpi_resync_e2e", "st_old_chain");
    batch2.destroy_chain(Family::Inet, "k4dpi_resync_e2e", "absent_chain");
    batch2.destroy_set(Family::Inet, "k4dpi_resync_e2e", "st_old_set");
    batch2.destroy_set(Family::Inet, "k4dpi_resync_e2e", "absent_set");
    batch2.add_plain_chain(
        Family::Inet,
        "k4dpi_resync_e2e",
        &PlainChainSpec {
            name: "st_act_block".into(),
        },
    );
    batch2.add_rule(
        Family::Inet,
        "k4dpi_resync_e2e",
        "static_rules",
        &RuleSpec {
            stmts: vec![Stmt::Goto {
                chain: "st_act_block".into(),
            }],
        },
    );
    batch2.add_rule(
        Family::Inet,
        "k4dpi_resync_e2e",
        "st_act_block",
        &RuleSpec {
            stmts: vec![Stmt::MatchCtPacketsLte(2), Stmt::Return],
        },
    );
    batch2.add_rule(
        Family::Inet,
        "k4dpi_resync_e2e",
        "st_act_block",
        &RuleSpec {
            stmts: vec![Stmt::Counter, Stmt::Drop],
        },
    );
    batch2.commit().expect("resync commit failed");

    let dump = nft_list_table("inet", "k4dpi_resync_e2e");
    assert!(
        !dump.contains("st_old_chain"),
        "old chain lingered:\n{dump}"
    );
    assert!(!dump.contains("st_old_set"), "old set lingered:\n{dump}");
    assert!(dump.contains("0.0.0.0/0"), "missing 0/0:\n{dump}");
    assert!(dump.contains("0-65535"), "missing 0-65535:\n{dump}");

    let mut buf = [0u8; 16];
    // Packets 1 and 2 hit `ct packets <= 2 return` and pass.
    tx.send_to(b"p1", dst).expect("pkt1 send");
    assert_eq!(rx.recv(&mut buf).expect("pkt1 recv"), 2);
    tx.send_to(b"p2", dst).expect("pkt2 send");
    assert_eq!(rx.recv(&mut buf).expect("pkt2 recv"), 2);
    // Packet 3 exceeds ct packets <= 2 and hits Drop (EPERM on local output).
    let err3 = tx.send_to(b"p3", dst).expect_err("pkt3 expected drop");
    assert_eq!(err3.raw_os_error(), Some(libc::EPERM));

    let mut cleanup = sock.batch();
    cleanup.destroy_table(Family::Inet, "k4dpi_resync_e2e");
    cleanup.commit().expect("cleanup failed");
}

#[test]
#[ignore = "requires netns"]
fn test_del_chain_absent_returns_kernel_enoent() {
    let mut sock = NftSocket::open().expect("open socket");
    let mut setup = sock.batch();
    setup.destroy_table(Family::Inet, "k4dpi_neg_e2e");
    setup.add_table(Family::Inet, "k4dpi_neg_e2e");
    setup.commit().expect("setup table");

    let mut bad = sock.batch();
    bad.del_chain(Family::Inet, "k4dpi_neg_e2e", "does_not_exist");
    let err = bad
        .commit()
        .expect_err("del_chain on absent chain must fail");
    assert!(
        matches!(err, NftError::Kernel { errno, .. } if errno == libc::ENOENT),
        "unexpected error: {err:?}"
    );

    let mut cleanup = sock.batch();
    cleanup.destroy_table(Family::Inet, "k4dpi_neg_e2e");
    cleanup.commit().expect("cleanup");
}

#[test]
#[ignore = "requires netns"]
fn test_wildcard_ifname_prefix_matches_subinterfaces_only() {
    for (a, b) in [
        ("br-wld", "p-br"),
        ("br-wld.10", "p-vlan"),
        ("br-wld2", "p-sib"),
    ] {
        assert!(
            Command::new("ip")
                .args(["link", "add", a, "type", "veth", "peer", "name", b])
                .status()
                .expect("ip link add")
                .success()
        );
        for dev in [a, b] {
            assert!(
                Command::new("ip")
                    .args(["link", "set", dev, "up"])
                    .status()
                    .expect("ip link set up")
                    .success()
            );
        }
    }
    for (cidr, dev, peer, mac) in [
        ("10.200.1.1/24", "br-wld", "10.200.1.2", "02:00:00:00:01:01"),
        (
            "10.200.2.1/24",
            "br-wld.10",
            "10.200.2.2",
            "02:00:00:00:01:02",
        ),
        (
            "10.200.3.1/24",
            "br-wld2",
            "10.200.3.2",
            "02:00:00:00:01:03",
        ),
    ] {
        assert!(
            Command::new("ip")
                .args(["addr", "add", cidr, "dev", dev])
                .status()
                .expect("ip addr add")
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["neigh", "replace", peer, "lladdr", mac, "dev", dev])
                .status()
                .expect("ip neigh replace")
                .success()
        );
    }

    let mut sock = NftSocket::open().expect("open socket");
    let mut batch = sock.batch();
    batch.destroy_table(Family::Inet, "k4dpi_wildcard_e2e");
    batch.add_table(Family::Inet, "k4dpi_wildcard_e2e");
    batch.add_chain(
        Family::Inet,
        "k4dpi_wildcard_e2e",
        &ChainSpec {
            name: "out".into(),
            hook: Hook::Output,
            priority: 0,
            policy_accept: true,
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_wildcard_e2e",
        "out",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchOifName {
                    name: "br-wld".into(),
                    invert: false,
                },
                Stmt::Counter,
                Stmt::Accept,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "k4dpi_wildcard_e2e",
        "out",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchOifName {
                    name: "br-wld.*".into(),
                    invert: false,
                },
                Stmt::Counter,
                Stmt::Accept,
            ],
        },
    );
    batch.commit().expect("commit wildcard rules");

    let tx = UdpSocket::bind("0.0.0.0:0").expect("bind udp");
    for _ in 0..2 {
        tx.send_to(b"br", "10.200.1.2:9999").expect("send br");
    }
    for _ in 0..3 {
        tx.send_to(b"vlan", "10.200.2.2:9999").expect("send vlan");
    }
    for _ in 0..4 {
        tx.send_to(b"sib", "10.200.3.2:9999").expect("send sib");
    }

    let dump = nft_list_table("inet", "k4dpi_wildcard_e2e");
    assert!(
        dump.contains(r#"oifname "br-wld" counter packets 2"#),
        "expected 2 packets on exact br-lan:
{dump}"
    );
    assert!(
        dump.contains(r#"oifname "br-wld.*" counter packets 3"#),
        "expected 3 packets on wildcard br-lan.*:
{dump}"
    );

    let mut cleanup = sock.batch();
    cleanup.destroy_table(Family::Inet, "k4dpi_wildcard_e2e");
    cleanup.commit().expect("cleanup");
}
