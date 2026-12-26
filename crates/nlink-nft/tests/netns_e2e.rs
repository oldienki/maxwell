//! Integration tests executed inside isolated rootless `unshare -Urn` network namespaces.

use nlink_nft::*;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::Command;
use std::sync::Arc;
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

#[tokio::test]
#[ignore = "requires netns"]
async fn test_batch_create_ruleset_and_bridge_filter() {
    let st = Command::new("ip")
        .args(["link", "add", "name", "br-lan", "type", "bridge"])
        .status()
        .expect("iproute2 binary must be installed");
    assert!(st.success(), "failed to create dummy bridge br-lan");

    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = NftBatch::new();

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
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    sock.commit(batch).await.expect("batch commit failed");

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

#[tokio::test]
#[ignore = "requires netns"]
async fn test_set_elem_concat_ttl_expiry() {
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = NftBatch::new();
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
    sock.commit(batch).await.expect("batch commit failed");

    let key = KeyValue::Concat(vec![
        KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
        KeyValue::Port(41234),
        KeyValue::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
        KeyValue::Port(443),
        KeyValue::Proto(6),
    ]);

    let mut batch = NftBatch::new();
    batch.add_set_elem(
        Family::Inet,
        "dpi_ttl",
        "blocked_v4",
        &key,
        Some(Duration::from_millis(200)),
    );
    sock.commit(batch)
        .await
        .expect("failed to insert set element");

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

#[tokio::test]
#[ignore = "requires netns"]
async fn test_real_udp_flow_drop_and_unban() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("failed to bind rx socket");
    rx.set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let dst = rx.local_addr().unwrap();

    let tx = UdpSocket::bind("127.0.0.1:0").expect("failed to bind tx socket");
    let src = tx.local_addr().unwrap();

    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = NftBatch::new();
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
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    sock.commit(batch).await.expect("batch commit failed");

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
    let mut batch = NftBatch::new();
    batch.add_set_elem(Family::Inet, "dpi_e2e", "blocked_v4", &key, None);
    sock.commit(batch).await.expect("failed to ban tuple");

    // 3. Kernel drops subsequent packets on Output hook with EPERM
    let err = tx
        .send_to(b"blocked", dst)
        .expect_err("expected EPERM after tuple ban");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));

    // 4. Delete tuple from set -> traffic flows again
    let mut batch = NftBatch::new();
    batch.del_set_elem(Family::Inet, "dpi_e2e", "blocked_v4", &key);
    sock.commit(batch).await.expect("failed to unban tuple");

    tx.send_to(b"pong", dst)
        .expect("send failed after tuple removal");
    assert_eq!(rx.recv(&mut buf).expect("recv failed after unban"), 4);
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_batch_rollback_and_ext_ack() {
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = NftBatch::new();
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
    batch
        .add_rule(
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
        )
        .expect("valid rule");

    let err = sock
        .commit(batch)
        .await
        .expect_err("expected batch to fail");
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

#[tokio::test]
#[ignore = "requires netns"]
async fn test_destroy_table_absent_and_present_and_mark_priority_netlink_decode() {
    let sock = NftSocket::open().expect("failed to open netfilter socket");

    // 1. destroy_table succeeds atomically even when the target table does not exist yet
    let mut batch = NftBatch::new();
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
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    sock.commit(batch)
        .await
        .expect("initial table batch failed");

    // 2. destroy_table + add_table cleanly replaces an existing table with zero duplicate rules
    let mut batch2 = NftBatch::new();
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
    batch2
        .add_rule(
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
        )
        .expect("valid rule");
    batch2
        .add_rule(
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
        )
        .expect("valid rule");
    sock.commit(batch2)
        .await
        .expect("recreate table batch failed");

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

#[tokio::test]
#[ignore = "requires netns"]
async fn test_copy_meta_mark_to_ct_mark_preserves_lower_bits() {
    use std::os::fd::AsRawFd;

    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let dst = rx.local_addr().unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");

    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = NftBatch::new();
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
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    // Copy non-zero upper bits from meta mark into ct mark while preserving 0x0305
    batch
        .add_rule(
            Family::Inet,
            "k4dpi_copymark_test",
            "out_copy",
            &RuleSpec {
                stmts: vec![
                    Stmt::MatchL4Proto(17),
                    Stmt::CopyMetaMarkToCtMark { mask: 0xFFFF_0000 },
                ],
            },
        )
        .expect("valid rule");
    // Drop only when exact merged 32-bit ct mark == 0x8002_0305
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    sock.commit(batch)
        .await
        .expect("copy meta mark table batch failed");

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

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, "k4dpi_copymark_test");
    sock.commit(cleanup).await.expect("cleanup table failed");
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_static_chains_interval_sets_safeguard_and_rejects() {
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = NftBatch::new();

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

    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
            Family::Inet,
            "k4dpi_static_e2e",
            "forward",
            &RuleSpec {
                stmts: vec![Stmt::Jump {
                    chain: "static_rules".into(),
                }],
            },
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
            Family::Inet,
            "k4dpi_static_e2e",
            "st_act_block",
            &RuleSpec {
                stmts: vec![Stmt::Counter, Stmt::RejectIcmpUnreach],
            },
        )
        .expect("valid rule");
    sock.commit(batch).await.expect("static rules batch failed");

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

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, "k4dpi_static_e2e");
    sock.commit(cleanup).await.expect("cleanup failed");
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_interval_full_range_resync_and_ct_packets_lte_live_udp() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
    rx.set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    let dst = rx.local_addr().unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");

    let sock = NftSocket::open().expect("open socket");
    let mut batch = NftBatch::new();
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
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
            Family::Inet,
            "k4dpi_resync_e2e",
            "static_rules",
            &RuleSpec {
                stmts: vec![Stmt::Goto {
                    chain: "st_old_chain".into(),
                }],
            },
        )
        .expect("valid rule");
    batch
        .add_rule(
            Family::Inet,
            "k4dpi_resync_e2e",
            "st_old_chain",
            &RuleSpec {
                stmts: vec![Stmt::Accept],
            },
        )
        .expect("valid rule");
    sock.commit(batch)
        .await
        .expect("initial resync table failed");

    // Atomic resync: flush static_rules, remove st_old_chain & st_old_set, install safeguard (<=2 return then Drop)
    let mut batch2 = NftBatch::new();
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
    batch2
        .add_rule(
            Family::Inet,
            "k4dpi_resync_e2e",
            "static_rules",
            &RuleSpec {
                stmts: vec![Stmt::Goto {
                    chain: "st_act_block".into(),
                }],
            },
        )
        .expect("valid rule");
    batch2
        .add_rule(
            Family::Inet,
            "k4dpi_resync_e2e",
            "st_act_block",
            &RuleSpec {
                stmts: vec![Stmt::MatchCtPacketsLte(2), Stmt::Return],
            },
        )
        .expect("valid rule");
    batch2
        .add_rule(
            Family::Inet,
            "k4dpi_resync_e2e",
            "st_act_block",
            &RuleSpec {
                stmts: vec![Stmt::Counter, Stmt::Drop],
            },
        )
        .expect("valid rule");
    sock.commit(batch2).await.expect("resync commit failed");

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

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, "k4dpi_resync_e2e");
    sock.commit(cleanup).await.expect("cleanup failed");
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_del_chain_absent_returns_kernel_enoent() {
    let sock = NftSocket::open().expect("open socket");
    let mut setup = NftBatch::new();
    setup.destroy_table(Family::Inet, "k4dpi_neg_e2e");
    setup.add_table(Family::Inet, "k4dpi_neg_e2e");
    sock.commit(setup).await.expect("setup table");

    let mut bad = NftBatch::new();
    bad.del_chain(Family::Inet, "k4dpi_neg_e2e", "does_not_exist");
    let err = sock
        .commit(bad)
        .await
        .expect_err("del_chain on absent chain must fail");
    assert!(
        matches!(err, NftError::Kernel { errno, .. } if errno == libc::ENOENT),
        "unexpected error: {err:?}"
    );

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, "k4dpi_neg_e2e");
    sock.commit(cleanup).await.expect("cleanup");
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_rejected_ifname_rule_is_absent_and_batch_stays_usable() {
    let table = "k4_ifname_reject";
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = NftBatch::new();
    batch.add_table(Family::Inet, table);
    batch.add_plain_chain(Family::Inet, table, &PlainChainSpec { name: "wan".into() });
    let drop_from = |name: &str| RuleSpec {
        stmts: vec![
            Stmt::MatchIifName {
                name: name.into(),
                invert: false,
            },
            Stmt::Drop,
        ],
    };
    assert!(matches!(
        batch.add_rule(
            Family::Inet,
            table,
            "wan",
            &drop_from("enterprise-wan-uplink")
        ),
        Err(NftError::InvalidSpec(_))
    ));
    batch
        .add_rule(Family::Inet, table, "wan", &drop_from("wan0"))
        .expect("valid rule");
    sock.commit(batch).await.expect("commit the valid rule");

    let listing = nft_list_table("inet", table);
    assert_eq!(listing.matches("iifname").count(), 1, "{listing}");
    assert!(listing.contains("iifname \"wan0\" drop"), "{listing}");
    destroy(&sock, table).await;
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_wildcard_ifname_prefix_matches_subinterfaces_only() {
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

    let sock = NftSocket::open().expect("open socket");
    let mut batch = NftBatch::new();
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
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    batch
        .add_rule(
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
        )
        .expect("valid rule");
    sock.commit(batch).await.expect("commit wildcard rules");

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

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, "k4dpi_wildcard_e2e");
    sock.commit(cleanup).await.expect("cleanup");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires netns"]
async fn test_concurrent_commits_shared_socket() {
    let sock = Arc::new(NftSocket::open().expect("open socket"));

    let mut setup = NftBatch::new();
    setup.destroy_table(Family::Inet, "k4dpi_conc_e2e");
    setup.add_table(Family::Inet, "k4dpi_conc_e2e");
    setup.add_set(
        Family::Inet,
        "k4dpi_conc_e2e",
        &SetSpec {
            name: "hosts".into(),
            key: KeyType::Ipv4Addr,
            size: 256,
            dynamic: false,
            interval: false,
            timeout: None,
        },
    );
    sock.commit(setup).await.expect("setup table and set");

    let mut handles = Vec::new();
    for i in 1u8..=16 {
        let sock = Arc::clone(&sock);
        handles.push(tokio::spawn(async move {
            let mut batch = NftBatch::new();
            batch.add_set_elem(
                Family::Inet,
                "k4dpi_conc_e2e",
                "hosts",
                &KeyValue::Ipv4(Ipv4Addr::new(10, 99, 0, i)),
                None,
            );
            sock.commit(batch).await
        }));
    }

    for h in handles {
        h.await
            .expect("task panicked")
            .expect("concurrent commit failed");
    }

    let dump = nft_list_table("inet", "k4dpi_conc_e2e");
    for i in 1u8..=16 {
        let ip = format!("10.99.0.{i}");
        assert!(dump.contains(&ip), "missing {ip} in:\n{dump}");
    }

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, "k4dpi_conc_e2e");
    sock.commit(cleanup).await.expect("cleanup");
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_commit_cancellation_safety() {
    let sock = Arc::new(NftSocket::open().expect("open socket"));

    let mut setup = NftBatch::new();
    setup.destroy_table(Family::Inet, "k4dpi_cancel_e2e");
    setup.add_table(Family::Inet, "k4dpi_cancel_e2e");
    setup.add_set(
        Family::Inet,
        "k4dpi_cancel_e2e",
        &SetSpec {
            name: "ips".into(),
            key: KeyType::Ipv4Addr,
            size: 64,
            dynamic: false,
            interval: false,
            timeout: None,
        },
    );
    sock.commit(setup).await.expect("setup table");

    // Start a commit and drop its future immediately after yielding so the blocking task
    // still holds OwnedMutexGuard while draining the kernel ACK.
    let mut b1 = NftBatch::new();
    b1.add_set_elem(
        Family::Inet,
        "k4dpi_cancel_e2e",
        "ips",
        &KeyValue::Ipv4(Ipv4Addr::new(10, 77, 0, 1)),
        None,
    );
    tokio::select! {
        biased;
        res = sock.commit(b1) => {
            res.expect("if commit finished before yield, it must succeed");
        }
        _ = tokio::task::yield_now() => {}
    }

    // Subsequent commit on the same socket must receive its own ACK cleanly with no desync.
    let mut b2 = NftBatch::new();
    b2.add_set_elem(
        Family::Inet,
        "k4dpi_cancel_e2e",
        "ips",
        &KeyValue::Ipv4(Ipv4Addr::new(10, 77, 0, 2)),
        None,
    );
    sock.commit(b2)
        .await
        .expect("follow-up commit after cancellation must succeed");

    let dump = nft_list_table("inet", "k4dpi_cancel_e2e");
    assert!(
        dump.contains("10.77.0.2"),
        "expected follow-up element in:\n{dump}"
    );

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, "k4dpi_cancel_e2e");
    sock.commit(cleanup).await.expect("cleanup");
}

async fn assert_stale_errors_stay_with_their_batch(table: &str, invalid_elems: usize) {
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    let key = KeyValue::Ipv4(Ipv4Addr::new(10, 88, 0, 1));

    let mut rejected = NftBatch::new();
    for _ in 0..invalid_elems {
        rejected.add_set_elem(Family::Inet, "no_such_table", "no_such_set", &key, None);
    }
    let err = sock.commit(rejected).await.expect_err("missing set");
    assert!(
        matches!(err, NftError::Kernel { errno, .. } if errno == libc::ENOENT),
        "unexpected error: {err}"
    );

    let mut valid = NftBatch::new();
    valid.add_table(Family::Inet, table);
    sock.commit(valid)
        .await
        .expect("a valid batch must not receive errors of the earlier batch");
    nft_list_table("inet", table);

    let mut cleanup = NftBatch::new();
    cleanup.destroy_table(Family::Inet, table);
    sock.commit(cleanup).await.expect("cleanup");
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_rejected_batch_errors_do_not_leak_into_next_commit() {
    assert_stale_errors_stay_with_their_batch("k4_stale_errors", 2).await;
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_receive_overflow_keeps_first_error_and_socket_usable() {
    assert_stale_errors_stay_with_their_batch("k4_overflow_errors", 3000).await;
}

async fn add_proto_set_table(sock: &NftSocket, table: &str) {
    let mut batch = NftBatch::new();
    batch.add_table(Family::Inet, table);
    batch.add_plain_chain(
        Family::Inet,
        table,
        &PlainChainSpec {
            name: "protos".into(),
        },
    );
    sock.commit(batch).await.expect("create table and chain");
}

fn proto_set_rule(protos: &[u8]) -> RuleSpec {
    RuleSpec {
        stmts: vec![Stmt::MatchL4ProtoSet(protos.to_vec()), Stmt::Accept],
    }
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_anonymous_proto_sets_in_separate_batches() {
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    add_proto_set_table(&sock, "k4_anon_batches").await;

    for protos in [[6, 17], [17, 132]] {
        let mut batch = NftBatch::new();
        batch
            .add_rule(
                Family::Inet,
                "k4_anon_batches",
                "protos",
                &proto_set_rule(&protos),
            )
            .expect("valid rule");
        sock.commit(batch).await.expect("add proto set rule");
    }

    let dump = nft_list_table("inet", "k4_anon_batches");
    assert!(dump.contains("{ tcp, udp }"), "dump:\n{dump}");
    assert!(dump.contains("{ udp, sctp }"), "dump:\n{dump}");
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_anonymous_proto_sets_in_one_batch_stay_distinct() {
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    add_proto_set_table(&sock, "k4_anon_single").await;

    let mut batch = NftBatch::new();
    for protos in [[6, 17], [17, 132]] {
        batch
            .add_rule(
                Family::Inet,
                "k4_anon_single",
                "protos",
                &proto_set_rule(&protos),
            )
            .expect("valid rule");
    }
    sock.commit(batch).await.expect("add two proto set rules");

    let dump = nft_list_table("inet", "k4_anon_single");
    assert!(dump.contains("{ tcp, udp }"), "dump:\n{dump}");
    assert!(dump.contains("{ udp, sctp }"), "dump:\n{dump}");
}

/// Builds a batch that creates an interval set and inserts `count` disjoint addresses.
fn interval_batch(table: &str, count: u32) -> NftBatch {
    let intervals: Vec<_> = (0..count)
        .map(|i| {
            let key = KeyValue::Ipv4(Ipv4Addr::from(0x0a00_0000 + i * 4));
            (key.clone(), key)
        })
        .collect();
    let mut batch = NftBatch::new();
    batch.add_table(Family::Inet, table);
    batch.add_set(
        Family::Inet,
        table,
        &SetSpec {
            name: "addrs".into(),
            key: KeyType::Ipv4Addr,
            size: 0,
            dynamic: false,
            interval: true,
            timeout: None,
        },
    );
    batch
        .add_interval_elems(Family::Inet, table, "addrs", &intervals)
        .expect("sorted disjoint intervals");
    batch
}

async fn destroy(sock: &NftSocket, table: &str) {
    let mut batch = NftBatch::new();
    batch.destroy_table(Family::Inet, table);
    sock.commit(batch).await.expect("cleanup");
}

/// `true` for root in the initial user namespace, where `SO_SNDBUFFORCE` works.
fn is_initial_userns_root() -> bool {
    let uid_map = std::fs::read_to_string("/proc/self/uid_map").expect("uid_map");
    let identity = uid_map.split_whitespace().eq(["0", "0", "4294967295"]);
    // SAFETY: `geteuid` has no preconditions.
    identity && unsafe { libc::geteuid() } == 0
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_batch_larger_than_default_send_buffer() {
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    // About 320 KB, above the default `wmem_default` of 212992.
    sock.commit(interval_batch("k4_large", 8000))
        .await
        .expect("large batch");
    destroy(&sock, "k4_large").await;
}

#[tokio::test]
#[ignore = "requires netns"]
async fn test_batch_beyond_wmem_max_needs_initial_userns_root() {
    let wmem_max: usize = std::fs::read_to_string("/proc/sys/net/core/wmem_max")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(212_992);
    let sock = NftSocket::open().expect("failed to open netfilter socket");
    // About 646 KB, above `2 * wmem_max` with the default limit.
    let result = sock.commit(interval_batch("k4_oversize", 16000)).await;

    if is_initial_userns_root() {
        result.expect("SO_SNDBUFFORCE lifts the wmem_max limit");
        destroy(&sock, "k4_oversize").await;
    } else if wmem_max <= 300_000 {
        let err = result.expect_err("SO_SNDBUF is capped by wmem_max");
        assert!(
            matches!(&err, NftError::Io(e) if e.raw_os_error() == Some(libc::EMSGSIZE)),
            "unexpected error: {err}"
        );
    }
}

/// Needs `wmem_default` above `2 * wmem_max`, which only `run-tests.sh --safe` sets in its guest.
#[tokio::test]
#[ignore = "requires netns"]
async fn test_oversized_batch_does_not_shrink_send_buffer() {
    if std::env::var_os("NLINK_NFT_LARGE_WMEM").is_none() {
        eprintln!("skipped: NLINK_NFT_LARGE_WMEM is not set, use run-tests.sh --safe");
        return;
    }
    assert!(
        !is_initial_userns_root(),
        "SO_SNDBUFFORCE bypasses the fallback"
    );
    let table = "k4_no_shrink";
    let sock = NftSocket::open().expect("failed to open netfilter socket");

    // About 1 MB: above `2 * wmem_max`, but inside `wmem_default`.
    sock.commit(interval_batch(table, 25_000))
        .await
        .expect("batch fits the default send buffer");
    destroy(&sock, table).await;

    // About 6.4 MB: above both limits.
    let err = sock
        .commit(interval_batch(table, 160_000))
        .await
        .expect_err("batch exceeds the send buffer");
    assert!(
        matches!(&err, NftError::Io(e) if e.raw_os_error() == Some(libc::EMSGSIZE)),
        "unexpected error: {err}"
    );

    sock.commit(interval_batch(table, 25_000))
        .await
        .expect("oversized batch must not shrink the send buffer");
    destroy(&sock, table).await;
}
