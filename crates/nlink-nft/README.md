# nlink-nft

Minimal, zero-dependency Netlink client for configuring Linux `nf_tables` — tables, dynamic timeout sets, chains, and filtering/queue rules.

This crate talks to the kernel directly over a `NETLINK_NETFILTER` socket, hand-rolling the nftables netlink message format instead of depending on `libnftnl` or external parsers. All mutations are wrapped in atomic `NFNL_MSG_BATCH_BEGIN` / `NFNL_MSG_BATCH_END` transactions with `NETLINK_EXT_ACK` error reporting — the same error messages you would see in `nft`.

## Features

- **Atomic batches** — every batch is applied atomically by the kernel; on failure the entire transaction rolls back and you get errno + attribute offset + human-readable kernel message.
- **Tables & chains** — create/delete tables in `inet`, `ip`, `ip6`, and `bridge` families; create base chains attached to any Netfilter hook.
- **Sets with timeouts** — dynamic sets with per-element or default timeouts, concatenated (tuple) keys like `ipv4_addr . inet_service . inet_proto`, correct 4-byte register padding.
- **Rich rule statements** — iifname/oifname meta matches, L4 protocol matches (single and anonymous constant set), 5-tuple set lookups, conntrack mark match/set with masks, conntrack packet counter comparisons, `accept`/`drop`/`return` verdicts, and `nfqueue` with bypass/fanout/load-balancing flags.
- **Small surface** — one socket type, one batch builder, a handful of spec structs. No async runtime, no serialization framework.

## Usage

Requires Linux with `nf_tables` and sufficient privileges (`CAP_NET_ADMIN`; root or rootless `unshare -Urn` user+network namespace both work).

Add to your `Cargo.toml`:

```toml
[dependencies]
nlink-nft = "0.1"
```

### Example: DPI-style flow blocking table

```rust
use nlink_nft::*;
use std::net::Ipv4Addr;
use std::time::Duration;

let mut sock = NftSocket::open()?;
let mut batch = sock.batch();

// Table + dynamic timeout set keyed by the full 5-tuple
batch.add_table(Family::Inet, "dpi");
batch.add_set(
    Family::Inet,
    "dpi",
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
        timeout: Some(Duration::from_secs(120)),
    },
);

// Base chain on the forward hook
batch.add_chain(
    Family::Inet,
    "dpi",
    &ChainSpec {
        name: "forward".into(),
        hook: Hook::Forward,
        priority: -10,
        policy_accept: true,
    },
);

// Drop any packet whose 5-tuple is in the blocked set
batch.add_rule(
    Family::Inet,
    "dpi",
    "forward",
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

// Everything applied atomically, or fully rolled back on error
batch.commit()?;

// Ban a flow for 30 seconds
let key = KeyValue::Concat(vec![
    KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
    KeyValue::Port(41234),
    KeyValue::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
    KeyValue::Port(443),
    KeyValue::Proto(6), // tcp
]);
let mut batch = sock.batch();
batch.add_set_elem(
    Family::Inet,
    "dpi",
    "blocked_v4",
    &key,
    Some(Duration::from_secs(30)),
);
batch.commit()?;
```

The result is visible with the standard CLI:

```
$ nft list table inet dpi
table inet dpi {
    set blocked_v4 {
        type ipv4_addr . inet_service . ipv4_addr . inet_service . inet_proto
        size 1024
        flags dynamic,timeout
        timeout 2m
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip saddr . tcp sport . ip daddr . tcp dport . meta l4proto @blocked_v4 drop
    }
}
```

## Error handling

Kernel rejections surface as structured errors including `NETLINK_EXT_ACK` details:

```rust
match batch.commit() {
    Err(NftError::Kernel { errno, offset, ext_ack }) => {
        eprintln!("kernel rejected batch: errno={errno} offset={offset:?}: {ext_ack}");
    }
    other => other?,
}
```

## Testing

Unit tests run normally:

```
cargo test
```

End-to-end tests execute inside isolated rootless network namespaces (`unshare -Urn`) and require `nft` and `ip` binaries — they validate the generated rules against the real kernel and the `nft list` output:

```
./run-tests.sh    # or: just test
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
