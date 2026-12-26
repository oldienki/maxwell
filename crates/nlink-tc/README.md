# nlink-tc

Minimalist async Linux `NETLINK_ROUTE` Traffic Control (`HTB` + `fq_codel` + link/qdisc monitor) crate built on `tokio` and raw `libc` netlink sockets.

## Purpose

Linux Traffic Control (`tc`) shells out to `iproute2` binaries in many tools, adding process-spawn latency and parsing overhead on embedded routers. `nlink-tc` speaks binary `NETLINK_ROUTE` directly over non-blocking `AsyncFd<OwnedFd>` sockets so applications can:

- Query link status, `ifindex`, operational flags, and interface MTU (`RTM_GETLINK`).
- Install idempotent root `htb 1:` qdiscs (`RTM_NEWQDISC`).
- Create or update HTB rate classes (`1:<class_id>`) with automatic leaf `fq_codel` qdiscs in a single batched `send()` syscall (`RTM_NEWTCLASS` + `RTM_NEWQDISC`).
- Compute `iproute2`-exact `rtab`/`ctab` rate tables (`calc_cell_log`, `calc_xmittime`, `build_rtab`) and encode 64-bit rates (`TCA_HTB_RATE64` / `TCA_HTB_CEIL64`) above 34 Gbps.
- Dump active HTB minor class IDs (`RTM_GETTCLASS`) and batch-delete obsolete classes (`RTM_DELTCLASS`).
- Stream real-time link and qdisc changes from `RTMGRP_LINK | RTMGRP_TC` multicast groups (`TcMonitor`).

## Architecture

`nlink-tc` builds on `nlink-core` for low-level Netlink framing, parsing, `ExtAck`, and async socket I/O, keeping `NETLINK_ROUTE` transactions and HTB math inside this crate:

```text
+-----------------------------------------------------------------------+
|                              nlink-tc                                 |
|                                                                       |
|  +-----------------------------+    +------------------------------+  |
|  |          TcSocket           |    |          TcMonitor           |  |
|  |  AsyncNetlinkSocket+io_lock |    |  AsyncNetlinkSocket multicast|  |
|  |  RTM_GETLINK / QDISC /      |    |  RTMGRP_LINK | RTMGRP_TC     |  |
|  |  RTM_NEWTCLASS / DELTCLASS  |    |  ENOBUFS -> TcError::Overrun |  |
|  +--------------+--------------+    +--------------+---------------+  |
|                 |                                  |                  |
|                 v                                  v                  |
|  +-----------------------------+    +------------------------------+  |
|  |            htb              |    |          nlink-core          |  |
|  |  HtbClassSpec, TcHtbOpt,    |    |  NlMsgBuilder, NlMsgIter,    |  |
|  |  rtab/ctab, RATE64/CEIL64   |    |  NlaIter, ExtAck, AsyncFd    |  |
|  +-----------------------------+    +------------------------------+  |
|                                                                       |
|  Error mapping: TcError (Io, Kernel{code, ext_ack}, Overrun, ...)     |
+-----------------------------------------------------------------------+
                                    |
                          AF_NETLINK / NETLINK_ROUTE
                                    v
                       Linux Kernel (rtnetlink + sch_htb)
```

### Module Layout

| Module | Responsibility |
| :--- | :--- |
| `socket` | `TcSocket` request/response client, `TcMonitor` event stream, `LinkInfo`, `TcEvent`, and `TcMsg`. |
| `htb` | Kernel HTB binary structs (`TcHtbGlob`, `TcRatespec`, `TcHtbOpt`), `HtbClassSpec`, and `rtab`/`ctab` builders. |
| `error` | `TcError` variants (including decoded `ext_ack` strings) and `is_not_found()` helper (`ENOENT` / `ENODEV`). |

### Design Invariants

- **Serialized request/ACK matching:** `TcSocket` guards each send/receive transaction with `io_lock: tokio::sync::Mutex<()>`. It empties the receive queue before each request, and accepts only replies with the sequence numbers of that request.
- **Chunked class deletion:** `delete_htb_classes_batch` sends up to 128 deletions per datagram, so the ACKs fit in the receive buffer. A kernel error does not stop the later datagrams.
- **Kernel `sch_htb` compatibility:** Linux `sch_htb` does not implement `.change()` on the root qdisc; `ensure_htb_root` checks `has_htb_root` first and treats `EINVAL` on concurrent `htb 1:` creation as success if `has_htb_root` confirms `1:` exists.
- **Full 16-bit non-default minor range:** `HtbClassSpec::class_id` and `dump_htb_classes` accept `1..=65534` (`0x0001..=0xFFFE`), leaving `0xFFFF` as the default unclassified minor.

## Usage

Add `nlink-tc` and `tokio` to your `Cargo.toml`:

```toml
[dependencies]
nlink-tc = "0.2"
tokio = { version = "1", features = ["macros", "rt"] }
```

### Installing HTB Root, Managing Classes, and Monitoring Events

```rust,no_run
use nlink_tc::{HtbClassSpec, TcError, TcEvent, TcMonitor, TcSocket};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), TcError> {
    let sock = TcSocket::connect()?;
    let link = sock
        .get_link_by_name("eth0")
        .await?
        .expect("interface eth0 exists");

    // Attach `htb 1: default ffff` if absent.
    sock.ensure_htb_root(link.ifindex, 0xFFFF).await?;

    // Create class `1:100` (10 Mbps guaranteed, 20 Mbps ceiling) with leaf `fq_codel`.
    sock.upsert_htb_class(
        link.ifindex,
        HtbClassSpec {
            class_id: 100,
            parent_class_id: None,
            rate_kbps: 10_000,
            ceil_kbps: 20_000,
            burst_kb: None,
            mtu: link.mtu,
        },
    )
    .await?;

    // Inspect active minor class IDs under `1:`.
    let classes = sock.dump_htb_classes(link.ifindex).await?;
    println!("active HTB classes on {}: {:?}", link.name, classes);

    // Batch-delete classes.
    sock.delete_htb_classes_batch(link.ifindex, &classes).await?;

    // Subscribe to link and qdisc events.
    let mut monitor = TcMonitor::connect()?;
    match monitor.next_event().await {
        Ok(TcEvent::LinkUpdated(info)) => {
            println!("link {} up={} mtu={}", info.name, info.is_up, info.mtu);
        }
        Ok(TcEvent::QdiscDeleted { ifindex, handle }) => {
            println!("qdisc {handle:#x} removed on ifindex {ifindex}");
        }
        Ok(event) => println!("event: {event:?}"),
        Err(TcError::Overrun) => eprintln!("netlink event buffer overrun (ENOBUFS)"),
        Err(err) => return Err(err),
    }

    Ok(())
}
```

### Common Error Handling

- `TcError::is_not_found()` returns `true` for kernel `ENOENT` and `ENODEV`, allowing callers to ignore vanished interfaces cleanly.
- `TcError::Overrun` indicates `ENOBUFS` on `TcMonitor`; callers should re-probe interfaces and reconcile kernel qdiscs/classes.
- `TcError::InvalidClassId` triggers outside `1..=65534`; `TcError::InvalidRate` triggers when `rate_kbps == 0` or `ceil_kbps == 0`.

## Requirements

- **OS:** Linux kernel with `NETLINK_ROUTE`, `sch_htb`, and `sch_fq_codel`.
- **Privileges:** `CAP_NET_ADMIN` (root or rootless user + network namespace via `unshare -Urn`).
- **Rust:** MSRV `1.85` (Edition 2024).

## Running Tests

Unit tests run without privileges. Integration tests use a rootless user + network namespace (`unshare -Urn`) with `iproute2` (`ip`, `tc`):

```bash
# Unit tests only
./run-tests.sh -u

# Rootless netns integration tests (`dummy` interfaces + live kernel HTB/TcMonitor)
./run-tests.sh -i

# Optional ephemeral VM execution via virtme-ng
./run-tests.sh -s
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
