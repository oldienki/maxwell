# nlink-core

Shared low-level Linux Netlink primitives for `nlink-nft`, `nlink-tc`, and future Netlink clients:

- Base Netlink UAPI header, flag, attribute, and `NETLINK_EXT_ACK` constants.
- `NlMsgBuilder` and 4-byte alignment (`align4`) for `nlmsghdr` and nested `nlattr` TLVs.
- Bounds-checked `NlMsgIter`, `NlaIter`, `read_pod`, `parse_cstr`, and `parse_nlmsg_error` / `parse_ext_ack`.
- `replies_in_range` and `seq_in_range`, which separate the replies of one request from other messages.
- `parse_nlmsg_done`, which reads the result code that ends a dump.
- `NetlinkPod`, the marker for structs that `put_pod` and `put_attr_pod` copy byte by byte. Implement it only for types without implicit padding.
- `try_recv` on both sockets, `alloc_seq_range`, and `NetlinkSocket::reserve_sndbuf`.
- Blocking `NetlinkSocket` (for RPC protocols executed inside `tokio::task::spawn_blocking`, such as `nlink-nft`) and non-blocking `AsyncNetlinkSocket` (`AsyncFd`, for event-driven sockets such as `nlink-tc`).
