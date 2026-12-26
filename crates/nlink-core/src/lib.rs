//! Shared low-level Linux Netlink framing, parsing, `NETLINK_EXT_ACK` decoding, and sockets.

pub mod consts;
pub mod error;
pub mod msg;
pub mod parse;
pub mod socket;

pub use consts::*;
pub use error::{ExtAck, NlError};
pub use msg::{NetlinkPod, NlMsgBuilder, align4};
pub use parse::{
    NlMsgIter, NlaIter, parse_cstr, parse_ext_ack, parse_nlmsg_done, parse_nlmsg_error, read_pod,
    replies_in_range, seq_in_range,
};
pub use socket::{AsyncNetlinkSocket, NetlinkSocket, SocketConfig, open_netlink_socket};
