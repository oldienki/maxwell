//! Shared Netlink error and `NETLINK_EXT_ACK` types.

use std::io;
use thiserror::Error;

/// Low-level Netlink transport and framing errors.
#[derive(Debug, Error)]
pub enum NlError {
    #[error("netlink I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("netlink socket buffer overrun (ENOBUFS)")]
    Overrun,

    #[error("malformed netlink message: {0}")]
    Malformed(&'static str),
}

/// Decoded kernel error payload from an `NLMSG_ERROR` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtAck {
    /// Positive Linux errno (converted from the negative kernel error code).
    pub errno: i32,
    /// Optional byte offset of the rejected attribute (`NLMSGERR_ATTR_OFFS`).
    pub offset: Option<u32>,
    /// Optional human-readable kernel diagnostic (`NLMSGERR_ATTR_MSG`).
    pub msg: Option<String>,
}
