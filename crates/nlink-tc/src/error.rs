use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TcError {
    #[error("netlink I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("kernel netlink error (errno {code}): {source}")]
    Kernel {
        code: i32,
        #[source]
        source: io::Error,
    },

    #[error("netlink event socket buffer overrun (ENOBUFS)")]
    Overrun,

    #[error("malformed netlink message: {0}")]
    Malformed(&'static str),

    #[error("invalid class_id {0} (must be in 1..=65535)")]
    InvalidClassId(u16),

    #[error("invalid parent_class_id {0} (must be in 1..=65534 and distinct from class_id)")]
    InvalidParentClassId(u16),

    #[error("invalid rate_kbps or ceil_kbps (must be > 0)")]
    InvalidRate,
}

impl TcError {
    pub(crate) fn from_errno(errno: i32) -> Self {
        let code = errno.abs();
        Self::Kernel {
            code,
            source: io::Error::from_raw_os_error(code),
        }
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Kernel { code, .. } if *code == libc::ENOENT || *code == libc::ENODEV)
    }
}
