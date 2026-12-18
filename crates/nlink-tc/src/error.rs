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

    pub fn is_no_device(&self) -> bool {
        matches!(self, Self::Kernel { code, .. } if *code == libc::ENODEV)
    }

    pub fn is_missing_object(&self) -> bool {
        matches!(self, Self::Kernel { code, .. } if *code == libc::ENOENT)
    }

    pub fn is_not_found(&self) -> bool {
        self.is_no_device() || self.is_missing_object()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_no_device_and_missing_object_while_preserving_is_not_found() {
        let nodev = TcError::from_errno(-libc::ENODEV);
        assert!(nodev.is_no_device());
        assert!(!nodev.is_missing_object());
        assert!(nodev.is_not_found());

        let noent = TcError::from_errno(-libc::ENOENT);
        assert!(!noent.is_no_device());
        assert!(noent.is_missing_object());
        assert!(noent.is_not_found());

        let pos_nodev = TcError::from_errno(libc::ENODEV);
        assert!(pos_nodev.is_no_device());
        assert!(pos_nodev.is_not_found());

        let pos_noent = TcError::from_errno(libc::ENOENT);
        assert!(pos_noent.is_missing_object());
        assert!(pos_noent.is_not_found());

        for other in [
            TcError::from_errno(-libc::EBUSY),
            TcError::Overrun,
            TcError::InvalidRate,
        ] {
            assert!(!other.is_no_device());
            assert!(!other.is_missing_object());
            assert!(!other.is_not_found());
        }
    }
}
