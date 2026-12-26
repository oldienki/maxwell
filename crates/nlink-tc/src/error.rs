use nlink_core::{ExtAck, NlError};
use std::fmt;
use std::io;
use thiserror::Error;

struct KernelDetail<'a>(Option<&'a str>, &'a io::Error);

impl fmt::Display for KernelDetail<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(msg) => f.write_str(msg),
            None => fmt::Display::fmt(self.1, f),
        }
    }
}

#[derive(Debug, Error)]
pub enum TcError {
    #[error("netlink I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("kernel netlink error (errno {code}): {}", KernelDetail(.ext_ack.as_deref(), .source))]
    Kernel {
        code: i32,
        ext_ack: Option<String>,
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

impl From<NlError> for TcError {
    fn from(err: NlError) -> Self {
        match err {
            NlError::Io(e) => Self::Io(e),
            NlError::Overrun => Self::Overrun,
            NlError::Malformed(msg) => Self::Malformed(msg),
        }
    }
}

impl TcError {
    #[cfg(test)]
    pub(crate) fn from_errno(errno: i32) -> Self {
        let code = errno.abs();
        Self::Kernel {
            code,
            ext_ack: None,
            source: io::Error::from_raw_os_error(code),
        }
    }

    pub(crate) fn from_ext_ack(ack: ExtAck) -> Self {
        Self::Kernel {
            code: ack.errno,
            ext_ack: ack.msg,
            source: io::Error::from_raw_os_error(ack.errno),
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

    #[test]
    fn from_ext_ack_formats_with_and_without_message_and_maps_nl_error() {
        let with_msg = TcError::from_ext_ack(ExtAck {
            errno: libc::EINVAL,
            offset: Some(16),
            msg: Some("Specified qdisc kind is unknown".into()),
        });
        assert_eq!(
            with_msg.to_string(),
            format!(
                "kernel netlink error (errno {}): Specified qdisc kind is unknown",
                libc::EINVAL
            )
        );

        let without_msg = TcError::from_ext_ack(ExtAck {
            errno: libc::ENOENT,
            offset: None,
            msg: None,
        });
        assert!(without_msg.is_missing_object());
        assert!(
            without_msg
                .to_string()
                .contains(&format!("errno {}", libc::ENOENT))
        );

        assert!(matches!(TcError::from(NlError::Overrun), TcError::Overrun));
        assert!(matches!(
            TcError::from(NlError::Malformed("truncated")),
            TcError::Malformed("truncated")
        ));
    }
}
