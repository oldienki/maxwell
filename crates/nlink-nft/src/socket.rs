//! Netlink socket wrapper with `NETLINK_EXT_ACK` and `NETLINK_CAP_ACK` support.

use crate::nlmsg::align4;
use crate::proto::*;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use thiserror::Error;

/// Errors returned by `nlink-nft` operations.
#[derive(Debug, Error)]
pub enum NftError {
    #[error("netlink I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("kernel rejected batch (errno={errno}, offset={offset:?}): {ext_ack}")]
    Kernel {
        errno: i32,
        offset: Option<u32>,
        ext_ack: String,
    },
    #[error("invalid specification: {0}")]
    InvalidSpec(&'static str),
}

/// Synchronous `NETLINK_NETFILTER` socket bound to the kernel.
pub struct NftSocket {
    fd: OwnedFd,
    seq: u32,
}

impl NftSocket {
    /// Opens and binds a new `NETLINK_NETFILTER` socket with extended ACK reporting enabled.
    pub fn open() -> Result<Self, NftError> {
        unsafe {
            let raw = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            );
            if raw < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let fd = OwnedFd::from_raw_fd(raw);

            let one: libc::c_int = 1;
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_NETLINK,
                NETLINK_EXT_ACK,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_NETLINK,
                NETLINK_CAP_ACK,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as u16;
            if libc::bind(
                fd.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                return Err(io::Error::last_os_error().into());
            }

            Ok(Self { fd, seq: 1 })
        }
    }

    pub(crate) fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    pub(crate) fn send_and_recv_acks(
        &self,
        payload: &[u8],
        min_seq: u32,
        max_seq: u32,
    ) -> Result<(), NftError> {
        unsafe {
            let mut dst: libc::sockaddr_nl = std::mem::zeroed();
            dst.nl_family = libc::AF_NETLINK as u16;

            let sent = libc::sendto(
                self.fd.as_raw_fd(),
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
                0,
                &dst as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            );
            if sent < 0 {
                return Err(io::Error::last_os_error().into());
            }
        }

        let mut rx = vec![0u8; 32768];
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    rx.as_mut_ptr() as *mut libc::c_void,
                    rx.len(),
                    0,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let buf = &rx[..n as usize];
            let mut off = 0;
            while off + 16 <= buf.len() {
                let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                let nlmsg_flags = u16::from_ne_bytes(buf[off + 6..off + 8].try_into().unwrap());
                let nlmsg_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());

                if nlmsg_len < 16 || off + nlmsg_len > buf.len() {
                    break;
                }

                if nlmsg_type == NLMSG_ERROR && nlmsg_len >= 20 {
                    let err = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                    if err != 0 {
                        let errno = -err;
                        let (mut ext_ack, bad_offs) =
                            parse_ext_ack(&buf[off + 20..off + nlmsg_len], nlmsg_flags);
                        if ext_ack.is_empty() {
                            ext_ack = io::Error::from_raw_os_error(errno).to_string();
                        }
                        return Err(NftError::Kernel {
                            errno,
                            offset: bad_offs,
                            ext_ack,
                        });
                    }
                    if nlmsg_seq == max_seq {
                        return Ok(());
                    }
                } else if nlmsg_type == NLMSG_DONE && nlmsg_seq >= min_seq {
                    return Ok(());
                }

                off += align4(nlmsg_len);
            }
        }
    }
}

fn parse_ext_ack(mut data: &[u8], flags: u16) -> (String, Option<u32>) {
    if (flags & NLM_F_ACK_TLVS) == 0 {
        return (String::new(), None);
    }
    // With NETLINK_CAP_ACK set (NLM_F_CAPPED), the kernel echoes only the 16-byte nlmsghdr
    // (whose nlmsg_len still reflects the original uncapped message length).
    // Otherwise it echoes the full aligned request message.
    let skip = if (flags & NLM_F_CAPPED) != 0 {
        16
    } else if data.len() >= 4 {
        let inner_len = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
        align4(inner_len)
    } else {
        return (String::new(), None);
    };
    if data.len() < skip {
        return (String::new(), None);
    }
    data = &data[skip..];

    let mut msg = String::new();
    let mut offset = None;
    let mut pos = 0;
    while pos + 4 <= data.len() {
        let alen = u16::from_ne_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
        let atype = u16::from_ne_bytes(data[pos + 2..pos + 4].try_into().unwrap()) & 0x3FFF;
        if alen < 4 || pos + alen > data.len() {
            break;
        }
        let val = &data[pos + 4..pos + alen];
        match atype {
            NLMSGERR_ATTR_MSG => {
                let s = std::str::from_utf8(val)
                    .unwrap_or("")
                    .trim_end_matches('\0');
                msg = s.to_string();
            }
            NLMSGERR_ATTR_OFFS if val.len() >= 4 => {
                offset = Some(u32::from_ne_bytes(val[..4].try_into().unwrap()));
            }
            _ => {}
        }
        pos += align4(alen);
    }
    (msg, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ext_ack_capped_offs_and_msg() {
        let mut payload = Vec::new();
        // Echoed 16-byte nlmsghdr with original nlmsg_len=200
        payload.extend_from_slice(&200u32.to_ne_bytes());
        payload.extend_from_slice(&[0u8; 12]);
        // NLMSGERR_ATTR_OFFS = 104
        payload.extend_from_slice(&8u16.to_ne_bytes());
        payload.extend_from_slice(&NLMSGERR_ATTR_OFFS.to_ne_bytes());
        payload.extend_from_slice(&104u32.to_ne_bytes());
        // NLMSGERR_ATTR_MSG = "bad attr\0"
        let text = b"bad attr\0";
        payload.extend_from_slice(&((4 + text.len()) as u16).to_ne_bytes());
        payload.extend_from_slice(&NLMSGERR_ATTR_MSG.to_ne_bytes());
        payload.extend_from_slice(text);
        payload.extend_from_slice(&[0u8; 3]); // align4 padding

        let (msg, offs) = parse_ext_ack(&payload, NLM_F_CAPPED | NLM_F_ACK_TLVS);
        assert_eq!(msg, "bad attr");
        assert_eq!(offs, Some(104));
    }
}
