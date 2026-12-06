use std::ffi::CStr;
use std::mem::{size_of, zeroed};
use std::slice;

use crate::error::TcError;

pub const NLA_F_NESTED: u16 = 1 << 15;
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

// TCA / IFLA / HTB constants from linux/rtnetlink.h and linux/pkt_sched.h
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;

pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;

#[inline]
pub const fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Binary Netlink message builder supporting nested TLV attributes.
pub struct NlMsgBuilder {
    buf: Vec<u8>,
}

impl NlMsgBuilder {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Starts a new `nlmsghdr` message and returns its starting byte offset.
    pub fn begin_msg(&mut self, msg_type: u16, flags: u16, seq: u32, pid: u32) -> usize {
        let start = self.buf.len();
        let hdr = libc::nlmsghdr {
            nlmsg_len: 0,
            nlmsg_type: msg_type,
            nlmsg_flags: flags,
            nlmsg_seq: seq,
            nlmsg_pid: pid,
        };
        self.put_pod(&hdr);
        start
    }

    /// Finalizes the current `nlmsghdr` message by writing the total `nlmsg_len`.
    pub fn end_msg(&mut self, start: usize) {
        let total_len = (self.buf.len() - start) as u32;
        self.buf[start..start + 4].copy_from_slice(&total_len.to_ne_bytes());
    }

    /// Writes an arbitrary `#[repr(C)]` struct without alignment padding.
    pub fn put_pod<T: Copy>(&mut self, val: &T) {
        let bytes =
            unsafe { slice::from_raw_parts((val as *const T) as *const u8, size_of::<T>()) };
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a flat `nlattr` TLV attribute.
    pub fn put_attr(&mut self, attr_type: u16, payload: &[u8]) {
        let nla_len = (size_of::<libc::nlattr>() + payload.len()) as u16;
        let hdr = libc::nlattr {
            nla_len,
            nla_type: attr_type,
        };
        self.put_pod(&hdr);
        self.buf.extend_from_slice(payload);
        let pad = nla_align(payload.len()) - payload.len();
        if pad > 0 {
            self.buf.resize(self.buf.len() + pad, 0);
        }
    }

    pub fn put_attr_pod<T: Copy>(&mut self, attr_type: u16, val: &T) {
        let bytes =
            unsafe { slice::from_raw_parts((val as *const T) as *const u8, size_of::<T>()) };
        self.put_attr(attr_type, bytes);
    }

    pub fn put_attr_strz(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_attr(attr_type, &bytes);
    }

    /// Starts a nested attribute (`NLA_F_NESTED`) and returns its header offset.
    pub fn begin_nested(&mut self, attr_type: u16) -> usize {
        let start = self.buf.len();
        let hdr = libc::nlattr {
            nla_len: 0,
            nla_type: attr_type | NLA_F_NESTED,
        };
        self.put_pod(&hdr);
        start
    }

    pub fn end_nested(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }
}

/// Iterator over `nlmsghdr` messages in a received datagram.
pub struct NlMsgIter<'a> {
    buf: &'a [u8],
}

impl<'a> NlMsgIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for NlMsgIter<'a> {
    type Item = Result<(libc::nlmsghdr, &'a [u8]), TcError>;

    fn next(&mut self) -> Option<Self::Item> {
        let hdr_size = size_of::<libc::nlmsghdr>();
        if self.buf.len() < hdr_size {
            if !self.buf.is_empty() {
                self.buf = &[];
                return Some(Err(TcError::Malformed("truncated nlmsghdr")));
            }
            return None;
        }

        let mut hdr: libc::nlmsghdr = unsafe { zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.buf.as_ptr(),
                (&mut hdr as *mut libc::nlmsghdr) as *mut u8,
                hdr_size,
            );
        }

        let msg_len = hdr.nlmsg_len as usize;
        if msg_len < hdr_size || msg_len > self.buf.len() {
            self.buf = &[];
            return Some(Err(TcError::Malformed("invalid nlmsg_len")));
        }

        let payload = &self.buf[hdr_size..msg_len];
        let step = nla_align(msg_len).min(self.buf.len());
        self.buf = &self.buf[step..];
        Some(Ok((hdr, payload)))
    }
}

/// Iterator over `nlattr` TLV attributes.
pub struct NlaIter<'a> {
    buf: &'a [u8],
}

impl<'a> NlaIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = Result<(u16, &'a [u8]), TcError>;

    fn next(&mut self) -> Option<Self::Item> {
        let hdr_size = size_of::<libc::nlattr>();
        if self.buf.len() < hdr_size {
            return None;
        }

        let nla_len = u16::from_ne_bytes([self.buf[0], self.buf[1]]) as usize;
        let nla_type = u16::from_ne_bytes([self.buf[2], self.buf[3]]) & NLA_TYPE_MASK;

        if nla_len < hdr_size || nla_len > self.buf.len() {
            self.buf = &[];
            return Some(Err(TcError::Malformed("invalid nla_len")));
        }

        let payload = &self.buf[hdr_size..nla_len];
        let step = nla_align(nla_len).min(self.buf.len());
        self.buf = &self.buf[step..];
        Some(Ok((nla_type, payload)))
    }
}

pub fn parse_cstr(bytes: &[u8]) -> Option<String> {
    if let Ok(cstr) = CStr::from_bytes_until_nul(bytes) {
        Some(cstr.to_string_lossy().into_owned())
    } else {
        std::str::from_utf8(bytes).ok().map(ToOwned::to_owned)
    }
}

pub unsafe fn read_pod<T: Copy>(bytes: &[u8]) -> Result<T, TcError> {
    if bytes.len() < size_of::<T>() {
        return Err(TcError::Malformed("payload smaller than C struct"));
    }
    let mut out: T = unsafe { zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&mut out as *mut T) as *mut u8,
            size_of::<T>(),
        );
    }
    Ok(out)
}
