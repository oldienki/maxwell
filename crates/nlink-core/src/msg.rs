//! Binary Netlink message (`nlmsghdr`) and TLV (`nlattr`) builder.

use std::mem::size_of;
use std::slice;

use crate::consts::NLA_F_NESTED;

/// Aligns a length up to the nearest 4-byte Netlink boundary (`NLMSG_ALIGN` / `NLA_ALIGN`).
#[inline]
pub const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Plain-old-data types that [`NlMsgBuilder`] copies to the wire byte by byte.
///
/// # Safety
///
/// The type has no implicit padding, and every byte of a value is initialized.
pub unsafe trait NetlinkPod: Copy + 'static {}

// SAFETY: integers have no padding.
unsafe impl NetlinkPod for u8 {}
// SAFETY: integers have no padding.
unsafe impl NetlinkPod for u16 {}
// SAFETY: integers have no padding.
unsafe impl NetlinkPod for u32 {}
// SAFETY: integers have no padding.
unsafe impl NetlinkPod for u64 {}
// SAFETY: integers have no padding.
unsafe impl NetlinkPod for i32 {}
// SAFETY: array elements are contiguous, and `T` has no padding.
unsafe impl<T: NetlinkPod, const N: usize> NetlinkPod for [T; N] {}
// SAFETY: the fields `u32, u16, u16, u32, u32` fill all 16 bytes.
unsafe impl NetlinkPod for libc::nlmsghdr {}
// SAFETY: the fields `u16, u16` fill all 4 bytes.
unsafe impl NetlinkPod for libc::nlattr {}
// SAFETY: the padding byte is an explicit field, which `zeroed` initializes. `libc` keeps it
// private, so no value exists without an initialized one.
unsafe impl NetlinkPod for libc::ifinfomsg {}

/// Sequential buffer builder for Netlink messages and nested TLV attributes.
pub struct NlMsgBuilder {
    buf: Vec<u8>,
}

impl Default for NlMsgBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl NlMsgBuilder {
    pub fn new() -> Self {
        Self::with_capacity(4096)
    }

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

    /// Finalizes `nlmsg_len` for the message started at `start` and pads to a 4-byte boundary.
    ///
    /// # Panics
    ///
    /// Panics if the message exceeds `u32::MAX` bytes.
    pub fn end_msg(&mut self, start: usize) {
        let msg_len = self.buf.len() - start;
        let total_len = u32::try_from(msg_len).expect("netlink message exceeds u32::MAX bytes");
        self.buf[start..start + 4].copy_from_slice(&total_len.to_ne_bytes());
        let pad = align4(msg_len) - msg_len;
        if pad > 0 {
            self.buf.resize(self.buf.len() + pad, 0);
        }
    }

    /// ORs additional `nlmsg_flags` onto the header previously opened at `start`.
    pub fn set_flags(&mut self, start: usize, add_flags: u16) {
        let cur = u16::from_ne_bytes(self.buf[start + 6..start + 8].try_into().unwrap());
        self.buf[start + 6..start + 8].copy_from_slice(&(cur | add_flags).to_ne_bytes());
    }

    /// Overwrites `nlmsg_seq` on the header previously opened at `start`.
    pub fn set_seq(&mut self, start: usize, seq: u32) {
        self.buf[start + 8..start + 12].copy_from_slice(&seq.to_ne_bytes());
    }

    /// Appends raw bytes directly to the message buffer without framing or padding.
    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a `#[repr(C)]` struct as raw native-endian bytes.
    ///
    /// The type must implement [`NetlinkPod`]:
    ///
    /// ```
    /// use nlink_core::{NetlinkPod, NlMsgBuilder};
    ///
    /// #[repr(C)]
    /// #[derive(Clone, Copy)]
    /// struct Header {
    ///     id: u32,
    ///     flags: u32,
    /// }
    /// // SAFETY: 2 `u32` fields leave no padding.
    /// unsafe impl NetlinkPod for Header {}
    ///
    /// NlMsgBuilder::new().put_pod(&Header { id: 1, flags: 0 });
    /// ```
    ///
    /// A type without the marker does not compile:
    ///
    /// ```compile_fail
    /// use nlink_core::NlMsgBuilder;
    ///
    /// #[repr(C)]
    /// #[derive(Clone, Copy)]
    /// struct Header {
    ///     id: u32,
    ///     flags: u32,
    /// }
    ///
    /// NlMsgBuilder::new().put_pod(&Header { id: 1, flags: 0 });
    /// ```
    pub fn put_pod<T: NetlinkPod>(&mut self, val: &T) {
        // SAFETY: `val` is a valid reference, and `NetlinkPod` guarantees that all
        // `size_of::<T>()` bytes are initialized.
        let bytes =
            unsafe { slice::from_raw_parts((val as *const T) as *const u8, size_of::<T>()) };
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a flat `nlattr` TLV attribute with 4-byte trailing zero padding.
    ///
    /// # Panics
    ///
    /// Panics if the header plus payload exceeds `u16::MAX` bytes.
    pub fn put_attr(&mut self, attr_type: u16, payload: &[u8]) {
        let nla_len = size_of::<libc::nlattr>()
            .checked_add(payload.len())
            .and_then(|n| u16::try_from(n).ok())
            .expect("netlink attribute exceeds u16::MAX bytes");
        let hdr = libc::nlattr {
            nla_len,
            nla_type: attr_type,
        };
        self.put_pod(&hdr);
        self.buf.extend_from_slice(payload);
        let pad = align4(payload.len()) - payload.len();
        if pad > 0 {
            self.buf.resize(self.buf.len() + pad, 0);
        }
    }

    /// Appends a `#[repr(C)]` struct as an `nlattr` TLV attribute.
    pub fn put_attr_pod<T: NetlinkPod>(&mut self, attr_type: u16, val: &T) {
        // SAFETY: `val` is a valid reference, and `NetlinkPod` guarantees that all
        // `size_of::<T>()` bytes are initialized.
        let bytes =
            unsafe { slice::from_raw_parts((val as *const T) as *const u8, size_of::<T>()) };
        self.put_attr(attr_type, bytes);
    }

    /// Appends a NUL-terminated string attribute.
    pub fn put_attr_strz(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_attr(attr_type, &bytes);
    }

    pub fn put_u16_be(&mut self, attr_type: u16, val: u16) {
        self.put_attr(attr_type, &val.to_be_bytes());
    }

    pub fn put_u32_be(&mut self, attr_type: u16, val: u32) {
        self.put_attr(attr_type, &val.to_be_bytes());
    }

    pub fn put_u64_be(&mut self, attr_type: u16, val: u64) {
        self.put_attr(attr_type, &val.to_be_bytes());
    }

    /// Opens a nested TLV container (`NLA_F_NESTED`) and returns its header offset.
    pub fn begin_nested(&mut self, attr_type: u16) -> usize {
        let start = self.buf.len();
        let hdr = libc::nlattr {
            nla_len: 0,
            nla_type: attr_type | NLA_F_NESTED,
        };
        self.put_pod(&hdr);
        start
    }

    /// Finalizes `nla_len` for the nested container opened at `start`.
    ///
    /// # Panics
    ///
    /// Panics if the nested container exceeds `u16::MAX` bytes.
    pub fn end_nested(&mut self, start: usize) {
        let len = u16::try_from(self.buf.len() - start)
            .expect("nested netlink attribute exceeds u16::MAX bytes");
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::{NLM_F_ACK, NLM_F_REQUEST};

    #[test]
    fn align4_boundaries() {
        assert_eq!(align4(0), 0);
        assert_eq!(align4(1), 4);
        assert_eq!(align4(4), 4);
        assert_eq!(align4(5), 8);
    }

    #[test]
    fn nested_attr_padding_and_length() {
        let mut b = NlMsgBuilder::new();
        let outer = b.begin_nested(1);
        b.put_attr(2, &[0xAA]); // 4B header + 1B value + 3B pad = 8B
        b.end_nested(outer);

        let bytes = b.into_vec();
        assert_eq!(bytes.len(), 12);
        let outer_len = u16::from_ne_bytes([bytes[0], bytes[1]]);
        let outer_type = u16::from_ne_bytes([bytes[2], bytes[3]]);
        assert_eq!(outer_len, 12);
        assert_eq!(outer_type, 1 | NLA_F_NESTED);
    }

    #[test]
    fn begin_msg_set_flags_and_typed_attrs() {
        let mut b = NlMsgBuilder::with_capacity(64);
        let start = b.begin_msg(0x10, NLM_F_REQUEST, 42, 0);
        b.put_attr_strz(1, "eth0");
        b.put_u16_be(2, 0x1234);
        b.put_u32_be(3, 0xDEAD_BEEF);
        b.put_u64_be(4, 0x0102_0304_0506_0708);
        b.set_flags(start, NLM_F_ACK);
        b.end_msg(start);

        let bytes = b.into_vec();
        let msg_len = u32::from_ne_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let msg_flags = u16::from_ne_bytes(bytes[6..8].try_into().unwrap());
        let msg_seq = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
        assert_eq!(msg_len, bytes.len());
        assert_eq!(msg_flags, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(msg_seq, 42);
    }

    #[test]
    fn set_seq_patches_chained_headers_without_clobbering_neighbors() {
        let mut b = NlMsgBuilder::with_capacity(64);
        let first = b.begin_msg(0x10, NLM_F_REQUEST, 0, 0x1122_3344);
        b.put_u32_be(1, 0xCAFE_BABE);
        b.end_msg(first);

        let second = b.begin_msg(0x11, NLM_F_REQUEST | NLM_F_ACK, 0, 0x5566_7788);
        b.end_msg(second);

        b.set_seq(first, 100);
        b.set_seq(second, u32::MAX);

        let bytes = b.into_vec();
        // First message: seq patched, flags and pid untouched.
        assert_eq!(
            u16::from_ne_bytes(bytes[first + 6..first + 8].try_into().unwrap()),
            NLM_F_REQUEST
        );
        assert_eq!(
            u32::from_ne_bytes(bytes[first + 8..first + 12].try_into().unwrap()),
            100
        );
        assert_eq!(
            u32::from_ne_bytes(bytes[first + 12..first + 16].try_into().unwrap()),
            0x1122_3344
        );

        // Second message: u32::MAX patched, flags and pid untouched.
        assert_eq!(
            u16::from_ne_bytes(bytes[second + 6..second + 8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(
            u32::from_ne_bytes(bytes[second + 8..second + 12].try_into().unwrap()),
            u32::MAX
        );
        assert_eq!(
            u32::from_ne_bytes(bytes[second + 12..second + 16].try_into().unwrap()),
            0x5566_7788
        );
    }

    #[test]
    fn end_msg_pads_odd_payload_for_chained_messages() {
        let mut b = NlMsgBuilder::new();
        let m1 = b.begin_msg(0x10, NLM_F_REQUEST, 1, 0);
        b.put_bytes(&[0xAA]); // 17 bytes total -> padded to 20
        b.end_msg(m1);

        let m2 = b.begin_msg(0x11, NLM_F_REQUEST, 2, 0);
        b.put_bytes(&[0xBB, 0xCC]); // 18 bytes total -> padded to 20
        b.end_msg(m2);

        let raw = b.into_vec();
        assert_eq!(raw.len(), 40);
        let items: Vec<_> = crate::parse::NlMsgIter::new(&raw)
            .collect::<Result<_, _>>()
            .expect("chained messages parse cleanly");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0.nlmsg_len, 17);
        assert_eq!(items[0].1, &[0xAA]);
        assert_eq!(items[1].0.nlmsg_len, 18);
        assert_eq!(items[1].1, &[0xBB, 0xCC]);
    }

    #[test]
    #[should_panic(expected = "netlink attribute exceeds u16::MAX bytes")]
    fn put_attr_panics_when_length_overflows_u16() {
        let mut b = NlMsgBuilder::new();
        let huge = vec![0u8; usize::from(u16::MAX) - 3];
        b.put_attr(1, &huge);
    }

    #[test]
    #[should_panic(expected = "nested netlink attribute exceeds u16::MAX bytes")]
    fn end_nested_panics_when_length_overflows_u16() {
        let mut b = NlMsgBuilder::new();
        let nested = b.begin_nested(1);
        let chunk = vec![0u8; 32768];
        b.put_attr(2, &chunk);
        b.put_attr(3, &chunk);
        b.end_nested(nested);
    }
}
