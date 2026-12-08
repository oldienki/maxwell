//! Low-level Netlink message and TLV (`nlattr`) builder.

use crate::proto::{NFNETLINK_V0, NLA_F_NESTED};

/// Aligns a length up to the nearest 4-byte Netlink boundary (`NLMSG_ALIGN` / `NLA_ALIGN`).
#[inline]
pub fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Sequential buffer builder for Netlink messages and nested TLV attributes.
pub struct MsgBuilder {
    buf: Vec<u8>,
}

impl MsgBuilder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Starts a new Netlink message with an `nfgenmsg` payload header and returns its start offset.
    pub fn begin_nfmsg(
        &mut self,
        msg_type: u16,
        flags: u16,
        seq: u32,
        family: u8,
        res_id: u16,
    ) -> usize {
        let start = self.buf.len();
        // struct nlmsghdr (16 bytes)
        self.buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len (patched in end_msg)
        self.buf.extend_from_slice(&msg_type.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)

        // struct nfgenmsg (4 bytes)
        self.buf.push(family);
        self.buf.push(NFNETLINK_V0);
        self.buf.extend_from_slice(&res_id.to_be_bytes());
        start
    }

    /// Finalizes `nlmsg_len` for the message starting at `start`.
    pub fn end_msg(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u32;
        self.buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    }

    /// ORs additional `nlmsg_flags` onto the header previously opened at `start`.
    pub(crate) fn set_flags(&mut self, start: usize, add_flags: u16) {
        let cur = u16::from_ne_bytes(self.buf[start + 6..start + 8].try_into().unwrap());
        self.buf[start + 6..start + 8].copy_from_slice(&(cur | add_flags).to_ne_bytes());
    }

    /// Appends a raw TLV attribute with 4-byte trailing zero padding.
    pub fn put_attr(&mut self, attr_type: u16, data: &[u8]) {
        let total_len = (4 + data.len()) as u16;
        self.buf.extend_from_slice(&total_len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(data);
        let pad = align4(data.len()) - data.len();
        self.buf.extend(std::iter::repeat_n(0u8, pad));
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

    /// Appends a NUL-terminated string attribute.
    pub fn put_str(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_attr(attr_type, &bytes);
    }

    /// Appends a fixed 16-byte `IFNAMSIZ` interface name attribute.
    pub fn put_ifname(&mut self, attr_type: u16, name: &str) {
        let mut buf = [0u8; 16];
        let copy_len = name.len().min(15);
        buf[..copy_len].copy_from_slice(&name.as_bytes()[..copy_len]);
        self.put_attr(attr_type, &buf);
    }

    /// Opens a nested TLV container (`NLA_F_NESTED`) and returns its header offset.
    pub fn begin_nested(&mut self, attr_type: u16) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        start
    }

    /// Finalizes `nla_len` for the nested container opened at `start`.
    pub fn end_nested(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_align4() {
        assert_eq!(align4(0), 0);
        assert_eq!(align4(1), 4);
        assert_eq!(align4(4), 4);
        assert_eq!(align4(5), 8);
    }

    #[test]
    fn test_nested_attr_padding_and_length() {
        let mut b = MsgBuilder::new();
        let outer = b.begin_nested(1);
        b.put_attr(2, &[0xAA]); // 4B header + 1B value + 3B pad = 8B
        b.end_nested(outer);

        let bytes = b.into_bytes();
        assert_eq!(bytes.len(), 12);
        let outer_len = u16::from_ne_bytes([bytes[0], bytes[1]]);
        let outer_type = u16::from_ne_bytes([bytes[2], bytes[3]]);
        assert_eq!(outer_len, 12);
        assert_eq!(outer_type, 1 | NLA_F_NESTED);
    }
}
