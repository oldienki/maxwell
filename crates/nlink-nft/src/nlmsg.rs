//! `nf_tables`-specific extensions on top of `nlink_core::NlMsgBuilder`.

use crate::NftError;
use crate::proto::NFNETLINK_V0;
use nlink_core::NlMsgBuilder;

/// Longest interface name in bytes: `IFNAMSIZ` without the final NUL.
const IFNAME_MAX: usize = 15;

/// Checks an interface name, or a prefix with a trailing `*`.
pub(crate) fn validate_ifname_pattern(pattern: &str) -> Result<(), NftError> {
    let prefix = pattern.strip_suffix('*');
    let name = prefix.unwrap_or(pattern);
    if name.is_empty() {
        return Err(NftError::InvalidSpec("empty interface name or bare `*`"));
    }
    if name.len() > IFNAME_MAX {
        return Err(NftError::InvalidSpec("interface name exceeds 15 bytes"));
    }
    // `is_ascii_whitespace` omits 0x0B, which the kernel rejects.
    if name
        .bytes()
        .any(|b| matches!(b, 0 | b'\t'..=b'\r' | b' ' | b'/' | b':'))
    {
        return Err(NftError::InvalidSpec(
            "interface name contains NUL, whitespace, `/` or `:`",
        ));
    }
    if prefix.is_none() && matches!(name, "." | "..") {
        return Err(NftError::InvalidSpec("interface name is `.` or `..`"));
    }
    Ok(())
}

/// Sequential buffer builder for `nf_tables` Netlink messages and nested TLV attributes.
pub struct MsgBuilder(NlMsgBuilder);

impl MsgBuilder {
    pub fn new() -> Self {
        Self(NlMsgBuilder::new())
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0.into_vec()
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
        let start = self.0.begin_msg(msg_type, flags, seq, 0);
        // struct nfgenmsg (4 bytes)
        let [hi, lo] = res_id.to_be_bytes();
        self.0.put_bytes(&[family, NFNETLINK_V0, hi, lo]);
        start
    }

    /// Finalizes `nlmsg_len` for the message starting at `start`.
    pub fn end_msg(&mut self, start: usize) {
        self.0.end_msg(start);
    }

    /// ORs additional `nlmsg_flags` onto the header previously opened at `start`.
    pub(crate) fn set_flags(&mut self, start: usize, add_flags: u16) {
        self.0.set_flags(start, add_flags);
    }

    /// Overwrites `nlmsg_seq` on the header previously opened at `start`.
    pub(crate) fn set_seq(&mut self, start: usize, seq: u32) {
        self.0.set_seq(start, seq);
    }

    /// Appends a raw TLV attribute with 4-byte trailing zero padding.
    pub fn put_attr(&mut self, attr_type: u16, data: &[u8]) {
        self.0.put_attr(attr_type, data);
    }

    pub fn put_u16_be(&mut self, attr_type: u16, val: u16) {
        self.0.put_u16_be(attr_type, val);
    }

    pub fn put_u32_be(&mut self, attr_type: u16, val: u32) {
        self.0.put_u32_be(attr_type, val);
    }

    pub fn put_u64_be(&mut self, attr_type: u16, val: u64) {
        self.0.put_u64_be(attr_type, val);
    }

    /// Appends a NUL-terminated string attribute.
    pub fn put_str(&mut self, attr_type: u16, s: &str) {
        self.0.put_attr_strz(attr_type, s);
    }

    /// Appends a fixed 16-byte `IFNAMSIZ` interface name attribute.
    ///
    /// # Panics
    ///
    /// Panics when `name` exceeds 15 bytes. [`validate_ifname_pattern`] rejects such a name.
    pub fn put_ifname(&mut self, attr_type: u16, name: &str) {
        assert!(name.len() <= IFNAME_MAX, "interface name exceeds 15 bytes");
        let mut buf = [0u8; 16];
        buf[..name.len()].copy_from_slice(name.as_bytes());
        self.0.put_attr(attr_type, &buf);
    }

    /// Appends an interface name or trailing `*` prefix match attribute.
    ///
    /// Exact names emit a 16-byte NUL-padded `IFNAMSIZ` buffer. Patterns ending
    /// with `*` (and a non-empty prefix up to 15 bytes) emit raw prefix bytes
    /// without a trailing NUL so `nf_tables` `cmp` performs prefix matching.
    ///
    /// # Panics
    ///
    /// Panics when the name or prefix exceeds 15 bytes.
    pub fn put_ifname_pattern(&mut self, attr_type: u16, pattern: &str) {
        if let Some(prefix) = pattern.strip_suffix('*')
            && !prefix.is_empty()
        {
            assert!(
                prefix.len() <= IFNAME_MAX,
                "interface name exceeds 15 bytes"
            );
            self.0.put_attr(attr_type, prefix.as_bytes());
            return;
        }
        self.put_ifname(attr_type, pattern);
    }

    /// Opens a nested TLV container (`NLA_F_NESTED`) and returns its header offset.
    pub fn begin_nested(&mut self, attr_type: u16) -> usize {
        self.0.begin_nested(attr_type)
    }

    /// Finalizes `nla_len` for the nested container opened at `start`.
    pub fn end_nested(&mut self, start: usize) {
        self.0.end_nested(start);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_put_ifname_pattern_triad() {
        // Happy path: trailing `*` omits trailing NUL and emits exact prefix bytes.
        let mut b = MsgBuilder::new();
        b.put_ifname_pattern(1, "br-lan.*");
        let bytes = b.into_bytes();
        // nla_len = 4 + 7 = 11; 4-byte aligned total = 12.
        assert_eq!(bytes.len(), 12);
        assert_eq!(u16::from_ne_bytes([bytes[0], bytes[1]]), 11);
        assert_eq!(&bytes[4..11], b"br-lan.");
        assert_eq!(bytes[11], 0);

        // Edge cases: 1-byte prefix, 15-byte prefix, and exact 16-byte NUL-padded name.
        let mut b1 = MsgBuilder::new();
        b1.put_ifname_pattern(1, "a*");
        let bytes1 = b1.into_bytes();
        assert_eq!(u16::from_ne_bytes([bytes1[0], bytes1[1]]), 5);
        assert_eq!(&bytes1[4..5], b"a");

        let mut b15 = MsgBuilder::new();
        b15.put_ifname_pattern(1, "123456789012345*");
        let bytes15 = b15.into_bytes();
        assert_eq!(u16::from_ne_bytes([bytes15[0], bytes15[1]]), 19);
        assert_eq!(&bytes15[4..19], b"123456789012345");

        let mut exact = MsgBuilder::new();
        exact.put_ifname_pattern(1, "br-lan");
        let exact_bytes = exact.into_bytes();
        assert_eq!(u16::from_ne_bytes([exact_bytes[0], exact_bytes[1]]), 20);
        assert_eq!(&exact_bytes[4..10], b"br-lan");
        assert!(exact_bytes[10..20].iter().all(|&x| x == 0));

        // Negative case: a bare `*` never reaches the encoder.
        assert!(matches!(
            validate_ifname_pattern("*"),
            Err(NftError::InvalidSpec(_))
        ));
    }

    #[test]
    fn validate_ifname_pattern_accepts_kernel_names_and_prefixes() {
        for pattern in [
            "a",
            "a.b",
            "br-lan.10",
            "123456789012345",
            "a*",
            ".*",
            "..*",
            "br-lan.*",
            "123456789012345*",
        ] {
            assert!(validate_ifname_pattern(pattern).is_ok(), "{pattern:?}");
        }
    }

    #[test]
    fn validate_ifname_pattern_rejects_names_that_never_match() {
        for pattern in [
            "",
            "*",
            ".",
            "..",
            "a\0b",
            "eth0\0",
            "eth0\n",
            "eth0\t",
            "eth0\r",
            "a\u{b}b",
            "a\u{c}b",
            "a b",
            "a/b",
            "a:b",
            "a b*",
            "a/b*",
            "a:b*",
            "1234567890123456",
            "1234567890123456*",
            "ééééééééé",
        ] {
            assert!(
                matches!(
                    validate_ifname_pattern(pattern),
                    Err(NftError::InvalidSpec(_))
                ),
                "{pattern:?}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "interface name exceeds 15 bytes")]
    fn put_ifname_panics_instead_of_truncating() {
        MsgBuilder::new().put_ifname(1, "1234567890123456");
    }

    #[test]
    #[should_panic(expected = "interface name exceeds 15 bytes")]
    fn put_ifname_pattern_panics_instead_of_truncating() {
        MsgBuilder::new().put_ifname_pattern(1, "1234567890123456*");
    }
}
