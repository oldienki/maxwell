//! Bounds-checked Netlink message/attribute iterators and `NETLINK_EXT_ACK` decoding.

use std::ffi::CStr;
use std::mem::{size_of, zeroed};

use crate::consts::{
    NLA_TYPE_MASK, NLM_F_ACK_TLVS, NLM_F_CAPPED, NLMSGERR_ATTR_MSG, NLMSGERR_ATTR_OFFS,
};
use crate::error::{ExtAck, NlError};
use crate::msg::align4;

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
    type Item = Result<(libc::nlmsghdr, &'a [u8]), NlError>;

    fn next(&mut self) -> Option<Self::Item> {
        let hdr_size = size_of::<libc::nlmsghdr>();
        if self.buf.len() < hdr_size {
            if !self.buf.is_empty() {
                self.buf = &[];
                return Some(Err(NlError::Malformed("truncated nlmsghdr")));
            }
            return None;
        }

        // SAFETY: `self.buf.len() >= size_of::<libc::nlmsghdr>()` is verified above and
        // `libc::nlmsghdr` is a plain-old-data C struct valid for any bit pattern.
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
            return Some(Err(NlError::Malformed("invalid nlmsg_len")));
        }

        let payload = &self.buf[hdr_size..msg_len];
        let step = align4(msg_len).min(self.buf.len());
        self.buf = &self.buf[step..];
        Some(Ok((hdr, payload)))
    }
}

/// Returns `true` when `seq` is one of the `count` numbers that start at `base`, with wrap-around.
pub const fn seq_in_range(seq: u32, base: u32, count: u32) -> bool {
    seq.wrapping_sub(base) < count
}

/// Iterates like [`NlMsgIter`] and skips messages whose `nlmsg_seq` is outside the range.
///
/// Parse errors pass through.
pub fn replies_in_range(
    buf: &[u8],
    base: u32,
    count: u32,
) -> impl Iterator<Item = Result<(libc::nlmsghdr, &[u8]), NlError>> {
    NlMsgIter::new(buf).filter(move |item| {
        item.as_ref()
            .map_or(true, |(hdr, _)| seq_in_range(hdr.nlmsg_seq, base, count))
    })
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
    type Item = Result<(u16, &'a [u8]), NlError>;

    fn next(&mut self) -> Option<Self::Item> {
        let hdr_size = size_of::<libc::nlattr>();
        if self.buf.len() < hdr_size {
            return None;
        }

        let nla_len = u16::from_ne_bytes([self.buf[0], self.buf[1]]) as usize;
        let nla_type = u16::from_ne_bytes([self.buf[2], self.buf[3]]) & NLA_TYPE_MASK;

        if nla_len < hdr_size || nla_len > self.buf.len() {
            self.buf = &[];
            return Some(Err(NlError::Malformed("invalid nla_len")));
        }

        let payload = &self.buf[hdr_size..nla_len];
        let step = align4(nla_len).min(self.buf.len());
        self.buf = &self.buf[step..];
        Some(Ok((nla_type, payload)))
    }
}

/// Decodes a NUL-terminated (or raw UTF-8) string from a Netlink attribute payload.
pub fn parse_cstr(bytes: &[u8]) -> Option<String> {
    if let Ok(cstr) = CStr::from_bytes_until_nul(bytes) {
        Some(cstr.to_string_lossy().into_owned())
    } else {
        std::str::from_utf8(bytes).ok().map(ToOwned::to_owned)
    }
}

/// Copies a `#[repr(C)]` plain-old-data struct from an unaligned byte slice.
///
/// # Safety
/// `T` must be a plain-old-data type for which any bit pattern is valid.
pub unsafe fn read_pod<T: Copy>(bytes: &[u8]) -> Result<T, NlError> {
    if bytes.len() < size_of::<T>() {
        return Err(NlError::Malformed("payload smaller than C struct"));
    }
    // SAFETY: Caller guarantees any bit pattern is valid for `T`, and `bytes.len() >= size_of::<T>()`.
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

/// Decodes an `NLMSG_ERROR` payload (bytes following the 16-byte `nlmsghdr`).
///
/// Layout of `payload`:
/// - `payload[0..4]`: `i32` error code (`0` = positive ACK, negative = `-errno`).
/// - `payload[4..]`: echoed request header (16 bytes if `NLM_F_CAPPED`, or full aligned request)
///   followed by optional `NETLINK_EXT_ACK` TLV attributes when `NLM_F_ACK_TLVS` is set.
pub fn parse_nlmsg_error(hdr: &libc::nlmsghdr, payload: &[u8]) -> Result<Option<ExtAck>, NlError> {
    // SAFETY: `i32` is valid for any 4-byte bit pattern.
    let err = unsafe { read_pod::<i32>(payload)? };
    if err == 0 {
        return Ok(None);
    }
    let errno = err.unsigned_abs() as i32;
    let (msg, offset) = parse_ext_ack(&payload[4..], hdr.nlmsg_flags);
    Ok(Some(ExtAck { errno, offset, msg }))
}

/// Decodes an `NLMSG_DONE` payload, which ends a dump with an `i32` result code.
///
/// Extended ACK attributes follow the code directly, without an echoed request header.
pub fn parse_nlmsg_done(hdr: &libc::nlmsghdr, payload: &[u8]) -> Result<Option<ExtAck>, NlError> {
    let Some(code) = payload.first_chunk::<4>() else {
        return Ok(None);
    };
    let code = i32::from_ne_bytes(*code);
    if code >= 0 {
        return Ok(None);
    }
    let (msg, offset) = if (hdr.nlmsg_flags & NLM_F_ACK_TLVS) != 0 {
        parse_ext_ack_attrs(&payload[4..])
    } else {
        (None, None)
    };
    Ok(Some(ExtAck {
        errno: code.unsigned_abs() as i32,
        offset,
        msg,
    }))
}

/// Parses `NETLINK_EXT_ACK` TLVs from the slice immediately following the 4-byte `nlmsgerr.error`.
pub fn parse_ext_ack(data: &[u8], flags: u16) -> (Option<String>, Option<u32>) {
    if (flags & NLM_F_ACK_TLVS) == 0 {
        return (None, None);
    }
    // With NETLINK_CAP_ACK (NLM_F_CAPPED), the kernel echoes only the 16-byte nlmsghdr
    // (whose nlmsg_len still holds the original uncapped length).
    // Otherwise it echoes the full aligned request message.
    let skip = if (flags & NLM_F_CAPPED) != 0 {
        size_of::<libc::nlmsghdr>()
    } else if data.len() >= 4 {
        let inner_len = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
        if inner_len > data.len() {
            return (None, None);
        }
        align4(inner_len)
    } else {
        return (None, None);
    };
    if data.len() < skip {
        return (None, None);
    }
    parse_ext_ack_attrs(&data[skip..])
}

fn parse_ext_ack_attrs(data: &[u8]) -> (Option<String>, Option<u32>) {
    let mut msg = None;
    let mut offset = None;
    for attr in NlaIter::new(data) {
        let Ok((atype, val)) = attr else {
            break;
        };
        match atype {
            NLMSGERR_ATTR_MSG => {
                if let Some(s) = parse_cstr(val)
                    && !s.is_empty()
                {
                    msg = Some(s);
                }
            }
            NLMSGERR_ATTR_OFFS if val.len() >= 4 => {
                offset = Some(u32::from_ne_bytes(val[..4].try_into().unwrap()));
            }
            _ => {}
        }
    }
    (msg, offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::{NLM_F_REQUEST, NLMSG_ERROR};
    use crate::msg::NlMsgBuilder;

    #[test]
    fn nlmsg_iter_parses_multiple_and_rejects_malformed() {
        let mut b = NlMsgBuilder::new();
        let s1 = b.begin_msg(1, NLM_F_REQUEST, 1, 0);
        b.put_attr_strz(1, "a");
        b.end_msg(s1);
        let s2 = b.begin_msg(2, NLM_F_REQUEST, 2, 0);
        b.put_u32_be(2, 99);
        b.end_msg(s2);
        let raw = b.into_vec();

        let items: Vec<_> = NlMsgIter::new(&raw).collect::<Result<_, _>>().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0.nlmsg_type, 1);
        assert_eq!(items[1].0.nlmsg_type, 2);

        // Edge: empty buffer yields no items.
        assert_eq!(NlMsgIter::new(&[]).count(), 0);

        // Negative: truncated header.
        let err = NlMsgIter::new(&[0u8; 8]).next().unwrap().unwrap_err();
        assert!(matches!(err, NlError::Malformed("truncated nlmsghdr")));

        // Negative: invalid nlmsg_len (< 16).
        let mut bad = [0u8; 16];
        bad[0..4].copy_from_slice(&4u32.to_ne_bytes());
        let err = NlMsgIter::new(&bad).next().unwrap().unwrap_err();
        assert!(matches!(err, NlError::Malformed("invalid nlmsg_len")));
    }

    #[test]
    fn nla_iter_and_helpers_triad() {
        let mut b = NlMsgBuilder::new();
        b.put_attr_strz(3, "eth0");
        b.put_u32_be(4, 1500);
        let raw = b.into_vec();

        let attrs: Vec<_> = NlaIter::new(&raw).collect::<Result<_, _>>().unwrap();
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].0, 3);
        assert_eq!(parse_cstr(attrs[0].1).as_deref(), Some("eth0"));
        assert_eq!(parse_cstr(b"no-nul").as_deref(), Some("no-nul"));
        assert_eq!(attrs[1].0, 4);

        // Negative: invalid nla_len (< 4).
        let bad_attr = [2u8, 0, 1, 0];
        let err = NlaIter::new(&bad_attr).next().unwrap().unwrap_err();
        assert!(matches!(err, NlError::Malformed("invalid nla_len")));

        // Negative: truncated read_pod.
        let res = unsafe { read_pod::<u32>(&[1, 2]) };
        assert!(matches!(res, Err(NlError::Malformed(_))));
    }

    #[test]
    fn parse_nlmsg_error_ack_capped_uncapped_and_truncated() {
        let hdr_capped = libc::nlmsghdr {
            nlmsg_len: 0,
            nlmsg_type: NLMSG_ERROR,
            nlmsg_flags: NLM_F_CAPPED | NLM_F_ACK_TLVS,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };

        // Happy path: positive ACK (err == 0).
        assert_eq!(
            parse_nlmsg_error(&hdr_capped, &0i32.to_ne_bytes()).unwrap(),
            None
        );

        // Happy path: capped ExtAck with msg + offset.
        let mut payload = Vec::new();
        payload.extend_from_slice(&(-libc::EINVAL).to_ne_bytes());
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
        payload.extend_from_slice(&[0u8; 3]);

        let ack = parse_nlmsg_error(&hdr_capped, &payload)
            .unwrap()
            .expect("expected ExtAck");
        assert_eq!(ack.errno, libc::EINVAL);
        assert_eq!(ack.offset, Some(104));
        assert_eq!(ack.msg.as_deref(), Some("bad attr"));

        // Edge: uncapped ExtAck (echoes 20-byte request, then msg TLV).
        let hdr_uncapped = libc::nlmsghdr {
            nlmsg_flags: NLM_F_ACK_TLVS,
            ..hdr_capped
        };
        let mut uncapped = Vec::new();
        uncapped.extend_from_slice(&(-libc::ENOENT).to_ne_bytes());
        uncapped.extend_from_slice(&20u32.to_ne_bytes());
        uncapped.extend_from_slice(&[0u8; 16]); // remaining 16 bytes of 20-byte echoed msg
        let msg2 = b"not found\0";
        uncapped.extend_from_slice(&((4 + msg2.len()) as u16).to_ne_bytes());
        uncapped.extend_from_slice(&NLMSGERR_ATTR_MSG.to_ne_bytes());
        uncapped.extend_from_slice(msg2);
        uncapped.extend_from_slice(&[0u8; 2]);
        let ack2 = parse_nlmsg_error(&hdr_uncapped, &uncapped)
            .unwrap()
            .expect("expected uncapped ExtAck");
        assert_eq!(ack2.errno, libc::ENOENT);
        assert_eq!(ack2.msg.as_deref(), Some("not found"));

        // Edge: missing NLM_F_ACK_TLVS returns msg=None.
        let hdr_no_tlvs = libc::nlmsghdr {
            nlmsg_flags: 0,
            ..hdr_capped
        };
        let ack3 = parse_nlmsg_error(&hdr_no_tlvs, &payload)
            .unwrap()
            .expect("expected errno-only ExtAck");
        assert_eq!(ack3.errno, libc::EINVAL);
        assert_eq!(ack3.msg, None);
        assert_eq!(ack3.offset, None);

        // Negative: truncated error payload (< 4 bytes).
        assert!(matches!(
            parse_nlmsg_error(&hdr_capped, &[0, 1]),
            Err(NlError::Malformed(_))
        ));

        // Negative: malformed huge inner_len must not overflow align4 on 32-bit targets.
        for huge_len in [u32::MAX, u32::MAX - 2] {
            let mut malformed = Vec::new();
            malformed.extend_from_slice(&huge_len.to_ne_bytes());
            malformed.extend_from_slice(&[0u8; 16]);
            assert_eq!(parse_ext_ack(&malformed, NLM_F_ACK_TLVS), (None, None));
        }
    }

    fn datagram(seqs: &[u32]) -> Vec<u8> {
        let mut b = NlMsgBuilder::new();
        for &seq in seqs {
            let start = b.begin_msg(NLMSG_ERROR, 0, seq, 0);
            b.put_bytes(&0i32.to_ne_bytes());
            b.end_msg(start);
        }
        b.into_vec()
    }

    fn seqs_in_range(buf: &[u8], base: u32, count: u32) -> Vec<u32> {
        replies_in_range(buf, base, count)
            .map(|r| r.expect("well-formed").0.nlmsg_seq)
            .collect()
    }

    #[test]
    fn replies_in_range_skips_foreign_numbers_and_wraps() {
        let buf = datagram(&[4, 5, 6, 7]);
        assert_eq!(seqs_in_range(&buf, 5, 2), [5, 6]);
        assert!(seqs_in_range(&buf, 5, 0).is_empty());

        let wrapped = datagram(&[u32::MAX - 1, u32::MAX, 0, 1, 2]);
        assert_eq!(seqs_in_range(&wrapped, u32::MAX, 3), [u32::MAX, 0, 1]);
    }

    #[test]
    fn replies_in_range_passes_parse_errors_through() {
        let mut buf = datagram(&[1]);
        buf.extend_from_slice(&[0xFF; 3]);
        let items: Vec<_> = replies_in_range(&buf, 1, 1).collect();
        assert_eq!(items.len(), 2);
        assert!(matches!(items[1], Err(NlError::Malformed(_))));
    }

    fn done(flags: u16, payload: &[u8]) -> Option<ExtAck> {
        let hdr = libc::nlmsghdr {
            nlmsg_len: 16 + payload.len() as u32,
            nlmsg_type: crate::consts::NLMSG_DONE,
            nlmsg_flags: flags,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };
        parse_nlmsg_done(&hdr, payload).expect("decodable NLMSG_DONE")
    }

    #[test]
    fn parse_nlmsg_done_reads_code_and_ext_ack() {
        assert_eq!(done(0, &0i32.to_ne_bytes()), None);
        assert_eq!(done(0, &[]), None);
        assert_eq!(done(0, &[0xFF, 0xFF]), None);

        let bare = done(0, &(-libc::EINTR).to_ne_bytes()).expect("negative code is an error");
        assert_eq!((bare.errno, bare.msg), (libc::EINTR, None));

        let mut payload = (-libc::EINVAL).to_ne_bytes().to_vec();
        let mut b = NlMsgBuilder::new();
        b.put_attr_strz(NLMSGERR_ATTR_MSG, "bad header");
        payload.extend_from_slice(&b.into_vec());
        let ack = done(NLM_F_ACK_TLVS, &payload).expect("error with ext ack");
        assert_eq!(ack.errno, libc::EINVAL);
        assert_eq!(ack.msg.as_deref(), Some("bad header"));
    }
}
