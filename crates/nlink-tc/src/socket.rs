use std::mem::{size_of, zeroed};
use tokio::sync::Mutex;

use nlink_core::{
    AsyncNetlinkSocket, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, NLM_F_REQUEST,
    NLMSG_DONE, NLMSG_ERROR, NetlinkPod, NlError, NlMsgBuilder, NlMsgIter, NlaIter, SocketConfig,
    parse_cstr, parse_nlmsg_done, parse_nlmsg_error, read_pod, replies_in_range,
};

use crate::error::TcError;
use crate::htb::{
    HtbClassSpec, TC_H_MAJOR_1, TC_H_ROOT, TCA_HTB_CEIL64, TCA_HTB_CTAB, TCA_HTB_INIT,
    TCA_HTB_PARMS, TCA_HTB_RATE64, TCA_HTB_RTAB, TcHtbGlob, compute_htb_class,
};

// TCA / IFLA attribute constants from linux/rtnetlink.h and linux/pkt_sched.h
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;

/// Deletions per datagram. The kernel queues 1 ACK for each before the first `recv`, and
/// `net.core.rmem_max` limits the queue: 500 ACKs already overflow it with the default limit.
const DELETE_CHUNK: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub ifindex: u32,
    pub name: String,
    pub is_up: bool,
    pub mtu: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtbObservedClass {
    pub class_id: u16,
    pub parent_class_id: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcEvent {
    LinkUpdated(LinkInfo),
    LinkDeleted {
        ifindex: u32,
        name: Option<String>,
    },
    QdiscChanged {
        ifindex: u32,
        handle: u32,
        kind: String,
    },
    QdiscDeleted {
        ifindex: u32,
        handle: u32,
    },
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TcMsg {
    pub tcm_family: u8,
    pub _pad1: u8,
    pub _pad2: u16,
    pub tcm_ifindex: i32,
    pub tcm_handle: u32,
    pub tcm_parent: u32,
    pub tcm_info: u32,
}

// SAFETY: `#[repr(C)]` with explicit padding fields, so the fields fill all 20 bytes.
unsafe impl NetlinkPod for TcMsg {}
const _: () = assert!(size_of::<TcMsg>() == 20);

/// Request/Response `NETLINK_ROUTE` socket for managing links, qdiscs, and HTB classes.
pub struct TcSocket {
    sock: AsyncNetlinkSocket,
    io_lock: Mutex<()>,
}

impl TcSocket {
    pub fn connect() -> Result<Self, TcError> {
        let sock = AsyncNetlinkSocket::open(
            libc::NETLINK_ROUTE,
            SocketConfig::request().with_rcvbuf(1024 * 1024),
        )?;
        Ok(Self {
            sock,
            io_lock: Mutex::new(()),
        })
    }

    fn next_seq(&self) -> u32 {
        self.sock.next_seq()
    }

    /// Discards everything that an earlier request left in the receive queue.
    ///
    /// Each read also advances an abandoned dump, which otherwise blocks new dumps with `EBUSY`.
    /// Call with `io_lock` held, before the next `send`.
    fn drain(&self) -> Result<(), TcError> {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match self.sock.try_recv(&mut buf) {
                Ok(Some(_)) | Err(NlError::Overrun) => {}
                Ok(None) => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        }
    }

    /// Sends `count` messages with `NLM_F_ACK`, numbered from `base_seq`, and awaits all ACKs.
    async fn execute_ack_batch(
        &self,
        payload: &[u8],
        base_seq: u32,
        count: u32,
    ) -> Result<(), TcError> {
        let _guard = self.io_lock.lock().await;
        self.drain()?;
        self.sock.send(payload).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut acks_received = 0;
        let mut first_err: Option<TcError> = None;

        while acks_received < count {
            // An overrun returns here at once, because dropped ACKs never arrive.
            let n = self.sock.recv(&mut buf).await?;
            for item in replies_in_range(&buf[..n], base_seq, count) {
                let (hdr, msg_payload) = item?;
                if hdr.nlmsg_type == NLMSG_ERROR {
                    let ext_ack = parse_nlmsg_error(&hdr, msg_payload)?;
                    acks_received += 1;
                    if let Some(ack) = ext_ack
                        && first_err.is_none()
                    {
                        first_err = Some(TcError::from_ext_ack(ack));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    /// Queries link state by interface name (`RTM_GETLINK`).
    pub async fn get_link_by_name(&self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        let _guard = self.io_lock.lock().await;
        self.drain()?;
        let seq = self.next_seq();

        let mut b = NlMsgBuilder::with_capacity(128);
        let msg = b.begin_msg(libc::RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, seq, 0);
        let ifi: libc::ifinfomsg = unsafe { zeroed() };
        b.put_pod(&ifi);
        b.put_attr_strz(IFLA_IFNAME, name);
        b.end_msg(msg);

        self.sock.send(&b.into_vec()).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut result: Option<LinkInfo> = None;

        loop {
            let n = self.sock.recv(&mut buf).await?;
            for item in replies_in_range(&buf[..n], seq, 1) {
                let (hdr, payload) = item?;
                match hdr.nlmsg_type {
                    NLMSG_ERROR => match parse_nlmsg_error(&hdr, payload)? {
                        None => return Ok(result),
                        Some(ack) if ack.errno == libc::ENODEV => return Ok(None),
                        Some(ack) => return Err(TcError::from_ext_ack(ack)),
                    },
                    x if x == libc::RTM_NEWLINK => {
                        result = Some(parse_link_msg(payload)?);
                    }
                    _ => {}
                }
            }
        }
    }

    /// Idempotently attaches a root `htb 1: default <default_minor>` qdisc to the interface.
    pub async fn ensure_htb_root(&self, ifindex: u32, default_minor: u16) -> Result<(), TcError> {
        if self.has_htb_root(ifindex).await? {
            return Ok(());
        }

        let seq = self.next_seq();
        let mut b = NlMsgBuilder::with_capacity(256);
        let msg = b.begin_msg(
            libc::RTM_NEWQDISC,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
            0,
        );

        let tcm = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_ifindex: ifindex as i32,
            tcm_handle: TC_H_MAJOR_1,
            tcm_parent: TC_H_ROOT,
            ..TcMsg::default()
        };
        b.put_pod(&tcm);

        b.put_attr_strz(TCA_KIND, "htb");
        let opts = b.begin_nested(TCA_OPTIONS);
        let glob = TcHtbGlob::new(default_minor);
        b.put_attr_pod(TCA_HTB_INIT, &glob);
        b.end_nested(opts);
        b.end_msg(msg);

        match self.execute_ack_batch(&b.into_vec(), seq, 1).await {
            Ok(()) => Ok(()),
            Err(TcError::Kernel { code, .. })
                if code == libc::EINVAL && self.has_htb_root(ifindex).await? =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Checks whether a root `htb 1:` qdisc is installed on the interface.
    pub async fn has_htb_root(&self, ifindex: u32) -> Result<bool, TcError> {
        let _guard = self.io_lock.lock().await;
        self.drain()?;
        let seq = self.next_seq();

        let mut b = NlMsgBuilder::with_capacity(96);
        let msg = b.begin_msg(libc::RTM_GETQDISC, NLM_F_REQUEST | NLM_F_DUMP, seq, 0);
        let tcm = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_ifindex: ifindex as i32,
            ..TcMsg::default()
        };
        b.put_pod(&tcm);
        b.end_msg(msg);

        self.sock.send(&b.into_vec()).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut found = false;

        loop {
            let n = self.sock.recv(&mut buf).await?;
            for item in replies_in_range(&buf[..n], seq, 1) {
                let (hdr, payload) = item?;
                match hdr.nlmsg_type {
                    NLMSG_DONE => {
                        if let Some(ack) = parse_nlmsg_done(&hdr, payload)? {
                            return Err(TcError::from_ext_ack(ack));
                        }
                        return Ok(found);
                    }
                    NLMSG_ERROR => {
                        if let Some(ack) = parse_nlmsg_error(&hdr, payload)? {
                            return Err(TcError::from_ext_ack(ack));
                        }
                        return Ok(found);
                    }
                    x if x == libc::RTM_NEWQDISC => {
                        let tcm = unsafe { read_pod::<TcMsg>(payload)? };
                        if tcm.tcm_ifindex as u32 == ifindex
                            && tcm.tcm_parent == TC_H_ROOT
                            && tcm.tcm_handle == TC_H_MAJOR_1
                        {
                            let attrs = &payload[size_of::<TcMsg>()..];
                            for attr in NlaIter::new(attrs) {
                                let (t, val) = attr?;
                                if t == TCA_KIND && parse_cstr(val).as_deref() == Some("htb") {
                                    found = true;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn append_htb_class_msg(
        b: &mut NlMsgBuilder,
        seq: u32,
        ifindex: u32,
        spec: &HtbClassSpec,
        computed: &crate::htb::ComputedHtbClass,
    ) {
        let class_handle = TC_H_MAJOR_1 | (spec.class_id as u32);
        let parent_handle = spec
            .parent_class_id
            .map_or(TC_H_MAJOR_1, |pid| TC_H_MAJOR_1 | u32::from(pid));

        let msg = b.begin_msg(
            libc::RTM_NEWTCLASS,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
            0,
        );
        let tcm = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_ifindex: ifindex as i32,
            tcm_parent: parent_handle,
            tcm_handle: class_handle,
            ..TcMsg::default()
        };
        b.put_pod(&tcm);

        b.put_attr_strz(TCA_KIND, "htb");
        let opts = b.begin_nested(TCA_OPTIONS);
        b.put_attr_pod(TCA_HTB_PARMS, &computed.opt);
        b.put_attr_pod(TCA_HTB_RTAB, &computed.rtab);
        b.put_attr_pod(TCA_HTB_CTAB, &computed.ctab);
        if let Some(r64) = computed.rate64 {
            b.put_attr_pod(TCA_HTB_RATE64, &r64);
        }
        if let Some(c64) = computed.ceil64 {
            b.put_attr_pod(TCA_HTB_CEIL64, &c64);
        }
        b.end_nested(opts);
        b.end_msg(msg);
    }

    /// Creates or updates an inner HTB parent class `1:<class_id>` without attaching `fq_codel`.
    pub async fn upsert_htb_parent_class(
        &self,
        ifindex: u32,
        spec: HtbClassSpec,
    ) -> Result<(), TcError> {
        if spec.class_id == 0xFFFF {
            return Err(TcError::InvalidClassId(spec.class_id));
        }
        let computed = compute_htb_class(&spec)?;
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::with_capacity(2304);
        Self::append_htb_class_msg(&mut b, seq, ifindex, &spec, &computed);
        self.execute_ack_batch(&b.into_vec(), seq, 1).await
    }

    /// Creates or updates class `1:<class_id>` and attaches a leaf `fq_codel` qdisc in one batch.
    pub async fn upsert_htb_class(&self, ifindex: u32, spec: HtbClassSpec) -> Result<(), TcError> {
        let computed = compute_htb_class(&spec)?;
        let class_handle = TC_H_MAJOR_1 | (spec.class_id as u32);

        let seq1 = self.sock.alloc_seq_range(2);
        let seq2 = seq1.wrapping_add(1);
        let mut b = NlMsgBuilder::with_capacity(2560);

        // 1. RTM_NEWTCLASS (1:<class_id> under parent 1: or 1:<parent_class_id>)
        Self::append_htb_class_msg(&mut b, seq1, ifindex, &spec, &computed);

        // 2. RTM_NEWQDISC (leaf fq_codel under parent 1:<class_id>)
        let msg2 = b.begin_msg(
            libc::RTM_NEWQDISC,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            seq2,
            0,
        );
        let tcm2 = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_ifindex: ifindex as i32,
            tcm_parent: class_handle,
            tcm_handle: 0, // auto-assigned by kernel
            ..TcMsg::default()
        };
        b.put_pod(&tcm2);
        b.put_attr_strz(TCA_KIND, "fq_codel");
        b.end_msg(msg2);

        self.execute_ack_batch(&b.into_vec(), seq1, 2).await
    }

    /// Deletes class `1:<class_id>` (along with its child `fq_codel`), regardless of its parent.
    pub async fn delete_htb_class(&self, ifindex: u32, class_id: u16) -> Result<(), TcError> {
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::with_capacity(96);
        let msg = b.begin_msg(libc::RTM_DELTCLASS, NLM_F_REQUEST | NLM_F_ACK, seq, 0);

        let tcm = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_ifindex: ifindex as i32,
            tcm_parent: 0,
            tcm_handle: TC_H_MAJOR_1 | (class_id as u32),
            ..TcMsg::default()
        };
        b.put_pod(&tcm);
        b.end_msg(msg);

        self.execute_ack_batch(&b.into_vec(), seq, 1).await
    }

    /// Batch-deletes multiple classes on an interface, in the order of `class_ids`.
    ///
    /// The requests go out in datagrams of up to 128 messages, so another task can run between
    /// 2 datagrams. A [`TcError::Kernel`] does not stop the batch: the remaining classes are
    /// still deleted, and the first such error returns at the end. Any other error returns at
    /// once, and the classes of later datagrams stay.
    pub async fn delete_htb_classes_batch(
        &self,
        ifindex: u32,
        class_ids: &[u16],
    ) -> Result<(), TcError> {
        let mut first_err = None;
        for chunk in class_ids.chunks(DELETE_CHUNK) {
            match self.delete_htb_classes_chunk(ifindex, chunk).await {
                Ok(()) => {}
                Err(err @ TcError::Kernel { .. }) => {
                    first_err.get_or_insert(err);
                }
                Err(err) => return Err(err),
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Deletes up to [`DELETE_CHUNK`] classes with 1 datagram.
    async fn delete_htb_classes_chunk(
        &self,
        ifindex: u32,
        class_ids: &[u16],
    ) -> Result<(), TcError> {
        let mut b = NlMsgBuilder::with_capacity(class_ids.len() * 64);
        let count = class_ids.len() as u32;
        let base_seq = self.sock.alloc_seq_range(count);
        for (offset, &cid) in (0u32..).zip(class_ids) {
            let seq = base_seq.wrapping_add(offset);
            let msg = b.begin_msg(libc::RTM_DELTCLASS, NLM_F_REQUEST | NLM_F_ACK, seq, 0);
            let tcm = TcMsg {
                tcm_family: libc::AF_UNSPEC as u8,
                tcm_ifindex: ifindex as i32,
                tcm_parent: 0,
                tcm_handle: TC_H_MAJOR_1 | (cid as u32),
                ..TcMsg::default()
            };
            b.put_pod(&tcm);
            b.end_msg(msg);
        }
        self.execute_ack_batch(&b.into_vec(), base_seq, count).await
    }

    /// Returns all minor `class_id` values directly under `1:` (`1..=0xFFFE`) on the interface.
    pub async fn dump_htb_classes(&self, ifindex: u32) -> Result<Vec<u16>, TcError> {
        let observed = self.dump_htb_classes_with_parent(ifindex).await?;
        Ok(observed
            .into_iter()
            .filter(|c| c.parent_class_id.is_none() && (1..=0xFFFE).contains(&c.class_id))
            .map(|c| c.class_id)
            .collect())
    }

    /// Returns all HTB classes under `1:` together with their optional parent minor ID (`RTM_GETTCLASS`).
    pub async fn dump_htb_classes_with_parent(
        &self,
        ifindex: u32,
    ) -> Result<Vec<HtbObservedClass>, TcError> {
        let _guard = self.io_lock.lock().await;
        self.drain()?;
        let seq = self.next_seq();

        let mut b = NlMsgBuilder::with_capacity(96);
        let msg = b.begin_msg(libc::RTM_GETTCLASS, NLM_F_REQUEST | NLM_F_DUMP, seq, 0);
        let tcm = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_ifindex: ifindex as i32,
            ..TcMsg::default()
        };
        b.put_pod(&tcm);
        b.end_msg(msg);

        self.sock.send(&b.into_vec()).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut classes = Vec::new();

        loop {
            let n = self.sock.recv(&mut buf).await?;
            for item in replies_in_range(&buf[..n], seq, 1) {
                let (hdr, payload) = item?;
                match hdr.nlmsg_type {
                    NLMSG_DONE => {
                        if let Some(ack) = parse_nlmsg_done(&hdr, payload)? {
                            return Err(TcError::from_ext_ack(ack));
                        }
                        return Ok(classes);
                    }
                    NLMSG_ERROR => {
                        if let Some(ack) = parse_nlmsg_error(&hdr, payload)? {
                            return Err(TcError::from_ext_ack(ack));
                        }
                        return Ok(classes);
                    }
                    x if x == libc::RTM_NEWTCLASS => {
                        let tcm = unsafe { read_pod::<TcMsg>(payload)? };
                        if tcm.tcm_ifindex as u32 == ifindex
                            && (tcm.tcm_handle & 0xFFFF_0000) == TC_H_MAJOR_1
                        {
                            let parent_class_id =
                                if tcm.tcm_parent == TC_H_MAJOR_1 || tcm.tcm_parent == TC_H_ROOT {
                                    Some(None)
                                } else if (tcm.tcm_parent & 0xFFFF_0000) == TC_H_MAJOR_1 {
                                    let p = (tcm.tcm_parent & 0xFFFF) as u16;
                                    (p != 0).then_some(Some(p))
                                } else {
                                    None
                                };
                            if let Some(parent_class_id) = parent_class_id {
                                let minor = (tcm.tcm_handle & 0xFFFF) as u16;
                                if minor >= 1 {
                                    classes.push(HtbObservedClass {
                                        class_id: minor,
                                        parent_class_id,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Multicast `NETLINK_ROUTE` socket subscribed to `RTMGRP_LINK | RTMGRP_TC`.
pub struct TcMonitor {
    sock: AsyncNetlinkSocket,
    pending: Vec<TcEvent>,
    cursor: usize,
    buf: Vec<u8>,
}

impl TcMonitor {
    pub fn connect() -> Result<Self, TcError> {
        let groups = (libc::RTMGRP_LINK | libc::RTMGRP_TC) as u32;
        let sock = AsyncNetlinkSocket::open(
            libc::NETLINK_ROUTE,
            SocketConfig::monitor(groups, 2 * 1024 * 1024),
        )?;
        Ok(Self {
            sock,
            pending: Vec::new(),
            cursor: 0,
            buf: vec![0u8; 32 * 1024],
        })
    }

    pub async fn next_event(&mut self) -> Result<TcEvent, TcError> {
        loop {
            if self.cursor < self.pending.len() {
                let ev = self.pending[self.cursor].clone();
                self.cursor += 1;
                if self.cursor == self.pending.len() {
                    self.pending.clear();
                    self.cursor = 0;
                }
                return Ok(ev);
            }

            let n = self.sock.recv(&mut self.buf).await?;

            for item in NlMsgIter::new(&self.buf[..n]) {
                let (hdr, payload) = item?;
                match hdr.nlmsg_type {
                    x if x == libc::RTM_NEWLINK => {
                        let info = parse_link_msg(payload)?;
                        self.pending.push(TcEvent::LinkUpdated(info));
                    }
                    x if x == libc::RTM_DELLINK => {
                        let info = parse_link_msg(payload)?;
                        self.pending.push(TcEvent::LinkDeleted {
                            ifindex: info.ifindex,
                            name: (!info.name.is_empty()).then_some(info.name),
                        });
                    }
                    x if x == libc::RTM_NEWQDISC => {
                        let tcm = unsafe { read_pod::<TcMsg>(payload)? };
                        let mut kind = String::new();
                        for attr in NlaIter::new(&payload[size_of::<TcMsg>()..]) {
                            let (t, val) = attr?;
                            if t == TCA_KIND {
                                kind = parse_cstr(val).unwrap_or_default();
                            }
                        }
                        self.pending.push(TcEvent::QdiscChanged {
                            ifindex: tcm.tcm_ifindex as u32,
                            handle: tcm.tcm_handle,
                            kind,
                        });
                    }
                    x if x == libc::RTM_DELQDISC => {
                        let tcm = unsafe { read_pod::<TcMsg>(payload)? };
                        self.pending.push(TcEvent::QdiscDeleted {
                            ifindex: tcm.tcm_ifindex as u32,
                            handle: tcm.tcm_handle,
                        });
                    }
                    _ => {}
                }
            }
        }
    }
}

fn parse_link_msg(payload: &[u8]) -> Result<LinkInfo, TcError> {
    let ifi = unsafe { read_pod::<libc::ifinfomsg>(payload)? };
    let attrs = &payload[size_of::<libc::ifinfomsg>()..];
    let mut name = String::new();
    let mut mtu: u32 = 1500;
    for attr in NlaIter::new(attrs) {
        let (t, val) = attr?;
        if t == IFLA_IFNAME {
            name = parse_cstr(val).unwrap_or_default();
        } else if t == IFLA_MTU {
            mtu = unsafe { read_pod::<u32>(val)? };
        }
    }
    Ok(LinkInfo {
        ifindex: ifi.ifi_index as u32,
        name,
        is_up: (ifi.ifi_flags & libc::IFF_UP as u32) != 0,
        mtu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_link_payload(
        ifindex: i32,
        flags: u32,
        name: &str,
        mtu_bytes: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut b = NlMsgBuilder::with_capacity(128);
        let mut ifi: libc::ifinfomsg = unsafe { zeroed() };
        ifi.ifi_index = ifindex;
        ifi.ifi_flags = flags;
        b.put_pod(&ifi);
        b.put_attr_strz(IFLA_IFNAME, name);
        if let Some(mtu) = mtu_bytes {
            b.put_attr(IFLA_MTU, mtu);
        }
        b.into_vec()
    }

    /// Sends a request and leaves its reply queued, as a cancelled operation does.
    async fn abandon_request(sock: &TcSocket, msg_type: u16, flags: u16, payload: &[u8]) {
        let mut b = NlMsgBuilder::with_capacity(64);
        let msg = b.begin_msg(msg_type, flags, 1000, 0);
        b.put_bytes(payload);
        b.end_msg(msg);
        sock.sock.send(&b.into_vec()).await.expect("send");
    }

    #[tokio::test]
    async fn stale_error_reply_is_not_taken_by_the_next_request() {
        let sock = TcSocket::connect().expect("AF_NETLINK socket opens without root");
        // Deleting a class that does not exist on `lo` fails with or without privileges.
        let mut tcm = [0u8; size_of::<TcMsg>()];
        tcm[4..8].copy_from_slice(&1i32.to_ne_bytes());
        abandon_request(&sock, libc::RTM_DELTCLASS, NLM_F_REQUEST | NLM_F_ACK, &tcm).await;

        let lo = sock.get_link_by_name("lo").await.expect("own reply only");
        assert_eq!(lo.expect("loopback exists").name, "lo");
    }

    #[tokio::test]
    async fn abandoned_dump_is_finished_before_the_next_request() {
        let sock = TcSocket::connect().expect("AF_NETLINK socket opens without root");
        let ifi = [0u8; size_of::<libc::ifinfomsg>()];
        abandon_request(&sock, libc::RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &ifi).await;

        assert!(!sock.has_htb_root(1).await.expect("no EBUSY"));
    }

    #[test]
    fn parse_link_msg_reads_mtu_and_defaults() {
        let with_mtu = build_link_payload(
            7,
            libc::IFF_UP as u32,
            "pppoe-wan",
            Some(&1492u32.to_ne_bytes()),
        );
        let info = parse_link_msg(&with_mtu).expect("valid IFLA_MTU must parse");
        assert_eq!(info.ifindex, 7);
        assert_eq!(info.name, "pppoe-wan");
        assert!(info.is_up);
        assert_eq!(info.mtu, 1492);

        let without_mtu = build_link_payload(8, 0, "eth0", None);
        let info_default = parse_link_msg(&without_mtu).expect("missing IFLA_MTU must default");
        assert_eq!(info_default.mtu, 1500);
        assert!(!info_default.is_up);
    }

    #[test]
    fn parse_link_msg_rejects_truncated_mtu() {
        let truncated = build_link_payload(9, libc::IFF_UP as u32, "wg0", Some(&[0x58, 0x05]));
        assert!(matches!(
            parse_link_msg(&truncated),
            Err(TcError::Malformed(_))
        ));
    }
}
