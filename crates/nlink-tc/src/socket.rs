use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;

use crate::error::TcError;
use crate::htb::{
    HtbClassSpec, TC_H_MAJOR_1, TC_H_ROOT, TCA_HTB_CEIL64, TCA_HTB_CTAB, TCA_HTB_INIT,
    TCA_HTB_PARMS, TCA_HTB_RATE64, TCA_HTB_RTAB, TcHtbGlob, compute_htb_class,
};
use crate::netlink::{
    IFLA_IFNAME, IFLA_MTU, NlMsgBuilder, NlMsgIter, NlaIter, TCA_KIND, TCA_OPTIONS, parse_cstr,
    read_pod,
};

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

fn open_rtnetlink_socket(groups: u32, rcvbuf_bytes: i32) -> io::Result<AsyncFd<OwnedFd>> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let optval: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_EXT_ACK,
            (&optval as *const libc::c_int) as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&rcvbuf_bytes as *const libc::c_int) as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_pid = 0;
    addr.nl_groups = groups;

    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl) as *const libc::sockaddr,
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `owned` is a valid, open file descriptor that remains open and
    // returns the same raw fd for the entire lifetime of the `AsyncFd`.
    Ok(unsafe { AsyncFd::register(owned) }?)
}

/// Request/Response `NETLINK_ROUTE` socket for managing links, qdiscs, and HTB classes.
pub struct TcSocket {
    fd: AsyncFd<OwnedFd>,
    seq: AtomicU32,
    io_lock: Mutex<()>,
}

impl TcSocket {
    pub fn connect() -> Result<Self, TcError> {
        let fd = open_rtnetlink_socket(0, 1024 * 1024)?;
        Ok(Self {
            fd,
            seq: AtomicU32::new(1),
            io_lock: Mutex::new(()),
        })
    }

    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    async fn send_bytes(&self, payload: &[u8]) -> Result<(), TcError> {
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| {
                let rc = unsafe {
                    libc::send(
                        inner.get_ref().as_raw_fd(),
                        payload.as_ptr() as *const libc::c_void,
                        payload.len(),
                        0,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            }) {
                Ok(res) => {
                    res?;
                    return Ok(());
                }
                Err(_would_block) => continue,
            }
        }
    }

    async fn recv_bytes(&self, buf: &mut [u8]) -> Result<usize, TcError> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                let rc = unsafe {
                    libc::recv(
                        inner.get_ref().as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            }) {
                Ok(res) => return res.map_err(TcError::from),
                Err(_would_block) => continue,
            }
        }
    }

    /// Sends a buffer of 1 or more `nlmsghdr` messages (with `NLM_F_ACK`) and awaits all ACKs.
    async fn execute_ack_batch(&self, payload: &[u8], expected_acks: usize) -> Result<(), TcError> {
        let _guard = self.io_lock.lock().await;
        self.send_bytes(payload).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut acks_received = 0usize;
        let mut first_err: Option<TcError> = None;

        while acks_received < expected_acks {
            let n = self.recv_bytes(&mut buf).await?;
            for item in NlMsgIter::new(&buf[..n]) {
                let (hdr, msg_payload) = item?;
                if hdr.nlmsg_type == libc::NLMSG_ERROR as u16 {
                    let err_code = unsafe { read_pod::<i32>(msg_payload)? };
                    acks_received += 1;
                    if err_code != 0 && first_err.is_none() {
                        first_err = Some(TcError::from_errno(err_code));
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
        let seq = self.next_seq();

        let mut b = NlMsgBuilder::with_capacity(128);
        let msg = b.begin_msg(
            libc::RTM_GETLINK,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
            seq,
            0,
        );
        let ifi: libc::ifinfomsg = unsafe { zeroed() };
        b.put_pod(&ifi);
        b.put_attr_strz(IFLA_IFNAME, name);
        b.end_msg(msg);

        self.send_bytes(&b.into_vec()).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut result: Option<LinkInfo> = None;

        loop {
            let n = self.recv_bytes(&mut buf).await?;
            for item in NlMsgIter::new(&buf[..n]) {
                let (hdr, payload) = item?;
                match hdr.nlmsg_type as i32 {
                    x if x == libc::NLMSG_ERROR => {
                        let code = unsafe { read_pod::<i32>(payload)? };
                        if code == 0 {
                            return Ok(result);
                        } else if code.abs() == libc::ENODEV {
                            return Ok(None);
                        } else {
                            return Err(TcError::from_errno(code));
                        }
                    }
                    x if x == libc::RTM_NEWLINK as i32 => {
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
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE)
                as u16,
            seq,
            0,
        );

        let mut tcm: TcMsg = unsafe { zeroed() };
        tcm.tcm_family = libc::AF_UNSPEC as u8;
        tcm.tcm_ifindex = ifindex as i32;
        tcm.tcm_handle = TC_H_MAJOR_1;
        tcm.tcm_parent = TC_H_ROOT;
        b.put_pod(&tcm);

        b.put_attr_strz(TCA_KIND, "htb");
        let opts = b.begin_nested(TCA_OPTIONS);
        let glob = TcHtbGlob::new(default_minor);
        b.put_attr_pod(TCA_HTB_INIT, &glob);
        b.end_nested(opts);
        b.end_msg(msg);

        match self.execute_ack_batch(&b.into_vec(), 1).await {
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
        let seq = self.next_seq();

        let mut b = NlMsgBuilder::with_capacity(96);
        let msg = b.begin_msg(
            libc::RTM_GETQDISC,
            (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
            seq,
            0,
        );
        let mut tcm: TcMsg = unsafe { zeroed() };
        tcm.tcm_family = libc::AF_UNSPEC as u8;
        tcm.tcm_ifindex = ifindex as i32;
        b.put_pod(&tcm);
        b.end_msg(msg);

        self.send_bytes(&b.into_vec()).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut found = false;

        loop {
            let n = self.recv_bytes(&mut buf).await?;
            for item in NlMsgIter::new(&buf[..n]) {
                let (hdr, payload) = item?;
                match hdr.nlmsg_type as i32 {
                    x if x == libc::NLMSG_DONE => return Ok(found),
                    x if x == libc::NLMSG_ERROR => {
                        let code = unsafe { read_pod::<i32>(payload)? };
                        if code != 0 {
                            return Err(TcError::from_errno(code));
                        }
                        return Ok(found);
                    }
                    x if x == libc::RTM_NEWQDISC as i32 => {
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
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE)
                as u16,
            seq,
            0,
        );
        let mut tcm: TcMsg = unsafe { zeroed() };
        tcm.tcm_family = libc::AF_UNSPEC as u8;
        tcm.tcm_ifindex = ifindex as i32;
        tcm.tcm_parent = parent_handle;
        tcm.tcm_handle = class_handle;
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
        self.execute_ack_batch(&b.into_vec(), 1).await
    }

    /// Creates or updates class `1:<class_id>` and attaches a leaf `fq_codel` qdisc in one batch.
    pub async fn upsert_htb_class(&self, ifindex: u32, spec: HtbClassSpec) -> Result<(), TcError> {
        let computed = compute_htb_class(&spec)?;
        let class_handle = TC_H_MAJOR_1 | (spec.class_id as u32);

        let seq1 = self.next_seq();
        let seq2 = self.next_seq();
        let mut b = NlMsgBuilder::with_capacity(2560);

        // 1. RTM_NEWTCLASS (1:<class_id> under parent 1: or 1:<parent_class_id>)
        Self::append_htb_class_msg(&mut b, seq1, ifindex, &spec, &computed);

        // 2. RTM_NEWQDISC (leaf fq_codel under parent 1:<class_id>)
        let msg2 = b.begin_msg(
            libc::RTM_NEWQDISC,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE)
                as u16,
            seq2,
            0,
        );
        let mut tcm2: TcMsg = unsafe { zeroed() };
        tcm2.tcm_family = libc::AF_UNSPEC as u8;
        tcm2.tcm_ifindex = ifindex as i32;
        tcm2.tcm_parent = class_handle;
        tcm2.tcm_handle = 0; // auto-assigned by kernel
        b.put_pod(&tcm2);
        b.put_attr_strz(TCA_KIND, "fq_codel");
        b.end_msg(msg2);

        self.execute_ack_batch(&b.into_vec(), 2).await
    }

    /// Deletes class `1:<class_id>` (along with its child `fq_codel`), regardless of its parent.
    pub async fn delete_htb_class(&self, ifindex: u32, class_id: u16) -> Result<(), TcError> {
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::with_capacity(96);
        let msg = b.begin_msg(
            libc::RTM_DELTCLASS,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
            seq,
            0,
        );

        let mut tcm: TcMsg = unsafe { zeroed() };
        tcm.tcm_family = libc::AF_UNSPEC as u8;
        tcm.tcm_ifindex = ifindex as i32;
        tcm.tcm_parent = 0;
        tcm.tcm_handle = TC_H_MAJOR_1 | (class_id as u32);
        b.put_pod(&tcm);
        b.end_msg(msg);

        self.execute_ack_batch(&b.into_vec(), 1).await
    }

    /// Batch-deletes multiple classes on an interface in a single `send()` syscall.
    pub async fn delete_htb_classes_batch(
        &self,
        ifindex: u32,
        class_ids: &[u16],
    ) -> Result<(), TcError> {
        if class_ids.is_empty() {
            return Ok(());
        }
        let mut b = NlMsgBuilder::with_capacity(class_ids.len() * 64);
        for &cid in class_ids {
            let seq = self.next_seq();
            let msg = b.begin_msg(
                libc::RTM_DELTCLASS,
                (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
                seq,
                0,
            );
            let mut tcm: TcMsg = unsafe { zeroed() };
            tcm.tcm_family = libc::AF_UNSPEC as u8;
            tcm.tcm_ifindex = ifindex as i32;
            tcm.tcm_parent = 0;
            tcm.tcm_handle = TC_H_MAJOR_1 | (cid as u32);
            b.put_pod(&tcm);
            b.end_msg(msg);
        }
        self.execute_ack_batch(&b.into_vec(), class_ids.len()).await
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
        let seq = self.next_seq();

        let mut b = NlMsgBuilder::with_capacity(96);
        let msg = b.begin_msg(
            libc::RTM_GETTCLASS,
            (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
            seq,
            0,
        );
        let mut tcm: TcMsg = unsafe { zeroed() };
        tcm.tcm_family = libc::AF_UNSPEC as u8;
        tcm.tcm_ifindex = ifindex as i32;
        b.put_pod(&tcm);
        b.end_msg(msg);

        self.send_bytes(&b.into_vec()).await?;

        let mut buf = vec![0u8; 32 * 1024];
        let mut classes = Vec::new();

        loop {
            let n = self.recv_bytes(&mut buf).await?;
            for item in NlMsgIter::new(&buf[..n]) {
                let (hdr, payload) = item?;
                match hdr.nlmsg_type as i32 {
                    x if x == libc::NLMSG_DONE => return Ok(classes),
                    x if x == libc::NLMSG_ERROR => {
                        let code = unsafe { read_pod::<i32>(payload)? };
                        if code != 0 {
                            return Err(TcError::from_errno(code));
                        }
                        return Ok(classes);
                    }
                    x if x == libc::RTM_NEWTCLASS as i32 => {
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
    fd: AsyncFd<OwnedFd>,
    pending: Vec<TcEvent>,
    cursor: usize,
    buf: Vec<u8>,
}

impl TcMonitor {
    pub fn connect() -> Result<Self, TcError> {
        let groups = (libc::RTMGRP_LINK | libc::RTMGRP_TC) as u32;
        let fd = open_rtnetlink_socket(groups, 2 * 1024 * 1024)?;
        Ok(Self {
            fd,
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

            let n = loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| {
                    let rc = unsafe {
                        libc::recv(
                            inner.get_ref().as_raw_fd(),
                            self.buf.as_mut_ptr() as *mut libc::c_void,
                            self.buf.len(),
                            0,
                        )
                    };
                    if rc < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(rc as usize)
                    }
                }) {
                    Ok(Ok(n)) => break n,
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        return Err(TcError::Overrun);
                    }
                    Ok(Err(e)) => return Err(TcError::Io(e)),
                    Err(_would_block) => continue,
                }
            };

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
            b.put_attr(crate::netlink::IFLA_MTU, mtu);
        }
        b.into_vec()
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
