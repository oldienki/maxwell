//! Raw Linux `AF_NETLINK` socket creation, blocking wrapper, and Tokio async wrapper.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::unix::AsyncFd;

use crate::consts::{NETLINK_CAP_ACK, NETLINK_EXT_ACK};
use crate::error::NlError;

/// Configuration for opening and binding a Netlink socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketConfig {
    pub groups: u32,
    pub rcvbuf_bytes: Option<i32>,
    pub ext_ack: bool,
    pub cap_ack: bool,
}

impl SocketConfig {
    /// Configuration for request/response sockets with `NETLINK_EXT_ACK` and `NETLINK_CAP_ACK`.
    pub const fn request() -> Self {
        Self {
            groups: 0,
            rcvbuf_bytes: None,
            ext_ack: true,
            cap_ack: true,
        }
    }

    /// Configuration for multicast event monitor sockets.
    pub const fn monitor(groups: u32, rcvbuf_bytes: i32) -> Self {
        Self {
            groups,
            rcvbuf_bytes: Some(rcvbuf_bytes),
            ext_ack: false,
            cap_ack: false,
        }
    }

    pub const fn with_groups(mut self, groups: u32) -> Self {
        self.groups = groups;
        self
    }

    pub const fn with_rcvbuf(mut self, rcvbuf_bytes: i32) -> Self {
        self.rcvbuf_bytes = Some(rcvbuf_bytes);
        self
    }
}

/// Opens, configures, and binds a raw `AF_NETLINK` socket for `protocol`.
pub fn open_netlink_socket(
    protocol: i32,
    nonblock: bool,
    config: SocketConfig,
) -> io::Result<OwnedFd> {
    let mut sock_type = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
    if nonblock {
        sock_type |= libc::SOCK_NONBLOCK;
    }

    // SAFETY: `libc::socket` takes integer constants and returns a new fd or -1.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, sock_type, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is a newly created, uniquely owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let one: libc::c_int = 1;
    if config.ext_ack {
        // SAFETY: `fd` is open and `&one` points to a valid `c_int`.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_NETLINK,
                NETLINK_EXT_ACK,
                (&one as *const libc::c_int) as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    if config.cap_ack {
        // SAFETY: `fd` is open and `&one` points to a valid `c_int`.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_NETLINK,
                NETLINK_CAP_ACK,
                (&one as *const libc::c_int) as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    if let Some(rcvbuf) = config.rcvbuf_bytes {
        // SAFETY: `fd` is open and `&rcvbuf` points to a valid `c_int`.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&rcvbuf as *const libc::c_int) as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    // SAFETY: `libc::sockaddr_nl` is a C struct valid when zero-initialized.
    let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_pid = 0;
    addr.nl_groups = config.groups;

    // SAFETY: `fd` is open and `&addr` is a valid `sockaddr_nl` of matching length.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl) as *const libc::sockaddr,
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(fd)
}

/// Takes one queued datagram without waiting. Returns `Ok(None)` when the queue is empty.
fn recv_dontwait(fd: &OwnedFd, buf: &mut [u8]) -> Result<Option<usize>, NlError> {
    loop {
        // SAFETY: `fd` is open and `buf` is writable for `buf.len()` bytes.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => return Ok(None),
            Some(libc::ENOBUFS) => return Err(NlError::Overrun),
            _ => return Err(NlError::Io(err)),
        }
    }
}

/// Sets the send buffer through `option`, which is `SO_SNDBUF` or `SO_SNDBUFFORCE`.
fn set_sndbuf(fd: &OwnedFd, option: libc::c_int, size: libc::c_int) -> io::Result<()> {
    // SAFETY: `fd` is open and `&size` points to a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&size as *const libc::c_int) as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Reads the send buffer size, which is twice the value that a caller sets.
fn sndbuf(fd: &OwnedFd) -> io::Result<usize> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is open, and `value` and `len` are valid for writes of their sizes.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&mut value as *mut libc::c_int) as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Ok(value as usize)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Returns the buffer size that `SO_SNDBUF` gives for `requested`, from a temporary socket.
fn probe_capped_sndbuf(requested: libc::c_int) -> io::Result<usize> {
    // SAFETY: `socket` takes no pointers.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid descriptor that nothing else owns.
    let probe = unsafe { OwnedFd::from_raw_fd(raw) };
    set_sndbuf(&probe, libc::SO_SNDBUF, requested)?;
    sndbuf(&probe)
}

/// Synchronous `AF_NETLINK` socket wrapper.
pub struct NetlinkSocket {
    fd: OwnedFd,
    seq: u32,
}

impl NetlinkSocket {
    /// Opens and binds a blocking `AF_NETLINK` socket.
    pub fn open(protocol: i32, config: SocketConfig) -> Result<Self, NlError> {
        let fd = open_netlink_socket(protocol, false, config)?;
        Ok(Self { fd, seq: 1 })
    }

    /// Allocates the next Netlink sequence number.
    pub fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    /// Allocates a contiguous range of `count` Netlink sequence numbers and returns the first.
    pub fn alloc_seq_range(&mut self, count: u32) -> u32 {
        let base = self.seq;
        self.seq = self.seq.wrapping_add(count);
        base
    }

    /// Takes one queued datagram without waiting. Returns `Ok(None)` when the queue is empty.
    pub fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, NlError> {
        recv_dontwait(&self.fd, buf)
    }

    /// Raises the send buffer so that a datagram of `len` bytes fits. Best effort.
    ///
    /// `SO_SNDBUFFORCE` needs `CAP_NET_ADMIN` in the initial user namespace. The fallback
    /// `SO_SNDBUF` is capped by `net.core.wmem_max`, and never shrinks the buffer.
    /// [`Self::send`] reports `EMSGSIZE` when the buffer stays too small.
    pub fn reserve_sndbuf(&self, len: usize) {
        // The kernel rejects a datagram longer than `sk_sndbuf - 32`.
        if self
            .sndbuf()
            .is_some_and(|size| len.saturating_add(32) <= size)
        {
            return;
        }
        let requested = libc::c_int::try_from(len).unwrap_or(libc::c_int::MAX);
        if set_sndbuf(&self.fd, libc::SO_SNDBUFFORCE, requested).is_err() {
            self.grow_sndbuf_capped(requested);
        }
    }

    /// Sets `SO_SNDBUF` only when the capped result exceeds the current size.
    ///
    /// The kernel caps the value silently, and a child network namespace does not expose
    /// `net.core.wmem_max`. A temporary socket shows the result first.
    fn grow_sndbuf_capped(&self, requested: libc::c_int) {
        let Ok(capped) = probe_capped_sndbuf(requested) else {
            return;
        };
        if self.sndbuf().is_some_and(|current| capped > current) {
            let _ = set_sndbuf(&self.fd, libc::SO_SNDBUF, requested);
        }
    }

    fn sndbuf(&self) -> Option<usize> {
        sndbuf(&self.fd).ok()
    }

    /// Sends a serialized Netlink payload to the kernel (`nl_pid = 0`).
    pub fn send(&self, payload: &[u8]) -> Result<usize, NlError> {
        loop {
            // SAFETY: `sockaddr_nl` is a C struct valid when zero-initialized; `payload` is valid
            // for `payload.len()` bytes; `self.fd` is open.
            let sent = unsafe {
                let mut dst: libc::sockaddr_nl = zeroed();
                dst.nl_family = libc::AF_NETLINK as u16;
                libc::sendto(
                    self.fd.as_raw_fd(),
                    payload.as_ptr() as *const libc::c_void,
                    payload.len(),
                    0,
                    (&dst as *const libc::sockaddr_nl) as *const libc::sockaddr,
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent >= 0 {
                return Ok(sent as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(NlError::Io(err));
        }
    }

    /// Receives a single Netlink datagram into `buf`.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, NlError> {
        loop {
            // SAFETY: `self.fd` is open and `buf` is writable for `buf.len()` bytes.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) => return Err(NlError::Overrun),
                _ => return Err(NlError::Io(err)),
            }
        }
    }
}

/// Asynchronous Tokio `AF_NETLINK` socket wrapper (`Send + Sync`).
pub struct AsyncNetlinkSocket {
    fd: AsyncFd<OwnedFd>,
    seq: AtomicU32,
}

impl AsyncNetlinkSocket {
    /// Opens, binds, and registers a non-blocking `AF_NETLINK` socket with Tokio.
    pub fn open(protocol: i32, config: SocketConfig) -> Result<Self, NlError> {
        let owned = open_netlink_socket(protocol, true, config)?;
        // SAFETY: `owned` is an open non-blocking fd whose raw fd stays valid for `AsyncFd`'s lifetime.
        let fd = unsafe { AsyncFd::register(owned) }.map_err(io::Error::from)?;
        Ok(Self {
            fd,
            seq: AtomicU32::new(1),
        })
    }

    /// Allocates the next Netlink sequence number atomically.
    pub fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Atomically reserves `count` contiguous sequence numbers and returns the first.
    pub fn alloc_seq_range(&self, count: u32) -> u32 {
        self.seq.fetch_add(count, Ordering::Relaxed)
    }

    /// Takes one queued datagram without waiting. Returns `Ok(None)` when the queue is empty.
    pub fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, NlError> {
        recv_dontwait(self.fd.get_ref(), buf)
    }

    /// Sends a serialized Netlink payload to the kernel.
    ///
    /// Cancellation-safe: dropping the future before `try_io` performs no partial datagram send.
    pub async fn send(&self, payload: &[u8]) -> Result<usize, NlError> {
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| {
                loop {
                    // SAFETY: `inner` holds an open fd and `payload` is valid for `payload.len()` bytes.
                    let rc = unsafe {
                        libc::send(
                            inner.get_ref().as_raw_fd(),
                            payload.as_ptr() as *const libc::c_void,
                            payload.len(),
                            0,
                        )
                    };
                    if rc >= 0 {
                        return Ok(rc as usize);
                    }
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(err);
                }
            }) {
                Ok(res) => return res.map_err(NlError::Io),
                Err(_would_block) => continue,
            }
        }
    }

    /// Receives a single Netlink datagram into `buf`, mapping `ENOBUFS` to `NlError::Overrun`.
    ///
    /// Cancellation-safe: dropping the future before `try_io` consumes no queued datagrams.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize, NlError> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                loop {
                    // SAFETY: `inner` holds an open fd and `buf` is writable for `buf.len()` bytes.
                    let rc = unsafe {
                        libc::recv(
                            inner.get_ref().as_raw_fd(),
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                            0,
                        )
                    };
                    if rc >= 0 {
                        return Ok(rc as usize);
                    }
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(err);
                }
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    return Err(NlError::Overrun);
                }
                Ok(Err(e)) => return Err(NlError::Io(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_config_builders() {
        let req = SocketConfig::request().with_rcvbuf(1024 * 1024);
        assert!(req.ext_ack);
        assert!(req.cap_ack);
        assert_eq!(req.groups, 0);
        assert_eq!(req.rcvbuf_bytes, Some(1024 * 1024));

        let mon = SocketConfig::monitor(7, 2 * 1024 * 1024);
        assert!(!mon.ext_ack);
        assert!(!mon.cap_ack);
        assert_eq!(mon.groups, 7);
        assert_eq!(mon.rcvbuf_bytes, Some(2 * 1024 * 1024));
    }

    #[test]
    fn sync_socket_opens_and_increments_seq() {
        let mut sock = NetlinkSocket::open(libc::NETLINK_ROUTE, SocketConfig::request())
            .expect("NETLINK_ROUTE opens without CAP_NET_ADMIN");
        assert_eq!(sock.next_seq(), 1);
        assert_eq!(sock.next_seq(), 2);
        assert_eq!(sock.alloc_seq_range(0), 3);
        assert_eq!(sock.alloc_seq_range(4), 3);
        assert_eq!(sock.next_seq(), 7);

        // Edge case: wrap-around across u32::MAX.
        sock.seq = u32::MAX - 1;
        assert_eq!(sock.alloc_seq_range(4), u32::MAX - 1);
        assert_eq!(sock.next_seq(), 2);
    }

    #[test]
    fn try_recv_returns_none_on_an_empty_queue() {
        let sock = NetlinkSocket::open(libc::NETLINK_ROUTE, SocketConfig::request())
            .expect("NETLINK_ROUTE opens without CAP_NET_ADMIN");
        let mut buf = [0u8; 64];
        assert!(matches!(sock.try_recv(&mut buf), Ok(None)));
    }

    #[tokio::test]
    async fn async_try_recv_and_seq_range() {
        let sock = AsyncNetlinkSocket::open(libc::NETLINK_ROUTE, SocketConfig::request())
            .expect("NETLINK_ROUTE opens without CAP_NET_ADMIN");
        let mut buf = [0u8; 64];
        assert!(matches!(sock.try_recv(&mut buf), Ok(None)));
        assert_eq!(sock.alloc_seq_range(4), 1);
        assert_eq!(sock.next_seq(), 5);
    }

    #[test]
    fn reserve_sndbuf_grows_only_when_needed() {
        let sock = NetlinkSocket::open(libc::NETLINK_ROUTE, SocketConfig::request())
            .expect("NETLINK_ROUTE opens without CAP_NET_ADMIN");
        let initial = sock.sndbuf().expect("SO_SNDBUF is readable");
        sock.reserve_sndbuf(0);
        sock.reserve_sndbuf(initial - 32);
        assert_eq!(sock.sndbuf(), Some(initial));
        sock.reserve_sndbuf(initial);
        let after = sock.sndbuf().expect("SO_SNDBUF is readable");
        let requested = libc::c_int::try_from(initial).expect("buffer size fits c_int");
        if probe_capped_sndbuf(requested).is_ok_and(|capped| capped > initial) {
            assert!(after > initial);
        } else {
            assert!(after >= initial);
        }
    }

    #[test]
    fn grow_sndbuf_capped_never_shrinks_the_buffer() {
        let sock = NetlinkSocket::open(libc::NETLINK_ROUTE, SocketConfig::request())
            .expect("NETLINK_ROUTE opens without CAP_NET_ADMIN");
        let initial = sock.sndbuf().expect("SO_SNDBUF is readable");
        sock.grow_sndbuf_capped(0);
        sock.grow_sndbuf_capped(1000);
        assert_eq!(sock.sndbuf(), Some(initial));

        let requested = libc::c_int::try_from(initial).expect("buffer size fits c_int");
        sock.grow_sndbuf_capped(requested);
        let grown = sock.sndbuf().expect("SO_SNDBUF is readable");
        if probe_capped_sndbuf(requested).is_ok_and(|capped| capped > initial) {
            assert!(grown > initial);
        } else {
            assert_eq!(grown, initial);
        }

        sock.grow_sndbuf_capped(1000);
        assert_eq!(sock.sndbuf(), Some(grown));
    }

    #[test]
    fn sockets_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NetlinkSocket>();
        assert_send_sync::<AsyncNetlinkSocket>();
    }
}
