//! Async `NETLINK_NETFILTER` socket wrapper with `NETLINK_EXT_ACK` and `NETLINK_CAP_ACK` support.

use crate::NftBatch;
use crate::proto::{NETLINK_NETFILTER, NLMSG_ERROR};
use nlink_core::{
    ExtAck, NetlinkSocket, NlError, SocketConfig, parse_nlmsg_error, replies_in_range,
};
use std::io;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Mutex;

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

impl From<NlError> for NftError {
    fn from(err: NlError) -> Self {
        match err {
            NlError::Io(e) => Self::Io(e),
            NlError::Overrun => Self::Io(io::Error::from_raw_os_error(libc::ENOBUFS)),
            NlError::Malformed(msg) => Self::Io(io::Error::new(io::ErrorKind::InvalidData, msg)),
        }
    }
}

/// Async `NETLINK_NETFILTER` socket (`Send + Sync`) backed by `tokio::task::spawn_blocking`.
///
/// Linux executes `nf_tables_commit` synchronously inside `send()`, so committing on Tokio's
/// blocking thread pool keeps reactor worker threads responsive.
pub struct NftSocket {
    sock: Arc<Mutex<NetlinkSocket>>,
}

impl NftSocket {
    /// Opens and binds a new `NETLINK_NETFILTER` socket with extended ACK reporting enabled.
    pub fn open() -> Result<Self, NftError> {
        let sock = NetlinkSocket::open(NETLINK_NETFILTER, SocketConfig::request())?;
        Ok(Self {
            sock: Arc::new(Mutex::new(sock)),
        })
    }

    /// Atomically commits `batch` to the kernel and awaits `NLMSG_ERROR` ACK / `NETLINK_EXT_ACK`.
    ///
    /// Cancellation-safe with respect to socket framing: dropping the returned future does not
    /// abort an in-flight kernel batch, and the blocking task retains the socket lock until the
    /// reply queue is drained.
    ///
    /// # Errors
    ///
    /// [`NftError::Kernel`] means that the kernel applied nothing. An [`NftError::Io`] with
    /// `ENOBUFS` means that replies were lost and the outcome is unknown.
    pub async fn commit(&self, batch: NftBatch) -> Result<(), NftError> {
        if batch.is_empty() {
            return Ok(());
        }

        let mut guard = Arc::clone(&self.sock).lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let seq_count = batch.seq_count();
            let base_seq = guard.alloc_seq_range(seq_count);
            let (bytes, _, ack_seq) = batch.finish_bytes(base_seq);
            let Some(ack_seq) = ack_seq else {
                return Ok(());
            };
            guard.reserve_sndbuf(bytes.len());
            send_and_recv_acks(
                &guard,
                &bytes,
                BatchReplies::new(base_seq, seq_count, ack_seq),
            )
        })
        .await
        .map_err(|e| NftError::Io(io::Error::other(e)))?
    }
}

/// Replies to 1 batch, collected from every queued datagram.
struct BatchReplies {
    base_seq: u32,
    seq_count: u32,
    ack_seq: u32,
    error: Option<ExtAck>,
    acked: bool,
    overrun: bool,
}

impl BatchReplies {
    fn new(base_seq: u32, seq_count: u32, ack_seq: u32) -> Self {
        Self {
            base_seq,
            seq_count,
            ack_seq,
            error: None,
            acked: false,
            overrun: false,
        }
    }

    /// Records the replies of 1 datagram and skips those of other requests.
    fn push(&mut self, datagram: &[u8]) -> Result<(), NftError> {
        for item in replies_in_range(datagram, self.base_seq, self.seq_count) {
            let (hdr, payload) = item?;
            if hdr.nlmsg_type != NLMSG_ERROR {
                continue;
            }
            match parse_nlmsg_error(&hdr, payload)? {
                Some(ack) => {
                    self.error.get_or_insert(ack);
                }
                None => self.acked |= hdr.nlmsg_seq == self.ack_seq,
            }
        }
        Ok(())
    }

    /// Selects the outcome. A kernel error wins, because it proves that nothing was applied.
    fn finish(self) -> Result<(), NftError> {
        if let Some(ack) = self.error {
            let ext_ack = ack
                .msg
                .unwrap_or_else(|| io::Error::from_raw_os_error(ack.errno).to_string());
            return Err(NftError::Kernel {
                errno: ack.errno,
                offset: ack.offset,
                ext_ack,
            });
        }
        if self.overrun {
            return Err(NlError::Overrun.into());
        }
        if !self.acked {
            return Err(NftError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "kernel did not acknowledge the batch",
            )));
        }
        Ok(())
    }
}

/// Drains stale queued replies, sends the batch, and takes every reply without waiting.
///
/// The kernel processes a batch inside `send`, so all replies are queued when it returns.
fn send_and_recv_acks(
    sock: &NetlinkSocket,
    payload: &[u8],
    mut replies: BatchReplies,
) -> Result<(), NftError> {
    let mut rx = vec![0u8; 32768];
    loop {
        match sock.try_recv(&mut rx) {
            Ok(Some(_)) | Err(NlError::Overrun) => {}
            Ok(None) => break,
            Err(err) => return Err(err.into()),
        }
    }

    sock.send(payload)?;

    loop {
        match sock.try_recv(&mut rx) {
            Ok(Some(n)) => replies.push(&rx[..n])?,
            Ok(None) => return replies.finish(),
            Err(NlError::Overrun) => replies.overrun = true,
            Err(err) => return Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nlink_core::NlMsgBuilder;

    /// Builds 1 datagram of `NLMSG_ERROR` replies from `(seq, -errno or 0)` pairs.
    fn datagram(replies: &[(u32, i32)]) -> Vec<u8> {
        let mut b = NlMsgBuilder::new();
        for &(seq, code) in replies {
            let start = b.begin_msg(NLMSG_ERROR, 0, seq, 0);
            b.put_bytes(&code.to_ne_bytes());
            b.put_bytes(&[0u8; 16]);
            b.end_msg(start);
        }
        b.into_vec()
    }

    fn outcome(overrun: bool, replies: &[(u32, i32)]) -> Result<(), NftError> {
        let mut state = BatchReplies::new(10, 4, 12);
        state
            .push(&datagram(replies))
            .expect("well-formed datagram");
        state.overrun = overrun;
        state.finish()
    }

    fn io_error(result: Result<(), NftError>) -> io::Error {
        match result {
            Err(NftError::Io(err)) => err,
            other => panic!("expected NftError::Io, got {other:?}"),
        }
    }

    #[test]
    fn batch_replies_accepts_its_ack_and_ignores_foreign_errors() {
        outcome(false, &[(9, -libc::EPERM), (12, 0), (14, -libc::EPERM)])
            .expect("only the reply for seq 12 belongs to the batch");
    }

    #[test]
    fn batch_replies_reports_the_first_error_despite_ack_and_overrun() {
        for overrun in [false, true] {
            let result = outcome(overrun, &[(11, -libc::ENOENT), (10, -libc::EBUSY), (12, 0)]);
            assert!(matches!(
                result,
                Err(NftError::Kernel { errno, .. }) if errno == libc::ENOENT
            ));
        }
    }

    #[test]
    fn batch_replies_without_an_ack_is_an_error() {
        let lost = io_error(outcome(true, &[(12, 0)]));
        assert_eq!(lost.raw_os_error(), Some(libc::ENOBUFS));

        for replies in [&[][..], &[(3, 0), (99, -libc::EPERM)], &[(11, 0)]] {
            let err = io_error(outcome(false, replies));
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn converts_nl_error_variants_without_changing_public_api() {
        let overrun = NftError::from(NlError::Overrun);
        assert!(matches!(
            overrun,
            NftError::Io(ref e) if e.raw_os_error() == Some(libc::ENOBUFS)
        ));

        let malformed = NftError::from(NlError::Malformed("bad len"));
        assert!(matches!(
            malformed,
            NftError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn nft_socket_and_batch_send_sync_bounds() {
        fn assert_send_sync<T: Send + Sync>() {}
        fn assert_send_static<T: Send + 'static>() {}
        assert_send_sync::<NftSocket>();
        assert_send_static::<NftBatch>();
    }

    #[tokio::test]
    async fn empty_batch_commit_is_noop() {
        let sock = NftSocket::open().expect("open netfilter socket");
        let empty = NftBatch::new();
        assert!(empty.is_empty());
        sock.commit(empty)
            .await
            .expect("empty batch commit must succeed without I/O");
    }
}
