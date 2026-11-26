//! DNS server — Warden's UDP loop and hickory-server's `Server` for TCP.
//!
//! Binds UDP and TCP sockets on the same address and delegates incoming queries
//! to the [`ForwardHandler`]. Shutdown is triggered externally via a oneshot
//! channel, allowing the caller to manage signal handling (SIGTERM, SIGHUP,
//! SIGUSR1) in a unified loop.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use hickory_net::runtime::Time;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo, Server};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::oneshot;

use super::handler::ForwardHandler;
use super::udp::{self, QueryLoad};

/// Receive buffer requested for the UDP listener. A burst of several hundred
/// simultaneous queries overflows the kernel default (212,992 bytes) and the
/// kernel drops the rest; Linux doubles the request, so this gives 2 MiB.
const UDP_RECV_BUFFER_BYTES: libc::c_int = 1024 * 1024;

/// UDP + TCP DNS server. hickory-server's `Server` takes its handler by
/// value and serves TCP; the UDP loop reads the same handler through an `Arc`.
pub struct DnsServer {
    tcp: Server<SharedHandler>,
    udp_socket: UdpSocket,
    handler: Arc<ForwardHandler>,
    load: Arc<QueryLoad>,
}

struct SharedHandler(Arc<ForwardHandler>);

#[async_trait::async_trait]
impl RequestHandler for SharedHandler {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        self.0
            .handle_request::<R, T>(request, response_handle)
            .await
    }
}

impl DnsServer {
    /// Bind UDP and TCP sockets and prepare the server for incoming queries.
    ///
    /// `tcp_timeout` controls how long idle TCP connections are kept open
    /// before the server closes them.
    pub async fn new(
        handler: ForwardHandler,
        listen: SocketAddr,
        tcp_timeout: Duration,
        load: Arc<QueryLoad>,
    ) -> anyhow::Result<Self> {
        let udp_socket = UdpSocket::bind(listen).await?;
        let tcp_listener = TcpListener::bind(listen).await?;
        tracing::info!(%listen, "DNS server listening (UDP + TCP)");
        match raise_recv_buffer(udp_socket.as_raw_fd(), UDP_RECV_BUFFER_BYTES) {
            Ok(effective) => {
                tracing::info!("{}", recv_buffer_note(UDP_RECV_BUFFER_BYTES, effective));
            }
            Err(e) => tracing::warn!("cannot raise the DNS UDP receive buffer: {e}"),
        }
        load.watch_socket(udp_socket.as_fd());

        let handler = Arc::new(handler.with_query_load(Arc::clone(&load)));
        let mut tcp = Server::new(SharedHandler(Arc::clone(&handler)));
        // 0.26 added a required per-connection outgoing-response queue depth
        // (max messages buffered for sending before backpressure). 32 matches
        // hickory's own reference value; bounds per-connection memory (DoS
        // guard) and is irrelevant to normal single-response TCP queries.
        tcp.register_listener(tcp_listener, tcp_timeout, 32);

        Ok(Self {
            tcp,
            udp_socket,
            handler,
            load,
        })
    }

    /// Run the server until the shutdown receiver fires, or until UDP or TCP
    /// fails, which stops the other too and returns the error.
    ///
    /// The caller sends `()` on the oneshot to trigger graceful shutdown.
    /// This decouples signal handling from the server, letting `start.rs`
    /// own the full signal loop (SIGINT, SIGTERM, SIGHUP, SIGUSR1).
    pub async fn run(self, shutdown_rx: oneshot::Receiver<()>) -> anyhow::Result<()> {
        let Self {
            mut tcp,
            udp_socket,
            handler,
            load,
        } = self;
        let token = tcp.shutdown_token().clone();
        let stop_tcp = token.clone().drop_guard();
        let stopped = token.clone().cancelled_owned();
        let udp = tokio::spawn(async move {
            // UDP ends at shutdown or on an error. TCP must not outlive it.
            let _stop_tcp = stop_tcp;
            let served = udp::serve(udp_socket, handler, Arc::clone(&load), stopped).await;
            load.release_socket();
            served
        });

        tokio::spawn(async move {
            let _ = shutdown_rx.await;
            tracing::info!("shutdown signal received, stopping DNS server");
            token.cancel();
        });

        let tcp_result = tcp.block_until_done().await;
        // TCP ends alone when its listener fails. UDP must not outlive it.
        tcp.shutdown_token().cancel();
        udp.await??;
        tcp_result?;
        Ok(())
    }
}

/// Read the effective `SO_RCVBUF` size of `fd`, in bytes.
fn recv_buffer_size(fd: RawFd) -> io::Result<libc::c_int> {
    let mut size: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is an open socket for the whole call: every caller passes
    // `as_raw_fd()` of a socket it still owns, and the kernel reads `fd` only
    // inside the syscall. `size` is an initialised `c_int` on the stack and
    // `len` holds its exact size, so the kernel writes at most `len` bytes
    // into it. Both are exclusive borrows that outlive the call, and the
    // kernel keeps no pointer after it returns.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            std::ptr::from_mut(&mut size).cast::<libc::c_void>(),
            std::ptr::from_mut(&mut len),
        )
    };
    if rc == 0 {
        Ok(size)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Ask for a `requested`-byte receive buffer on `fd` and return the
/// effective size. The request is skipped when the kernel would not grow the
/// buffer, so this never shrinks it.
fn raise_recv_buffer(fd: RawFd, requested: libc::c_int) -> io::Result<libc::c_int> {
    let current = recv_buffer_size(fd)?;
    if !request_grows(current, requested, rmem_max()) {
        return Ok(current);
    }
    // SAFETY: `fd` is an open socket for the whole call, as in
    // `recv_buffer_size`. `optval` points to `requested`, an initialised
    // `c_int` that lives across the call, and `optlen` is its exact size, so
    // the kernel reads only those bytes and keeps no pointer after it returns.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            std::ptr::from_ref(&requested).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    recv_buffer_size(fd)
}

/// `net.core.rmem_max`, the cap on an `SO_RCVBUF` request, or `None` where it
/// cannot be read.
fn rmem_max() -> Option<libc::c_int> {
    std::fs::read_to_string("/proc/sys/net/core/rmem_max")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Whether an `SO_RCVBUF` request of `requested` bytes grows a `current`-byte
/// buffer. Linux grants twice the request capped at `rmem_max`, while
/// `rmem_default` sets the first size without that cap, so a request can
/// shrink the buffer. Without `rmem_max`, only the doubling is known.
fn request_grows(
    current: libc::c_int,
    requested: libc::c_int,
    rmem_max: Option<libc::c_int>,
) -> bool {
    requested
        .min(rmem_max.unwrap_or(requested))
        .saturating_mul(2)
        > current
}

/// The startup line for the UDP receive buffer. Below twice the request,
/// `net.core.rmem_max` capped it, so the line names the sysctl that lifts it.
fn recv_buffer_note(requested: libc::c_int, effective: libc::c_int) -> String {
    let note = format!("DNS UDP receive buffer: {effective} bytes (requested {requested})");
    if effective >= requested.saturating_mul(2) {
        return note;
    }
    format!(
        "{note}; net.core.rmem_max caps it, raise it with: \
         sysctl -w net.core.rmem_max={requested} (persist it in /etc/sysctl.d/)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_buffer_note_names_the_sysctl_when_capped() {
        assert_eq!(
            recv_buffer_note(1_048_576, 425_984),
            "DNS UDP receive buffer: 425984 bytes (requested 1048576); \
             net.core.rmem_max caps it, raise it with: \
             sysctl -w net.core.rmem_max=1048576 (persist it in /etc/sysctl.d/)"
        );
        // One byte below the doubled request is still capped.
        assert!(recv_buffer_note(1_048_576, 2_097_151).contains("sysctl -w net.core.rmem_max="));
    }

    #[test]
    fn recv_buffer_note_is_plain_when_granted() {
        assert_eq!(
            recv_buffer_note(1_048_576, 2_097_152),
            "DNS UDP receive buffer: 2097152 bytes (requested 1048576)"
        );
    }

    #[test]
    fn raise_recv_buffer_never_shrinks() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let before = recv_buffer_size(sock.as_raw_fd()).unwrap();
        let after = raise_recv_buffer(sock.as_raw_fd(), UDP_RECV_BUFFER_BYTES).unwrap();
        assert!(after >= before, "buffer shrank from {before} to {after}");
        // Linux would grant a 1 KiB request as about 2 KiB, below `after`.
        assert_eq!(raise_recv_buffer(sock.as_raw_fd(), 1024).unwrap(), after);
    }

    #[test]
    fn request_grows_only_past_the_capped_grant() {
        // Linux doubles the request.
        assert!(request_grows(2_097_151, 1_048_576, None));
        assert!(!request_grows(2_097_152, 1_048_576, None));
        // rmem_max 212,992 caps the grant at 425,984, below a 3 MiB
        // rmem_default: the request would shrink the buffer.
        assert!(request_grows(212_992, 1_048_576, Some(212_992)));
        assert!(!request_grows(3_145_728, 1_048_576, Some(212_992)));
    }
}
