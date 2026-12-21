//! Control-connection state shared between the smol FTP client and its in-flight data transfer.
//!
//! The control connection (command socket, reply reader, and the "data connection open" flag)
//! lives behind an [`Arc`]`<`[`Mutex`]`>` so that a [`super::TransferStream`] can finalize itself:
//! once the data socket is shut down, the stream locks the control connection, clears the flag
//! and reads the server's completion reply. FTP allows a single data connection per session, so
//! the lock never serializes anything that could have run concurrently before.
//!
//! Async `Drop` cannot await, so a transfer stream that is dropped without
//! [`super::TransferStream::finish`] only closes its socket and flags a *pending transfer reply*;
//! the next command drains that reply before sending anything, keeping the control connection in
//! sync.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use smol::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use smol::lock::{Mutex, MutexGuard};
use smol::net::TcpStream;

use super::data_stream::DataStream;
use super::tls::SmolTlsStream;
use crate::Status;
use crate::command::Command;
use crate::encoding::Encoding;
use crate::types::{FtpError, FtpResult, MAX_REPLY_SIZE, ReplyTooLarge, Response};

/// Replies that complete a data transfer: `226` or `250`.
pub(super) const TRANSFER_COMPLETE: &[Status] =
    &[Status::ClosingDataConnection, Status::RequestedFileActionOk];

/// Shared, lockable handle to a [`ControlChannel`].
pub(super) type SharedControl<T> = Arc<Mutex<ControlChannel<T>>>;

/// Command socket plus the reply reader and the data-connection bookkeeping.
#[derive(Debug)]
pub(super) struct ControlChannel<T>
where
    T: SmolTlsStream + Send,
{
    /// Buffered reader over the control socket; writes go through [`BufReader::get_mut`].
    pub(super) reader: BufReader<DataStream<T>>,
    /// Whether a data connection is currently open.
    ///
    /// FTP forbids more than one data connection at a time, so this flag guards every data
    /// command against opening a second one.
    pub(super) data_connection_open: bool,
    /// Offset set by `resume_transfer`, sent as `REST` right before the next RETR/STOR/APPE.
    pub(super) restart: Option<usize>,
    /// Whether a transfer stream was dropped without `finish()` and its reply is still unread.
    pub(super) pending_transfer_reply: Arc<AtomicBool>,
    /// Encoding of command lines and of the file names read back.
    pub(super) encoding: Arc<dyn Encoding>,
    /// Reply bytes survive cancellation while waiting for a complete line or multiline reply.
    response_line: Vec<u8>,
    response_body: Vec<u8>,
}

/// Unwraps a shared control channel that is no longer referenced by any transfer.
///
/// # Errors
///
/// Returns [`FtpError::DataConnectionAlreadyOpen`] if a [`super::TransferStream`] still holds a
/// reference to the control channel.
#[cfg(feature = "async-secure")]
pub(super) fn into_exclusive<T>(control: SharedControl<T>) -> FtpResult<ControlChannel<T>>
where
    T: SmolTlsStream + Send,
{
    Arc::try_unwrap(control)
        .map(Mutex::into_inner)
        .map_err(|_| FtpError::DataConnectionAlreadyOpen)
}

impl<T> ControlChannel<T>
where
    T: SmolTlsStream + Send,
{
    /// Wraps `stream` as a fresh control channel with no data connection open.
    pub(super) fn new(stream: DataStream<T>, encoding: Arc<dyn Encoding>) -> Self {
        Self {
            reader: BufReader::new(stream),
            data_connection_open: false,
            restart: None,
            pending_transfer_reply: Arc::new(AtomicBool::new(false)),
            encoding,
            response_line: Vec::new(),
            response_body: Vec::new(),
        }
    }

    /// Wraps `stream` into a [`SharedControl`].
    pub(super) fn shared(stream: DataStream<T>, encoding: Arc<dyn Encoding>) -> SharedControl<T> {
        Arc::new(Mutex::new(Self::new(stream, encoding)))
    }

    /// Returns the control socket.
    pub(super) fn socket(&self) -> &TcpStream {
        self.reader.get_ref().get_ref()
    }

    /// Sends `command` on the control connection, encoded with [`Self::encoding`].
    pub(super) async fn perform(&mut self, command: Command) -> FtpResult<()> {
        let command = command.to_string();
        crate::command::validate_command_line(&command)?;
        trace!("CC OUT: {}", command.trim_end_matches("\r\n"));
        let line = self
            .encoding
            .encode(&command)
            .map_err(FtpError::ConnectionError)?;
        crate::command::validate_encoded_command_line(&line)?;
        let line = crate::command::escape_telnet_iac(&line);

        let stream = self.reader.get_mut();
        stream
            .write_all(&line)
            .await
            .map_err(FtpError::ConnectionError)?;
        // A TLS stream may accept the line into a record the socket has not taken yet, and
        // reading the reply never sends it: without a flush both sides wait for each other.
        stream.flush().await.map_err(FtpError::ConnectionError)
    }

    /// Reads one reply and checks that its status is `expected_code`.
    pub(super) async fn read_response(&mut self, expected_code: Status) -> FtpResult<Response> {
        self.read_response_in(&[expected_code]).await
    }

    /// Reads one (possibly multi-line) reply and checks that its status is in `expected_code`.
    pub(super) async fn read_response_in(
        &mut self,
        expected_code: &[Status],
    ) -> FtpResult<Response> {
        loop {
            let bytes_read = read_bounded_line(
                &mut self.reader,
                &mut self.response_line,
                self.response_body.len(),
            )
            .await?;
            // EOF before any of the reply, or in the middle of it, means the connection closed.
            // A first line that a cancelled read left unfinished is still parsed, as the sync
            // client parses a first line that ends at EOF.
            if bytes_read == 0 && (self.response_line.is_empty() || !self.response_body.is_empty())
            {
                return Err(FtpError::ConnectionError(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed before the end of the response",
                )));
            }
            self.response_body.extend_from_slice(&self.response_line);
            trace!("CC IN: {line:?}", line = self.response_line);

            if self.response_body.len() < 5 {
                self.response_line.clear();
                self.response_body.clear();
                return Err(FtpError::BadResponse);
            }
            let opening_code = match code_from_buffer(&self.response_body, 3) {
                Ok(code) => code,
                Err(err) => {
                    self.response_line.clear();
                    self.response_body.clear();
                    return Err(err);
                }
            };
            let opening = &self.response_body[..3];
            let line = &self.response_line;
            // Accept mismatched terminal codes for servers such as glFTPd. FEAT leaves its
            // continuation lines for `feat()` to consume after returning the `211-` opener.
            let terminal = line.len() >= 4
                && line[..3].iter().all(u8::is_ascii_digit)
                && (line[3] == b' '
                    || (expected_code.contains(&Status::System)
                        && line[..3] == *opening
                        && line[3] == b'-'));
            if terminal {
                let code = if line[..3] == *opening {
                    opening_code
                } else {
                    code_from_buffer(line, 3)?
                };
                let status = Status::from(code);
                self.response_line.clear();
                let response = Response::new(status, std::mem::take(&mut self.response_body));
                return if expected_code.contains(&status) {
                    Ok(response)
                } else {
                    Err(FtpError::UnexpectedResponse(response))
                };
            }
            self.response_line.clear();
        }
    }

    /// Reads bytes from the control connection until `\n` or EOF is found.
    ///
    /// `reply_len` is the number of bytes of the same reply read before this line; see
    /// [`read_bounded_line`].
    pub(super) async fn read_line(
        &mut self,
        line: &mut Vec<u8>,
        reply_len: usize,
    ) -> FtpResult<usize> {
        read_bounded_line(&mut self.reader, line, reply_len).await
    }

    /// Fails with [`FtpError::DataConnectionAlreadyOpen`] if a data connection is open.
    pub(super) fn guard_multiple_data_connections(&self) -> FtpResult<()> {
        if self.data_connection_open {
            Err(FtpError::DataConnectionAlreadyOpen)
        } else {
            Ok(())
        }
    }

    /// Marks the data connection as closed and reads the transfer completion reply.
    ///
    /// The data socket must already be closed, otherwise the server never sends the reply.
    pub(super) async fn complete_transfer(&mut self) -> FtpResult<()> {
        self.data_connection_open = false;
        trace!("data connection closed; reading transfer reply");
        let reply = self.read_response_in(TRANSFER_COMPLETE).await.map(|_| ());
        self.pending_transfer_reply.store(false, Ordering::Release);
        reply
    }

    /// Consumes the reply of a transfer stream that was dropped without `finish()`.
    ///
    /// The transfer outcome was abandoned by the caller, so a failure reply is only logged.
    ///
    /// # Errors
    ///
    /// Returns [`FtpError::ConnectionError`] if the control connection cannot be read.
    pub(super) async fn drain_pending_transfer_reply(&mut self) -> FtpResult<()> {
        if !self.pending_transfer_reply.load(Ordering::Acquire) {
            return Ok(());
        }
        debug!("reading the reply of a transfer stream dropped without finish()");
        match self.complete_transfer().await {
            Ok(()) => Ok(()),
            Err(FtpError::UnexpectedResponse(response)) => {
                warn!("a dropped transfer stream failed: {response}");
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
}

/// Appends bytes from `reader` to `line` until `\n` or EOF is found, and returns how many were
/// read.
///
/// `reply_len` is the number of bytes of the same reply read before `line`; together they may
/// not exceed [`MAX_REPLY_SIZE`]. Bytes already in `line` count too, so a read resumed after
/// cancellation keeps the same bound.
///
/// # Errors
///
/// Returns [`ReplyTooLarge`] as a [`FtpError::ConnectionError`] once the reply exceeds
/// [`MAX_REPLY_SIZE`], without reading further.
async fn read_bounded_line<R>(
    reader: &mut R,
    line: &mut Vec<u8>,
    reply_len: usize,
) -> FtpResult<usize>
where
    R: AsyncBufRead + Unpin,
{
    // One byte past the limit tells a reply that exceeds it from one that just fits.
    let room = MAX_REPLY_SIZE.saturating_sub(reply_len + line.len()) as u64 + 1;
    let bytes_read = reader
        .take(room)
        .read_until(b'\n', line)
        .await
        .map_err(FtpError::ConnectionError)?;
    if reply_len + line.len() > MAX_REPLY_SIZE {
        return Err(ReplyTooLarge.into());
    }
    Ok(bytes_read)
}

/// Parses the leading `len` bytes of `buf` as a numeric reply code.
fn code_from_buffer(buf: &[u8], len: usize) -> FtpResult<u32> {
    if buf.len() < len {
        return Err(FtpError::BadResponse);
    }
    let buffer = buf[0..len].to_vec();
    let as_string = String::from_utf8(buffer).map_err(|_| FtpError::BadResponse)?;
    as_string.parse::<u32>().map_err(|_| FtpError::BadResponse)
}

/// Locked view of the control socket of an [`super::ImplAsyncFtpStream`].
///
/// Dereferences to the underlying [`TcpStream`], so socket options can be set on the control
/// connection. The control connection stays locked for as long as this value is alive: drop it
/// before finishing a [`super::TransferStream`], which needs the same lock to read the transfer
/// reply.
///
/// # Examples
///
/// ```rust,no_run
/// use suppaftp::smol::AsyncFtpStream;
///
/// # async fn run() {
/// let stream = AsyncFtpStream::connect("127.0.0.1:21").await.unwrap();
/// stream.get_ref().await.set_nodelay(true).unwrap();
/// # }
/// ```
#[derive(Debug)]
pub struct ControlSocket<'a, T>
where
    T: SmolTlsStream + Send,
{
    guard: MutexGuard<'a, ControlChannel<T>>,
}

impl<'a, T> ControlSocket<'a, T>
where
    T: SmolTlsStream + Send,
{
    /// Wraps a locked control channel.
    pub(super) fn new(guard: MutexGuard<'a, ControlChannel<T>>) -> Self {
        Self { guard }
    }

    /// Returns the reply bytes already read from the control socket into the reader's buffer
    /// but not yet consumed.
    ///
    /// A server can send a preliminary `1xx` and the final reply close together, and the read
    /// that collects the first one can pull the second into this buffer as well, leaving
    /// nothing on the socket underneath. A caller watching the control socket while a transfer
    /// runs (by peeking it) is then blind to a refusal already sitting here; this exposes
    /// exactly those bytes, so the watch can look at the right layer. Under TLS the buffer
    /// holds plaintext, so the reply stays readable here even when the wire bytes are not.
    ///
    /// Inspecting the slice does not consume any bytes: they remain available to the next read
    /// from the control reader. The slice borrows this [`ControlSocket`], so it keeps the
    /// control connection locked: copy what is needed and drop the socket before finishing a
    /// [`super::TransferStream`] or sending another command.
    ///
    /// Bytes that a reply read has already taken out of the reader, such as a partly read
    /// line, are not included.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use suppaftp::smol::AsyncFtpStream;
    ///
    /// # async fn run() {
    /// let stream = AsyncFtpStream::connect("127.0.0.1:21").await.unwrap();
    /// let pending = stream.get_ref().await.buffered_reply_bytes().to_vec();
    /// if pending.starts_with(b"5") {
    ///     // a permanent failure reply is already waiting
    /// }
    /// # }
    /// ```
    pub fn buffered_reply_bytes(&self) -> &[u8] {
        self.guard.reader.buffer()
    }
}

impl<T> Deref for ControlSocket<'_, T>
where
    T: SmolTlsStream + Send,
{
    type Target = TcpStream;

    fn deref(&self) -> &Self::Target {
        self.guard.socket()
    }
}

#[cfg(test)]
mod buffered_reply_tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use smol::io::AsyncWriteExt;
    use smol::net::{TcpListener, TcpStream};

    use crate::smol::AsyncFtpStream;

    const TWO_REPLIES: &[u8] = b"220 ready\r\n550 refused\r\n";

    /// Connects to `addr` and returns once `len` bytes wait on the socket, so that the first
    /// read of the control reader can take all of them at once whatever the segmentation (a TCP
    /// read returns what has already been received, up to its buffer size). Every wait, a
    /// blocked `peek` included, is bounded by one five-second deadline: past it the test fails
    /// saying how many bytes arrived, and it fails at once if the server closes the connection
    /// without sending anything.
    async fn connect_when_ready(addr: SocketAddr, len: usize) -> TcpStream {
        use smol::future::FutureExt as _;

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut probe = vec![0; len];
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut seen = 0;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "only {seen} of {len} bytes reached the socket within five seconds"
            );
            let peeked = async { Some(stream.peek(&mut probe).await.unwrap()) }
                .or(async {
                    smol::Timer::after(remaining).await;
                    None
                })
                .await;
            seen = peeked.unwrap_or_else(|| {
                panic!("only {seen} of {len} bytes reached the socket within five seconds")
            });
            assert!(
                seen > 0,
                "the server closed the connection before sending {len} bytes"
            );
            if seen >= len {
                return stream;
            }
            smol::future::yield_now().await;
        }
    }

    /// Both replies are already waiting on the socket when the welcome is read, so that read
    /// pulls both into the reader: the second one is visible there, unconsumed, while the
    /// socket underneath has nothing left to read.
    #[test]
    fn a_reply_pulled_with_the_previous_one_is_visible_and_not_consumed() {
        smol::block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = smol::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.write_all(TWO_REPLIES).await.unwrap();
                socket
            });

            let socket = connect_when_ready(addr, TWO_REPLIES.len()).await;
            let stream = AsyncFtpStream::connect_with_stream(socket).await.unwrap();
            let _server_socket = server.await;
            assert_eq!(
                stream.get_ref().await.buffered_reply_bytes(),
                b"550 refused\r\n"
            );
            // Reading it did not consume it.
            assert_eq!(
                stream.get_ref().await.buffered_reply_bytes(),
                b"550 refused\r\n"
            );
        })
    }

    /// Nothing buffered beyond the reply a command consumed: the slice is empty.
    #[test]
    fn nothing_is_buffered_after_a_lone_reply() {
        smol::block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = smol::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.write_all(b"220 ready\r\n").await.unwrap();
                socket
            });

            let stream = AsyncFtpStream::connect(addr).await.unwrap();
            let _server_socket = server.await;
            assert!(stream.get_ref().await.buffered_reply_bytes().is_empty());
        })
    }
}

#[cfg(all(test, feature = "async-secure"))]
mod tls_transition_tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use super::super::tls::{AsyncNoTlsStream, AsyncTlsConnector};
    use crate::smol::AsyncFtpStream;
    use crate::{FtpError, FtpResult};

    #[derive(Debug)]
    struct UnusedConnector;

    #[async_trait::async_trait]
    impl AsyncTlsConnector for UnusedConnector {
        type Stream = AsyncNoTlsStream;

        async fn connect(&self, _: &str, _: smol::net::TcpStream) -> FtpResult<Self::Stream> {
            panic!("TLS must not start while a transfer owns the control connection")
        }
    }

    #[test]
    fn should_reject_tls_changes_before_sending_commands() {
        smol::block_on(async {
            for secure in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let address = listener.local_addr().unwrap();
                let server = thread::spawn(move || {
                    let (socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(socket);
                    reader.get_mut().write_all(b"220 ready\r\n").unwrap();
                    let mut command = String::new();
                    reader.read_line(&mut command).unwrap();
                    if !command.is_empty() {
                        let reply: &[u8] = if secure {
                            b"234 start TLS\r\n"
                        } else {
                            b"200 cleared\r\n"
                        };
                        reader.get_mut().write_all(reply).unwrap();
                        reader.read_to_end(&mut Vec::new()).unwrap();
                    }
                    command
                });
                let ftp = AsyncFtpStream::connect(address).await.unwrap();
                // A live transfer retains this handle even when a TLS transition consumes the client.
                let transfer_control = Arc::clone(&ftp.control);
                let result = if secure {
                    ftp.into_secure(UnusedConnector, "localhost").await
                } else {
                    ftp.clear_command_channel().await
                };
                assert!(matches!(result, Err(FtpError::DataConnectionAlreadyOpen)));
                drop(transfer_control);
                assert_eq!(server.join().unwrap(), "");
            }
        });
    }
}

#[cfg(test)]
mod reply_size_tests {
    use crate::smol::AsyncFtpStream;
    use crate::types::reply_size_fixture::{
        assert_connection_closed, assert_reply_too_large, greeting_of_max_size, serve,
        serve_and_hang_up,
    };

    #[test]
    fn should_accept_a_reply_of_exactly_the_limit() {
        smol::block_on(async {
            let address = serve(greeting_of_max_size(), None, Vec::new());
            assert!(AsyncFtpStream::connect(address).await.is_ok());
        });
    }

    #[test]
    fn should_reject_a_reply_one_byte_over_the_limit() {
        smol::block_on(async {
            let mut greeting = greeting_of_max_size();
            greeting.insert(4, b'a');
            let address = serve(greeting, None, Vec::new());
            assert_reply_too_large(AsyncFtpStream::connect(address).await.map(|_| ()));
        });
    }

    #[test]
    fn should_reject_an_endless_greeting_line() {
        smol::block_on(async {
            let address = serve(b"220 ".to_vec(), None, b"a".repeat(4096));
            assert_reply_too_large(AsyncFtpStream::connect(address).await.map(|_| ()));
        });
    }

    #[test]
    fn should_reject_an_endless_multiline_greeting() {
        smol::block_on(async {
            let address = serve(b"220-welcome\r\n".to_vec(), None, b" hi\r\n".repeat(1024));
            assert_reply_too_large(AsyncFtpStream::connect(address).await.map(|_| ()));
        });
    }

    #[test]
    fn should_reject_an_endless_feat_reply() {
        smol::block_on(async {
            let address = serve(
                b"220 ready\r\n".to_vec(),
                Some(b"211-Features\r\n"),
                b" UTF8\r\n".repeat(1024),
            );
            let mut ftp = AsyncFtpStream::connect(address).await.unwrap();
            assert_reply_too_large(ftp.feat().await.map(|_| ()));
        });
    }

    #[test]
    fn should_report_a_connection_closed_before_the_greeting() {
        smol::block_on(async {
            let result = AsyncFtpStream::connect(serve_and_hang_up()).await;
            assert_connection_closed(result.map(|_| ()));
        });
    }
}

#[cfg(test)]
mod flush_tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, ready};
    use std::thread;
    use std::time::Duration;

    use smol::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
    use smol::net::TcpStream;

    use super::super::data_stream::DataStream;
    use super::super::tls::SmolTlsStream;
    use super::ControlChannel;
    use crate::Status;
    use crate::command::Command;
    use crate::encoding::Utf8Encoding;

    /// Keeps written bytes until a flush, as a TLS stream keeps a record the socket did not take.
    #[derive(Debug)]
    struct HeldUntilFlush {
        socket: TcpStream,
        held: Vec<u8>,
    }

    impl AsyncRead for HeldUntilFlush {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.socket).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for HeldUntilFlush {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.held.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let this = &mut *self;
            while !this.held.is_empty() {
                let written = ready!(Pin::new(&mut this.socket).poll_write(cx, &this.held))?;
                this.held.drain(..written);
            }
            Pin::new(&mut this.socket).poll_flush(cx)
        }

        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.socket).poll_close(cx)
        }
    }

    impl SmolTlsStream for HeldUntilFlush {
        type InnerStream = TcpStream;

        fn tcp_stream(self) -> crate::FtpResult<TcpStream> {
            Ok(self.socket)
        }

        fn get_ref(&self) -> &TcpStream {
            &self.socket
        }

        fn mut_ref(&mut self) -> &mut Self::InnerStream {
            &mut self.socket
        }
    }

    /// Wraps `socket` into a control stream that keeps written bytes until a flush.
    fn held_until_flush(socket: TcpStream) -> DataStream<HeldUntilFlush> {
        DataStream::Ssl(Box::new(HeldUntilFlush {
            socket,
            held: Vec::new(),
        }))
    }

    #[test]
    fn should_send_a_command_the_stream_holds_until_flushed() {
        smol::block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(socket);
                let mut line = String::new();
                reader.read_line(&mut line)?;
                reader.get_mut().write_all(b"200 OK\r\n")?;
                Ok::<_, std::io::Error>(line)
            });
            let socket = TcpStream::connect(address).await.unwrap();
            let mut control = ControlChannel::new(held_until_flush(socket), Arc::new(Utf8Encoding));

            control.perform(Command::Noop).await.unwrap();
            let response = control.read_response(Status::CommandOk).await.unwrap();

            assert_eq!(server.join().unwrap().unwrap(), "NOOP\r\n");
            assert_eq!(response.status, Status::CommandOk);
        });
    }

    #[test]
    fn should_reach_the_socket_through_the_held_stream() {
        smol::block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut received = Vec::new();
                socket.read_to_end(&mut received).map(|_| received)
            });
            let socket = TcpStream::connect(address).await.unwrap();
            let local = socket.local_addr().unwrap();
            let control = ControlChannel::new(held_until_flush(socket), Arc::new(Utf8Encoding));
            assert_eq!(control.socket().peer_addr().unwrap(), address);

            let mut stream = control.reader.into_inner();
            stream.close().await.unwrap();
            assert!(server.join().unwrap().unwrap().is_empty());

            let DataStream::Ssl(mut tls) = stream else {
                panic!("the control stream must be the held TLS stream");
            };
            assert_eq!(tls.mut_ref().local_addr().unwrap(), local);
            assert_eq!(tls.tcp_stream().unwrap().local_addr().unwrap(), local);
        });
    }
}
