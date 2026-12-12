// Copyright (C) 2026, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use futures::future::BoxFuture;
use futures::FutureExt;
use futures_util::stream::FuturesUnordered;
use quiche::doq;
use quiche::doq::DoqError;
use quiche::doq::DoqResponse;
use quiche::doq::MAX_DNS_MESSAGE_LEN;
use tokio::select;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::SendError;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::OwnedPermit;
use tokio::sync::oneshot;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::sync::AcquireError;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::Semaphore;
use tokio::sync::TryAcquireError;
use tokio_stream::StreamExt;

use super::DoqCommand;
use super::DoqConnectionError;
use super::StreamClosed;
use super::StreamFailed;
use crate::metrics::Metrics;
use crate::quic::HandshakeInfo;
use crate::quic::QuicheConnection;
use crate::ApplicationOverQuic;
use crate::QuicResult;

/// The error that [`DoqQuerySender::try_send_query`] returns.
///
/// Each variant holds the query bytes, so the caller can send them again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrySendQueryError {
    /// No stream credit is free now, so the connection cannot open a stream
    /// for this query.
    ///
    /// [`DoqQuerySender::ready`] waits for credit. A consumer that owns a pool
    /// of connections can try another connection.
    WouldBlock(Bytes),

    /// The DNS message is larger than [`quiche::doq::MAX_DNS_MESSAGE_LEN`]
    /// bytes. The size check runs before the call takes stream credit.
    TooLarge(Bytes),

    /// The connection has closed or is closing. No later call can succeed.
    Closed(Bytes),
}

impl TrySendQueryError {
    /// Returns the query bytes that the call did not accept.
    pub fn into_data(self) -> Bytes {
        match self {
            Self::WouldBlock(data) |
            Self::TooLarge(data) |
            Self::Closed(data) => data,
        }
    }
}

impl fmt::Display for TrySendQueryError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self {
            Self::WouldBlock(_) => "no DoQ stream credit is available",
            Self::TooLarge(_) => "DNS message is too large for DoQ",
            Self::Closed(_) => "DoQ connection is closed",
        };

        write!(f, "{s}")
    }
}

impl Error for TrySendQueryError {}

/// A parked stream that waits for a free slot in its response channel. It
/// yields the stream ID and the reserved slot.
type ParkedStream = BoxFuture<
    'static,
    (
        u64,
        Result<OwnedPermit<Result<DoqResponse, StreamFailed>>, SendError<()>>,
    ),
>;

/// A query that the driver has not opened a stream for yet.
struct Submission {
    /// The DNS message without the length prefix.
    data: Bytes,
    /// One unit of stream credit. The driver forgets it when a stream ID is
    /// used. Dropping it returns the credit.
    permit: OwnedSemaphorePermit,
    /// The sending end of the query's response channel.
    response_tx: mpsc::Sender<Result<DoqResponse, StreamFailed>>,
    /// Sends the stream ID when the stream opens. The query handle closes the
    /// receiving end when it cancels the query.
    id_tx: oneshot::Sender<u64>,
}

/// The application handle that submits queries to a [`DoqClientDriver`].
///
/// Get one from [`DoqClientController::query_sender`]. The sender is
/// [`Clone`]. All clones share one stream-credit pool and submit to the same
/// connection. A sender cannot keep the connection open. Only the
/// [`DoqClientController`] does that.
///
/// # Admission
///
/// The driver grants one credit for each client-initiated bidirectional
/// stream that the server allows. [`try_send_query`](Self::try_send_query)
/// takes one credit and returns at once, without waiting for the stream to
/// open. It returns [`TrySendQueryError::WouldBlock`] when no credit is
/// available. This makes backpressure visible, so a consumer that owns a pool
/// of connections can choose another connection. Use
/// [`ready`](Self::ready) to wait for credit.
///
/// The driver adds credit only when the server raises its stream limit. A
/// cancelled or finished query does not return its credit. The server must
/// send `MAX_STREAMS` first. The driver never opens a stream without credit,
/// so the gated client does not send `STREAMS_BLOCKED`.
#[derive(Debug, Clone)]
pub struct DoqQuerySender {
    /// Sends submissions to the driver.
    submit_tx: mpsc::UnboundedSender<Submission>,
    /// Sends the stream ID and the error code of a query to cancel. Each
    /// [`DoqQuery`] gets a clone.
    cancel_tx: mpsc::UnboundedSender<(u64, DoqError)>,
    /// The stream credit that the driver fills. One permit is one stream that
    /// the peer allows.
    stream_credits: Arc<Semaphore>,
    /// The capacity of the response channel of each query.
    response_capacity: usize,
}

impl DoqQuerySender {
    /// Submits one DNS query without waiting.
    ///
    /// `data` is the DNS message without the 2-octet length prefix. The
    /// caller sets Message ID 0 ([RFC 9250, Section 4.2.1]). The driver sends
    /// the bytes unchanged.
    ///
    /// On success the query is queued for the driver. The call does not wait
    /// for the stream to open. Read the responses from the returned
    /// [`DoqQuery`]. The query holds one unit of stream credit until the
    /// driver opens its stream, or until the driver drops the query before
    /// that.
    ///
    /// # Errors
    ///
    /// * [`TrySendQueryError::TooLarge`] if `data` is longer than
    ///   [`quiche::doq::MAX_DNS_MESSAGE_LEN`] bytes. This check runs first.
    /// * [`TrySendQueryError::WouldBlock`] if no credit is available. This
    ///   includes the time before the connection is established.
    /// * [`TrySendQueryError::Closed`] if the driver has closed or dropped.
    ///
    /// [RFC 9250, Section 4.2.1]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.2.1
    pub fn try_send_query(
        &self, data: Bytes,
    ) -> Result<DoqQuery, TrySendQueryError> {
        if data.len() > MAX_DNS_MESSAGE_LEN {
            return Err(TrySendQueryError::TooLarge(data));
        }

        let permit = match self.stream_credits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) =>
                return Err(TrySendQueryError::WouldBlock(data)),
            Err(TryAcquireError::Closed) =>
                return Err(TrySendQueryError::Closed(data)),
        };

        let (response_tx, response_rx) = mpsc::channel(self.response_capacity);
        let (id_tx, id_rx) = oneshot::channel();

        let submission = Submission {
            data,
            permit,
            response_tx,
            id_tx,
        };

        match self.submit_tx.send(submission) {
            Ok(()) => Ok(DoqQuery {
                response_rx,
                cancel_tx: Some(self.cancel_tx.clone()),
                stream_id: None,
                id_rx: Some(id_rx),
            }),

            // The driver is gone. Dropping the permit returns the credit.
            Err(SendError(submission)) =>
                Err(TrySendQueryError::Closed(submission.data)),
        }
    }

    /// Waits until the connection has stream credit. Sends nothing.
    ///
    /// Credit can be gone again when this returns, because other senders
    /// share the pool. A following [`try_send_query`](Self::try_send_query)
    /// can still return [`TrySendQueryError::WouldBlock`]. The wait is cancel
    /// safe. Credit that the pool assigned to a pending wait stays with that
    /// wait until the caller polls or drops it.
    ///
    /// # Errors
    ///
    /// Returns [`AcquireError`] when the connection has closed or the driver
    /// has dropped.
    pub async fn ready(&self) -> Result<(), AcquireError> {
        self.stream_credits.acquire().await.map(drop)
    }
}

/// The application's handle for one outstanding DoQ query.
///
/// Read responses with [`next_response`](Self::next_response). A DNS
/// transaction can have several responses, for example a zone transfer
/// ([RFC 9250, Section 5.7]).
///
/// # Cancellation and deadlines
///
/// The driver has no query timers. The application owns query deadlines.
/// Combine a timeout with [`cancel`](Self::cancel) or a drop. A drop of the
/// handle sends `STOP_SENDING` with [`DoqError::RequestCancelled`]
/// ([RFC 9250, Section 4.3.1]), unless the query has already ended or was
/// cancelled. Peer stream credit does not return after a cancel until the
/// server sends `MAX_STREAMS`.
///
/// [RFC 9250, Section 4.3.1]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.3.1
/// [RFC 9250, Section 5.7]: https://datatracker.ietf.org/doc/html/rfc9250#section-5.7
#[derive(Debug)]
pub struct DoqQuery {
    /// The query's bounded response channel.
    response_rx: mpsc::Receiver<Result<DoqResponse, StreamFailed>>,
    /// `Some` while a drop must cancel the query. `None` after a terminal
    /// item.
    cancel_tx: Option<mpsc::UnboundedSender<(u64, DoqError)>>,
    /// The stream ID, once this handle has seen it.
    stream_id: Option<u64>,
    /// Receives the stream ID from the driver. `None` once consumed.
    id_rx: Option<oneshot::Receiver<u64>>,
}

impl DoqQuery {
    /// Returns the next response item, or `None` when no more items follow.
    ///
    /// The items of one query are:
    ///
    /// 1. Zero or more `Ok(`[`DoqResponse::Message`]`)` items.
    /// 2. One terminal item: `Ok(`[`DoqResponse::Finished`]`)`,
    ///    `Ok(`[`DoqResponse::Reset`]`)`, or `Err(`[`StreamFailed`]`)`.
    ///
    /// Any other item, including a [`DoqResponse`] variant added later, is
    /// not terminal.
    ///
    /// `Reset` carries the raw peer error code. The caller maps unknown codes
    /// to `UnspecifiedError` ([RFC 9250, Section 4.3.4]).
    ///
    /// After a terminal item, this returns `None`. `None` before a terminal
    /// item means only that the connection ended. The wait is cancel safe.
    ///
    /// [RFC 9250, Section 4.3.4]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.3.4
    pub async fn next_response(
        &mut self,
    ) -> Option<Result<DoqResponse, StreamFailed>> {
        // `cancel_tx` is `None` after a terminal item. No more items follow,
        // so return `None` without a wait on the channel.
        self.cancel_tx.as_ref()?;

        let item = self.response_rx.recv().await?;

        // A terminal item ends the query. The handle then sends no cancel,
        // and the next call returns `None`. Any other item, including an
        // unknown `DoqResponse` variant, is not terminal.
        if matches!(
            item,
            Ok(DoqResponse::Finished) | Ok(DoqResponse::Reset(_)) | Err(_)
        ) {
            self.cancel_tx = None;
        }

        Some(item)
    }

    /// Cancels the query with a DoQ error code.
    ///
    /// Two cases:
    ///
    /// 1. The handle has not seen the stream ID. The handle sends no cancel
    ///    message. If the driver has not opened a stream yet, it drops the
    ///    query and the credit returns. If it opens the stream at the same
    ///    time, it cancels the stream with `RequestCancelled`.
    /// 2. The handle has seen the stream ID. The driver sends `STOP_SENDING`
    ///    with `error`. It also sends `RESET_STREAM` if the query is not fully
    ///    sent.
    ///
    /// The call consumes the handle. A call after a terminal item sends
    /// nothing.
    pub fn cancel(mut self, error: DoqError) {
        self.send_cancel(error);
    }

    /// Sends one cancel for the stream, if the handle can cancel and has seen
    /// the stream ID.
    fn send_cancel(&mut self, error: DoqError) {
        let Some(tx) = self.cancel_tx.take() else {
            return;
        };

        // After `close`, a send from the driver fails. `stream_id` still
        // returns an ID that the driver sent before `close`.
        if let Some(rx) = self.id_rx.as_mut() {
            rx.close();
        }

        if let Some(stream_id) = self.stream_id() {
            let _ = tx.send((stream_id, error));
        }
    }

    /// Returns the stream ID if the stream has opened.
    ///
    /// Returns `None` before the stream opens, and when the query ended
    /// before it opened.
    pub fn stream_id(&mut self) -> Option<u64> {
        if let Some(rx) = self.id_rx.as_mut() {
            match rx.try_recv() {
                Ok(id) => {
                    self.stream_id = Some(id);
                    self.id_rx = None;
                },
                Err(TryRecvError::Empty) => (),
                Err(TryRecvError::Closed) => self.id_rx = None,
            }
        }

        self.stream_id
    }

    /// Waits until the stream opens and returns its ID.
    ///
    /// The wait is cancel safe.
    ///
    /// # Errors
    ///
    /// Returns [`StreamClosed`] if the query ends before its stream opens.
    /// Causes are a failure to open the stream and a connection close.
    pub async fn opened(&mut self) -> Result<u64, StreamClosed> {
        if let Some(rx) = self.id_rx.as_mut() {
            let result = rx.await;

            self.id_rx = None;
            self.stream_id = result.ok();
        }

        self.stream_id.ok_or(StreamClosed)
    }
}

impl Drop for DoqQuery {
    fn drop(&mut self) {
        self.send_cancel(DoqError::RequestCancelled);
    }
}

/// The application handle that controls one [`DoqClientDriver`] connection.
///
/// [`DoqClientDriver::new`] returns one controller with each driver. The
/// controller has three jobs:
/// 1. [`query_sender`](Self::query_sender) gives a [`DoqQuerySender`]. Use it
///    to send queries.
/// 2. [`close_connection`](Self::close_connection) closes the connection.
/// 3. [`closed`](Self::closed) waits until the driver drops.
///
/// The controller is not [`Clone`]. When it drops, the driver closes the
/// connection with [`DoqError::NoError`]. A [`DoqQuerySender`] does not keep
/// the connection open. After the close, each open query ends without a
/// terminal item, so [`DoqQuery::next_response`] returns `None`.
/// [`DoqQuerySender`] calls return [`TrySendQueryError::Closed`].
#[derive(Debug)]
pub struct DoqClientController {
    /// Sends [`DoqCommand`]s to the driver. Only this controller holds it.
    cmd_tx: mpsc::UnboundedSender<DoqCommand>,
    /// A [`DoqQuerySender`] for this connection.
    /// [`query_sender`](Self::query_sender) returns a clone of it.
    sender: DoqQuerySender,
}

impl DoqClientController {
    /// Returns a new [`DoqQuerySender`] for this connection.
    pub fn query_sender(&self) -> DoqQuerySender {
        self.sender.clone()
    }

    /// Queues a request to close the connection with a DoQ error code and
    /// reason. See [`DoqCommand::CloseConnection`].
    ///
    /// This method does not wait for the transport close. After the driver
    /// handles the request, [`DoqQuerySender`] calls return
    /// [`TrySendQueryError::Closed`] and open queries end without a terminal
    /// item. Wait for [`closed`](Self::closed), then read the close codes from
    /// [`QuicConnection::audit_log_stats`](crate::QuicConnection::audit_log_stats).
    pub fn close_connection(&self, error: DoqError, reason: Vec<u8>) {
        let _ = self
            .cmd_tx
            .send(DoqCommand::CloseConnection { error, reason });
    }

    /// Resolves when the driver has dropped.
    ///
    /// The IO worker drops the driver after it has closed the connection and
    /// written the close codes. Read the local and peer error codes from
    /// [`QuicConnection::audit_log_stats`](crate::QuicConnection::audit_log_stats)
    /// after this resolves. The driver also drops after a failed handshake.
    pub async fn closed(&self) {
        self.cmd_tx.closed().await
    }
}

/// A thin [`ApplicationOverQuic`] pump over [`quiche::doq::Connection`],
/// speaking the DoQ transport in the client role.
///
/// See [Use the client](super#use-the-client) in the module docs for the
/// settings, the connect call, the split into driver, controller, and query
/// handles, and a query example.
///
/// The driver sends queries over one QUIC connection and moves opaque DNS
/// messages between that connection and the [`DoqQuery`] handles.
/// [`quiche::doq::Connection`] does the framing and the
/// [RFC 9250, Section 4.3.3] protocol-error rules. An application that talks
/// to many servers owns a pool of clients.
///
/// # Flow control
///
/// Unread response bytes of parked streams share the connection flow-control
/// window. Size the connection window `W` so that `W >= k * S`. Here `k` is
/// the number of streams that can park at once and `S` is the per-stream
/// window. Otherwise all streams can stall. A query whose response channel is
/// full parks only that stream.
///
/// # Lifetime
///
/// The connection ends when the controller drops, when the application calls
/// [`DoqClientController::close_connection`], or when the transport fails.
/// The IO worker owns the driver and drops it when the connection ends.
///
/// [RFC 9250, Section 4.3.3]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.3.3
pub struct DoqClientDriver {
    /// The DoQ transport connection. Set in `on_conn_established`.
    conn: Option<doq::Connection>,

    /// Receives submissions from senders.
    submit_rx: mpsc::UnboundedReceiver<Submission>,
    /// Receives the stream ID and the error code of each query to cancel
    /// from query handles.
    cancel_rx: mpsc::UnboundedReceiver<(u64, DoqError)>,
    /// Receives [`DoqCommand`]s from the controller.
    cmd_rx: mpsc::UnboundedReceiver<DoqCommand>,

    /// The free stream credit. One permit is one stream that the peer allows.
    stream_credits: Arc<Semaphore>,
    /// The stream credits that are not spent yet.
    ///
    /// This count equals the available permits in `stream_credits` plus the
    /// permits that submissions hold before their streams open. The
    /// semaphore reports only the available permits, so the driver keeps
    /// this count. It stays at or below `peer_streams_left_bidi()`.
    unspent_stream_credits: u64,

    /// The open queries, by stream ID.
    ///
    /// The driver adds an entry when it opens the stream of a query. It
    /// removes the entry when the query ends. Three cases:
    /// 1. The driver sends a terminal item.
    /// 2. The application cancels the query.
    /// 3. `fail_all` clears the map.
    ///
    /// A stream ID that is not in the map has no open query.
    ///
    /// The value is the driver's end of the query's response channel. It is
    /// `None` while the stream is parked in `waiting`. `read_stream` parks the
    /// stream when the channel has no free slot, and `resume` puts the sender
    /// back.
    streams:
        HashMap<u64, Option<mpsc::Sender<Result<DoqResponse, StreamFailed>>>>,
    /// Parked streams. Each one waits for a free slot on its response channel.
    waiting: FuturesUnordered<ParkedStream>,

    /// Set once the driver has closed, or has started to close, the
    /// connection. The driver then ignores all work.
    closing: bool,
}

impl DoqClientDriver {
    /// Builds a new [`DoqClientDriver`] and its paired
    /// [`DoqClientController`].
    ///
    /// Configure the transport with
    /// [`QuicSettings`](crate::settings::QuicSettings). Set `alpn` to
    /// [`DOQ_ALPN`](super::DOQ_ALPN), because the default ALPN is `h3`. Choose
    /// the flow-control limits and `max_idle_timeout`. This constructor only
    /// chooses the response channel capacity.
    ///
    /// `response_capacity` is the number of response items that each query
    /// can buffer. A response message can hold up to
    /// [`quiche::doq::MAX_DNS_MESSAGE_LEN`] bytes, so a capacity of
    /// 16 can buffer about 1 MiB for each query. When a query's channel is
    /// full, the driver stops reading that stream until the application reads
    /// an item. The unread bytes stay in the QUIC layer under flow control.
    ///
    /// The application controls the number of queries in flight by what it
    /// submits. The driver has no cap and no query timers.
    ///
    /// # Errors
    ///
    /// Returns a boxed [`io::Error`] with [`io::ErrorKind::InvalidInput`] if
    /// `response_capacity` is zero or exceeds
    /// [`tokio::sync::Semaphore::MAX_PERMITS`].
    pub fn new(
        response_capacity: usize,
    ) -> QuicResult<(Self, DoqClientController)> {
        if response_capacity == 0 || response_capacity > Semaphore::MAX_PERMITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid DoQ response capacity: {response_capacity}"),
            )
            .into());
        }

        let (submit_tx, submit_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let stream_credits = Arc::new(Semaphore::new(0));

        let sender = DoqQuerySender {
            submit_tx,
            cancel_tx,
            stream_credits: Arc::clone(&stream_credits),
            response_capacity,
        };

        Ok((
            DoqClientDriver {
                conn: None,
                submit_rx,
                cancel_rx,
                cmd_rx,
                stream_credits,
                unspent_stream_credits: 0,
                streams: HashMap::new(),
                waiting: FuturesUnordered::new(),
                closing: false,
            },
            DoqClientController { cmd_tx, sender },
        ))
    }

    /// Returns the DoQ connection, or an error before establishment.
    fn conn_mut(&mut self) -> QuicResult<&mut doq::Connection> {
        self.conn
            .as_mut()
            .ok_or_else(|| DoqConnectionError::ConnectionNotEstablished.into())
    }

    /// Adds permits to `stream_credits` until `unspent_stream_credits`
    /// equals `peer_streams_left_bidi()`.
    ///
    /// The driver adds the difference to `unspent_stream_credits`.
    ///
    /// `unspent_stream_credits` stays at or below
    /// [`Semaphore::MAX_PERMITS`]. The semaphore panics when its permits
    /// exceed that limit, also when a held permit returns. The count includes
    /// the held permits, so the limit holds after they return. When the limit
    /// stops a top-up, a later top-up adds the rest.
    fn top_up_credits(&mut self, qconn: &QuicheConnection) {
        let Some(missing) = qconn
            .peer_streams_left_bidi()
            .checked_sub(self.unspent_stream_credits)
        else {
            return;
        };
        let room = (Semaphore::MAX_PERMITS as u64)
            .saturating_sub(self.unspent_stream_credits);
        let add = missing.min(room);

        if add == 0 {
            return;
        }

        // `add` is at most `Semaphore::MAX_PERMITS`, so it fits in `usize`.
        self.stream_credits.add_permits(add as usize);
        self.unspent_stream_credits += add;
    }

    /// Forgets every query and closes the credit semaphore. Handles end
    /// without a terminal item.
    ///
    /// The caller has closed the connection or the connection is gone.
    ///
    /// The driver drains both channels. A dropped submission returns its
    /// credit and ends its handle. The cancel messages hold no resources. The
    /// drain only avoids wake-ups for work that the driver ignores.
    fn fail_all(&mut self) {
        self.closing = true;
        self.stream_credits.close();
        self.streams.clear();
        self.waiting.clear();

        while self.submit_rx.try_recv().is_ok() {}
        while self.cancel_rx.try_recv().is_ok() {}
    }

    /// Closes the connection with a DoQ error code, then fails all queries.
    fn begin_close(
        &mut self, qconn: &mut QuicheConnection, error: DoqError, reason: &[u8],
    ) {
        let _ = qconn.close(true, error.to_wire(), reason);
        self.fail_all();
    }

    /// Fails one query and keeps the connection open.
    ///
    /// Cancels the stream with `DOQ_INTERNAL_ERROR`, then reads the stream.
    /// After the cancel, the DoQ connection does not know the stream, so the
    /// read delivers [`StreamFailed`]. The cancel result is ignored. The stream
    /// can already be gone from the DoQ connection.
    fn fail_stream(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> QuicResult<()> {
        let _ = self.conn_mut()?.cancel_query(
            qconn,
            stream_id,
            DoqError::InternalError.to_wire(),
        );

        self.read_stream(qconn, stream_id)
    }

    /// Reads items from `stream_id` into its response channel.
    ///
    /// Reserves a slot before each `recv_response` call. A full channel parks
    /// only this stream. A closed channel stops the reads and takes no wire
    /// action. The cancel from the dropped `DoqQuery` owns the wire action. An
    /// HTTP/3 driver sends `STOP_SENDING` here instead.
    ///
    /// When the DoQ connection does not know the stream, the read delivers
    /// [`StreamFailed`] as the terminal item.
    fn read_stream(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> QuicResult<()> {
        loop {
            let Some(Some(response_tx)) = self.streams.get(&stream_id) else {
                return Ok(());
            };
            let permit = match response_tx.clone().try_reserve_owned() {
                Ok(permit) => permit,
                Err(TrySendError::Closed(_)) => return Ok(()),
                // Park the stream. The future owns the sender and waits for a
                // free slot. `None` in `streams` marks the stream as parked.
                Err(TrySendError::Full(response_tx)) => {
                    self.streams.insert(stream_id, None);
                    self.waiting.push(
                        async move {
                            (stream_id, response_tx.reserve_owned().await)
                        }
                        .boxed(),
                    );
                    return Ok(());
                },
            };

            match self.conn_mut()?.recv_response(qconn, stream_id) {
                Ok(item) => {
                    // An unknown `DoqResponse` variant is not terminal. The
                    // driver delivers it and keeps reading.
                    let terminal = matches!(
                        item,
                        DoqResponse::Finished | DoqResponse::Reset(_)
                    );

                    permit.send(Ok(item));

                    if terminal {
                        self.streams.remove(&stream_id);
                        return Ok(());
                    }
                },

                // No complete item yet. The connection reports readiness
                // again.
                Err(doq::Error::Done) => return Ok(()),

                // `recv_response` has already closed the connection.
                Err(doq::Error::ProtocolError) => {
                    drop(permit);
                    self.fail_all();
                    return Ok(());
                },

                // The driver tracks this query, but the DoQ connection does
                // not.
                Err(doq::Error::UnknownStream) => {
                    permit.send(Err(StreamFailed));
                    self.streams.remove(&stream_id);
                    return Ok(());
                },

                // Cancel the stream. The next pass gets `UnknownStream` and
                // delivers `StreamFailed`.
                Err(doq::Error::TransportError(_)) => {
                    drop(permit);
                    let _ = self.conn_mut()?.cancel_query(
                        qconn,
                        stream_id,
                        DoqError::InternalError.to_wire(),
                    );
                },

                Err(err) => return Err(err.into()),
            }
        }
    }

    /// Flushes the buffered query bytes of `stream_id`.
    fn flush_stream(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> QuicResult<()> {
        match self.conn_mut()?.flush_query(qconn, stream_id) {
            Ok(()) |
            Err(doq::Error::UnknownStream) |
            Err(doq::Error::TransportError(
                quiche::Error::InvalidStreamState(_),
            )) => Ok(()),

            // `flush_query` has closed the connection, or the connection
            // was already closing.
            Err(doq::Error::ProtocolError) | Err(doq::Error::Done) => {
                self.fail_all();
                Ok(())
            },

            Err(doq::Error::TransportError(_)) =>
                self.fail_stream(qconn, stream_id),

            Err(err) => Err(err.into()),
        }
    }

    /// Opens a stream for `sub`, unless the query handle has already
    /// cancelled it.
    ///
    /// A cancelled submission is dropped without a packet, and its permit
    /// returns.
    fn open_query(
        &mut self, qconn: &mut QuicheConnection, sub: Submission,
    ) -> QuicResult<()> {
        if sub.id_tx.is_closed() {
            return Ok(());
        }

        self.open_stream(qconn, sub)
    }

    /// Opens a stream for `sub`.
    ///
    /// The driver compares the peer's remaining stream credit before and
    /// after the call. A drop means that the call used a stream ID. The
    /// driver then forgets the permit and lowers `unspent_stream_credits` by
    /// one. This also applies when the call returns an error after it used
    /// the ID.
    ///
    /// Stream credit never exceeds the peer's remaining streams. So
    /// `send_query` does not return `StreamLimit` for a query that holds a
    /// permit.
    ///
    /// When the handle closed the ID channel after the cancel check in
    /// `open_query`, the driver cancels the new stream with
    /// `RequestCancelled`.
    fn open_stream(
        &mut self, qconn: &mut QuicheConnection, sub: Submission,
    ) -> QuicResult<()> {
        let before = qconn.peer_streams_left_bidi();
        let result = self.conn_mut()?.send_query(qconn, &sub.data);
        let used_id = qconn.peer_streams_left_bidi() < before;

        let Submission {
            permit,
            response_tx,
            id_tx,
            ..
        } = sub;

        if used_id {
            self.unspent_stream_credits =
                self.unspent_stream_credits.saturating_sub(1);
            permit.forget();
        } else {
            drop(permit);
        }

        match result {
            Ok(stream_id) => {
                if id_tx.send(stream_id).is_err() {
                    self.cancel(qconn, stream_id, DoqError::RequestCancelled)?;
                    return Ok(());
                }

                self.streams.insert(stream_id, Some(response_tx));
            },

            // `send_query` has already closed the connection.
            Err(doq::Error::ProtocolError) => self.fail_all(),

            // The query went out, but no ID is left for the next one. Quiche
            // returns `StreamLimit` first, so this error has no known
            // trigger. The check stays as a defense.
            Err(doq::Error::StreamIdExhausted) =>
                self.begin_close(qconn, DoqError::InternalError, b""),

            // Only this query fails. The channel is new and empty, so the
            // send succeeds. The dropped `id_tx` fails `opened`.
            Err(_) => {
                let _ = response_tx.try_send(Err(StreamFailed));
            },
        }

        Ok(())
    }

    /// Cancels the query on `stream_id`.
    ///
    /// `cancel_query` returns only `UnknownStream` or a transport error. The
    /// handle has dropped its response channel, so the driver delivers
    /// nothing.
    fn cancel(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64, error: DoqError,
    ) -> QuicResult<()> {
        match self
            .conn_mut()?
            .cancel_query(qconn, stream_id, error.to_wire())
        {
            Ok(()) |
            Err(doq::Error::UnknownStream) |
            Err(doq::Error::TransportError(_)) => (),

            Err(err) => return Err(err.into()),
        }

        self.streams.remove(&stream_id);

        Ok(())
    }

    /// Opens `first`, then every submission that waits in the channel, in
    /// order.
    ///
    /// `wait_for_data` waits with `submit_rx.recv()`, which removes the
    /// message it waits for. The receiver has no method that waits without
    /// removing a message. So the select gives the first submission to this
    /// function, and this function takes the rest with `try_recv`. `next`
    /// holds the submission to handle. The first submission and the later
    /// ones then go through one loop and one `closing` check.
    ///
    /// The loop stops when the connection is closing. The submission in
    /// `sub` then drops, so its permit returns and its handle ends.
    fn handle_submissions(
        &mut self, qconn: &mut QuicheConnection, first: Submission,
    ) -> QuicResult<()> {
        let mut next = Some(first);

        while let Some(sub) = next.take() {
            if self.closing {
                break;
            }

            self.open_query(qconn, sub)?;

            next = self.submit_rx.try_recv().ok();
        }

        Ok(())
    }

    /// Cancels `first`, then every cancel that waits in the channel, in
    /// order.
    ///
    /// The loop has the same shape as [`handle_submissions`] for the same
    /// reason: `cancel_rx.recv()` in `wait_for_data` removes the first cancel.
    /// The loop stops when the connection is closing.
    ///
    /// [`handle_submissions`]: Self::handle_submissions
    fn handle_cancels(
        &mut self, qconn: &mut QuicheConnection, first: (u64, DoqError),
    ) -> QuicResult<()> {
        let mut next = Some(first);

        while let Some((stream_id, error)) = next.take() {
            if self.closing {
                break;
            }

            self.cancel(qconn, stream_id, error)?;

            next = self.cancel_rx.try_recv().ok();
        }

        Ok(())
    }

    /// Continues a parked stream when its wait ends.
    ///
    /// The driver gets `reserved` from `waiting.next()` in `wait_for_data` or
    /// `process_writes`.
    fn resume(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
        reserved: Result<
            OwnedPermit<Result<DoqResponse, StreamFailed>>,
            SendError<()>,
        >,
    ) -> QuicResult<()> {
        // No entry means the application cancelled the query while it waited.
        let Some(entry) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };

        // The wait fails when the channel is closed. The cancel from the
        // dropped `DoqQuery` owns the wire action.
        let Ok(permit) = reserved else {
            return Ok(());
        };

        // The entry is `None` while the stream is parked. Release the reserved
        // slot and put the sender back. `read_stream` reserves its own slot
        // for each item.
        *entry = Some(permit.release());

        self.read_stream(qconn, stream_id)
    }
}

impl Drop for DoqClientDriver {
    /// Closes the credit semaphore, so senders fail after a failed handshake.
    /// In that case `on_conn_close` never runs.
    fn drop(&mut self) {
        self.stream_credits.close();
    }
}

impl ApplicationOverQuic for DoqClientDriver {
    fn on_conn_established(
        &mut self, qconn: &mut QuicheConnection, _handshake_info: &HandshakeInfo,
    ) -> QuicResult<()> {
        self.conn = Some(doq::Connection::with_transport(qconn)?);
        Ok(())
    }

    #[inline]
    fn should_act(&self) -> bool {
        self.conn.is_some()
    }

    /// Reads from every query stream that the DoQ connection reports as
    /// readable. The worker calls this only after packets arrive.
    fn process_reads(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
        self.conn_mut()?;

        while !self.closing {
            match self.conn_mut()?.poll(qconn) {
                Ok((stream_id, doq::Event::Data)) =>
                    self.read_stream(qconn, stream_id)?,

                // The client role emits only `Data`.
                Ok(_) => (),

                Err(doq::Error::Done) => break,

                // `poll` has already closed the connection. Keep the worker
                // loop alive, so that it sends the close.
                Err(doq::Error::ProtocolError) => {
                    self.fail_all();
                    return Ok(());
                },

                Err(doq::Error::TransportError(
                    quiche::Error::InvalidStreamState(stream_id),
                )) => self.fail_stream(qconn, stream_id)?,

                Err(doq::Error::TransportError(_)) => {
                    self.begin_close(qconn, DoqError::InternalError, b"");
                    return Ok(());
                },

                Err(err) => return Err(err.into()),
            }
        }

        Ok(())
    }

    /// Flushes writable query streams, adds stream credit, and resumes parked
    /// streams. The worker calls this when the connection is established.
    fn process_writes(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
        self.conn_mut()?;

        if self.closing {
            return Ok(());
        }

        // `stream_writable_next` returns, one at a time, each stream that can
        // send more data now. The driver flushes the query bytes that quiche
        // still holds for those streams. A stream that is not in `streams` has
        // no open query, for example because the query ended before all its
        // bytes went out. The driver skips it.
        while let Some(stream_id) = qconn.stream_writable_next() {
            if self.streams.contains_key(&stream_id) {
                self.flush_stream(qconn, stream_id)?;
            }
        }

        // The peer allows more streams with a MAX_STREAMS frame. quiche
        // processes this frame in `qconn.recv`, before the worker calls
        // `process_reads` and `process_writes`. `top_up_credits` reads the new
        // limit and updates the stream credits.
        self.top_up_credits(qconn);

        // Resume each parked stream whose response channel has a free slot.
        // `now_or_never` polls `waiting` once and does not wait. It gives only
        // the futures that are ready now. The other streams stay parked, and
        // `wait_for_data` waits for them.
        while let Some(Some((stream_id, reserved))) =
            self.waiting.next().now_or_never()
        {
            self.resume(qconn, stream_id, reserved)?;
        }

        Ok(())
    }

    fn on_conn_close<M: Metrics>(
        &mut self, _qconn: &mut QuicheConnection, _metrics: &M,
        _connection_result: &QuicResult<()>,
    ) {
        self.fail_all();
    }

    /// Waits for a command, a cancel, a submission, or a parked stream that
    /// can resume.
    ///
    /// The worker calls `process_reads` only after packets arrive and
    /// `process_writes` only when the connection is established. A submission
    /// or a cancel is not a packet. So this method handles them, and the
    /// worker then calls `process_writes`.
    ///
    /// The biased select checks these branches in order:
    ///
    /// 1. Commands, while the driver is not closing. A closed command channel
    ///    means that the controller dropped. The driver then closes the
    ///    connection with `DOQ_NO_ERROR`, once.
    /// 2. Cancels. A cancel frees work and needs no stream credit.
    /// 3. Submissions. `handle_submissions` opens a stream for each one.
    /// 4. Parked streams that can resume.
    ///
    /// When all branches are disabled, or no work is ready, the method stays
    /// pending, so that the worker can handle packets and timers. The idle
    /// state and the closing state stay pending.
    ///
    /// The worker can cancel this wait at any time. Each branch awaits only a
    /// cancel-safe receive. The handler of a branch has no await point, so a
    /// received message is always handled.
    async fn wait_for_data(
        &mut self, qconn: &mut QuicheConnection,
    ) -> QuicResult<()> {
        self.conn_mut()?;

        select! {
            biased;

            cmd = self.cmd_rx.recv(), if !self.closing => {
                match cmd {
                    Some(DoqCommand::CloseConnection { error, reason }) =>
                        self.begin_close(qconn, error, &reason),
                    // The controller dropped. Close the connection with
                    // `NoError`.
                    None => self.begin_close(qconn, DoqError::NoError, b""),
                }

                Ok(())
            },

            Some(cancel) = self.cancel_rx.recv() =>
                self.handle_cancels(qconn, cancel),

            Some(sub) = self.submit_rx.recv() =>
                self.handle_submissions(qconn, sub),

            Some((stream_id, reserved)) = self.waiting.next() =>
                self.resume(qconn, stream_id, reserved),

            // All branches are disabled. Stay pending, so that the worker
            // can handle packets and timers.
            else => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc::error::TryRecvError;

    use super::*;
    use crate::doq::test_utils::default_quiche_config;
    use crate::doq::test_utils::next;
    use crate::doq::test_utils::submit;
    use crate::doq::test_utils::DoqClientDriverTestHelper;

    /// Returns true if `query` has no item ready now.
    fn is_idle(query: &mut DoqQuery) -> bool {
        query.next_response().now_or_never().is_none()
    }

    /// Returns true if `wait_for_data` is pending.
    fn wait_is_pending(helper: &mut DoqClientDriverTestHelper) -> bool {
        tokio::task::unconstrained(
            helper.driver.wait_for_data(&mut helper.pipe.client),
        )
        .now_or_never()
        .is_none()
    }

    #[tokio::test]
    async fn too_large_is_rejected_before_taking_credit() {
        // Without credit, the size check still comes first.
        let big = Bytes::from(vec![0u8; MAX_DNS_MESSAGE_LEN + 1]);
        let helper = DoqClientDriverTestHelper::without_handshake(4).unwrap();
        assert_eq!(
            helper.sender.try_send_query(big.clone()).unwrap_err(),
            TrySendQueryError::TooLarge(big.clone())
        );

        // With credit, a rejected query leaves the credit pool unchanged.
        let helper = DoqClientDriverTestHelper::new(4).unwrap();
        let credits = helper.driver.stream_credits.available_permits();
        assert!(credits > 0);
        assert_eq!(
            helper.sender.try_send_query(big.clone()).unwrap_err(),
            TrySendQueryError::TooLarge(big)
        );
        assert_eq!(helper.driver.stream_credits.available_permits(), credits);

        // The largest message that the length field can describe is accepted.
        let largest = Bytes::from(vec![0u8; MAX_DNS_MESSAGE_LEN]);
        assert!(helper.sender.try_send_query(largest).is_ok());
    }

    #[tokio::test]
    async fn full_channel_parks_one_stream_while_another_progresses() {
        // A response channel with room for one item.
        let mut helper = DoqClientDriverTestHelper::new(1).unwrap();
        let mut a = submit(&helper, b"a");
        let mut b = submit(&helper, b"b");
        helper.advance_and_run_loop().unwrap();
        let (id_a, _) = helper.peer_next_query().unwrap();
        let (id_b, _) = helper.peer_next_query().unwrap();

        // Stream A gets two messages and stream B gets one with FIN.
        helper.peer_send_response(id_a, b"a1", false).unwrap();
        helper.peer_send_response(id_a, b"a2", false).unwrap();
        helper.peer_send_response(id_b, b"b1", true).unwrap();
        helper.advance_and_run_loop().unwrap();

        // Both channels are full, so both streams are parked. No item is lost.
        assert_eq!(helper.driver.waiting.len(), 2);

        // The application reads only stream B. B resumes and ends, while A
        // stays parked with one item in its channel.
        assert_eq!(next(&mut b), Some(Ok(DoqResponse::Message(b"b1".to_vec()))));
        helper.work_loop_iter().unwrap();
        assert_eq!(next(&mut b), Some(Ok(DoqResponse::Finished)));
        helper.work_loop_iter().unwrap();
        assert_eq!(helper.driver.waiting.len(), 1);

        // Reading the item of A frees a slot. A resumes and gets its next item.
        assert_eq!(next(&mut a), Some(Ok(DoqResponse::Message(b"a1".to_vec()))));
        assert!(is_idle(&mut a));
        helper.work_loop_iter().unwrap();
        assert_eq!(next(&mut a), Some(Ok(DoqResponse::Message(b"a2".to_vec()))));
        assert!(helper.pipe.client.local_error().is_none());
    }

    #[tokio::test]
    async fn finished_waits_for_a_slot() {
        // The response and FIN arrive together. The response fills the channel.
        // `Finished` waits until the application reads the response.
        let mut helper = DoqClientDriverTestHelper::new(1).unwrap();
        let mut query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();
        helper.peer_send_response(id, b"x", true).unwrap();
        helper.advance_and_run_loop().unwrap();
        assert_eq!(helper.driver.waiting.len(), 1);

        assert_eq!(
            next(&mut query),
            Some(Ok(DoqResponse::Message(b"x".to_vec())))
        );
        assert!(is_idle(&mut query));
        helper.work_loop_iter().unwrap();
        assert_eq!(next(&mut query), Some(Ok(DoqResponse::Finished)));
        assert!(helper.driver.streams.is_empty());
    }

    #[tokio::test]
    async fn reset_waits_for_a_slot() {
        // The first response fills the channel. A later peer reset waits until
        // the application reads that response.
        let mut helper = DoqClientDriverTestHelper::new(1).unwrap();
        let mut query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();
        helper.peer_send_response(id, b"x", false).unwrap();
        helper.advance_and_run_loop().unwrap();
        assert_eq!(helper.driver.waiting.len(), 1);

        helper
            .peer
            .reset_stream(&mut helper.pipe.server, id, 0x55)
            .unwrap();
        helper.advance_and_run_loop().unwrap();

        assert_eq!(
            next(&mut query),
            Some(Ok(DoqResponse::Message(b"x".to_vec())))
        );
        assert!(is_idle(&mut query));
        helper.work_loop_iter().unwrap();
        assert_eq!(next(&mut query), Some(Ok(DoqResponse::Reset(0x55))));
        assert_eq!(next(&mut query), None);
    }

    #[tokio::test]
    async fn stream_failed_waits_for_a_slot() {
        // The first response fills the channel and parks the stream.
        let mut helper = DoqClientDriverTestHelper::new(1).unwrap();
        let mut query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();
        helper.peer_send_response(id, b"x", false).unwrap();
        helper.advance_and_run_loop().unwrap();
        assert_eq!(helper.driver.waiting.len(), 1);

        // A local stream failure keeps `StreamFailed` until a slot is free. The
        // connection stays open.
        helper
            .driver
            .fail_stream(&mut helper.pipe.client, id)
            .unwrap();
        assert_eq!(helper.driver.streams.len(), 1);
        assert!(helper.pipe.client.local_error().is_none());

        assert_eq!(
            next(&mut query),
            Some(Ok(DoqResponse::Message(b"x".to_vec())))
        );
        assert!(is_idle(&mut query));
        helper.work_loop_iter().unwrap();
        assert_eq!(next(&mut query), Some(Err(StreamFailed)));
        assert!(helper.driver.streams.is_empty());
        assert_eq!(next(&mut query), None);
    }

    #[tokio::test]
    async fn cancel_before_driver_handles_submit() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let credits = helper.driver.stream_credits.available_permits();

        // One query is cancelled and one is dropped. Neither has a stream ID
        // yet, because the driver has not run.
        let cancelled = submit(&helper, b"cancelled");
        let dropped = submit(&helper, b"dropped");
        assert_eq!(
            helper.driver.stream_credits.available_permits(),
            credits - 2
        );
        cancelled.cancel(DoqError::ExcessiveLoad);
        drop(dropped);

        // The submit channel holds the two submissions. The handles send no
        // cancel, because they have no stream ID to name.
        let mut subs = Vec::new();
        while let Ok(sub) = helper.driver.submit_rx.try_recv() {
            subs.push(sub);
        }
        assert_eq!(subs.len(), 2);
        assert!(matches!(
            helper.driver.cancel_rx.try_recv(),
            Err(TryRecvError::Empty)
        ));

        // The driver drops both submissions and sends no packet. Each permit
        // returns to the pool.
        for sub in subs {
            helper
                .driver
                .open_query(&mut helper.pipe.client, sub)
                .unwrap();
        }
        helper.advance_and_run_loop().unwrap();
        assert_eq!(helper.driver.stream_credits.available_permits(), credits);
        assert!(helper.driver.streams.is_empty());
        assert!(helper.peer_next_query().is_none());
    }

    #[tokio::test]
    async fn cancel_while_stream_opens() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let credits = helper.driver.stream_credits.available_permits();
        let unspent = helper.driver.unspent_stream_credits;

        // Build a submission whose handle has already closed the ID channel.
        // This is the state after the cancel check in `open_query`.
        let permit = helper
            .driver
            .stream_credits
            .clone()
            .try_acquire_owned()
            .unwrap();
        let (response_tx, _response_rx) = mpsc::channel(4);
        let (id_tx, id_rx) = oneshot::channel();
        drop(id_rx);
        let sub = Submission {
            data: Bytes::from_static(b"q"),
            permit,
            response_tx,
            id_tx,
        };

        // The driver opens the stream, cannot report the ID, and cancels the
        // stream with `RequestCancelled`. It tracks no stream.
        helper
            .driver
            .open_stream(&mut helper.pipe.client, sub)
            .unwrap();
        helper.advance_and_run_loop().unwrap();
        assert!(helper.driver.streams.is_empty());

        // The stream ID is used. The permit is gone and
        // `unspent_stream_credits` is one lower.
        assert_eq!(helper.driver.unspent_stream_credits, unspent - 1);
        assert_eq!(
            helper.driver.stream_credits.available_permits(),
            credits - 1
        );

        // The server sees the query and then STOP_SENDING.
        let (id, data) = helper.peer_next_query().unwrap();
        assert_eq!(data, b"q");
        assert_eq!(
            helper.pipe.server.stream_send(id, b"x", false),
            Err(quiche::Error::StreamStopped(
                DoqError::RequestCancelled.to_wire()
            ))
        );
    }

    #[tokio::test]
    async fn cancel_after_open() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();

        // The cancel sends STOP_SENDING with the chosen code. The query was
        // fully sent, so the server does not see a reset.
        query.cancel(DoqError::ExcessiveLoad);
        helper.advance_and_run_loop().unwrap();

        assert!(helper.driver.streams.is_empty());
        assert_eq!(
            helper.peer_send_response(id, b"late", true),
            Err(doq::Error::TransportError(quiche::Error::StreamStopped(
                DoqError::ExcessiveLoad.to_wire()
            )))
        );
        assert!(helper.pipe.client.local_error().is_none());
    }

    #[tokio::test]
    async fn cancel_on_parked_stream() {
        // A parked stream: the channel holds one item and a second one waits.
        let mut helper = DoqClientDriverTestHelper::new(1).unwrap();
        let query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();
        helper.peer_send_response(id, b"a1", false).unwrap();
        helper.peer_send_response(id, b"a2", false).unwrap();
        helper.advance_and_run_loop().unwrap();
        assert_eq!(helper.driver.waiting.len(), 1);

        // The cancel closes the response channel, which wakes the parked wait.
        // The driver stops tracking the stream and sends STOP_SENDING.
        query.cancel(DoqError::RequestCancelled);
        helper.advance_and_run_loop().unwrap();

        assert_eq!(helper.driver.waiting.len(), 0);
        assert!(helper.driver.streams.is_empty());
        assert_eq!(
            helper.peer_send_response(id, b"a3", false),
            Err(doq::Error::TransportError(quiche::Error::StreamStopped(
                DoqError::RequestCancelled.to_wire()
            )))
        );
    }

    #[tokio::test]
    async fn cancel_with_query_data_pending() {
        // A query larger than the stream window. QUIC accepts only part of it,
        // so the rest stays in the DoQ send buffer.
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let mut query = submit(&helper, &vec![7u8; 20_000]);
        helper.advance_and_run_loop().unwrap();
        let id = query.stream_id().unwrap();
        assert!(helper.driver.conn.as_ref().unwrap().send_pending(id));

        // The cancel sends STOP_SENDING and RESET_STREAM with the same code,
        // because the query FIN never left the client.
        query.cancel(DoqError::ExcessiveLoad);
        helper.advance_and_run_loop().unwrap();

        let code = DoqError::ExcessiveLoad.to_wire();
        assert_eq!(helper.peer_poll(), Ok((id, doq::Event::Reset(code))));
        assert_eq!(
            helper.pipe.server.stream_send(id, b"x", false),
            Err(quiche::Error::StreamStopped(code))
        );
        assert!(helper.driver.streams.is_empty());
    }

    #[tokio::test]
    async fn drop_cancels_with_request_cancelled() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();

        // Dropping the handle behaves as `cancel(RequestCancelled)`, with no
        // incoming data needed to notice it.
        drop(query);
        helper.advance_and_run_loop().unwrap();

        assert!(helper.driver.streams.is_empty());
        assert_eq!(
            helper.pipe.server.stream_send(id, b"x", false),
            Err(quiche::Error::StreamStopped(
                DoqError::RequestCancelled.to_wire()
            ))
        );
    }

    #[tokio::test]
    async fn no_cancel_after_terminal_item_or_explicit_cancel() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let mut done = submit(&helper, b"done");
        let cancelled = submit(&helper, b"cancelled");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();

        // The first query ends with a terminal item. Dropping it sends nothing.
        helper.peer_send_response(id, b"r", true).unwrap();
        helper.advance_and_run_loop().unwrap();
        assert_eq!(
            next(&mut done),
            Some(Ok(DoqResponse::Message(b"r".to_vec())))
        );
        assert_eq!(next(&mut done), Some(Ok(DoqResponse::Finished)));
        drop(done);
        assert!(matches!(
            helper.driver.cancel_rx.try_recv(),
            Err(TryRecvError::Empty)
        ));

        // The second query gets an explicit cancel. The cancel consumes the
        // handle, so its drop adds no second cancel.
        cancelled.cancel(DoqError::ExcessiveLoad);
        assert!(matches!(
            helper.driver.cancel_rx.try_recv(),
            Ok((_, DoqError::ExcessiveLoad))
        ));
        assert!(matches!(
            helper.driver.cancel_rx.try_recv(),
            Err(TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn late_cancel_after_finished_is_ignored() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();

        // The response and FIN arrive. The driver delivers the message and
        // `Finished` into the response channel and stops tracking the stream.
        helper.peer_send_response(id, b"r", true).unwrap();
        helper.advance_and_run_loop().unwrap();
        assert!(helper.driver.streams.is_empty());

        // The application drops the handle before it reads the items. The
        // handle has not seen a terminal item, so it sends a cancel.
        drop(query);
        assert!(!helper.driver.cancel_rx.is_empty());

        // The driver finds no stream, so it sends no STOP_SENDING and keeps
        // the connection open. The client's local STOP_SENDING count stays 0.
        helper.advance_and_run_loop().unwrap();
        assert!(helper.driver.cancel_rx.is_empty());
        assert!(helper.driver.streams.is_empty());
        assert_eq!(helper.pipe.client.stats().stopped_stream_count_local, 0);
        assert!(helper.pipe.client.local_error().is_none());
    }

    #[tokio::test]
    async fn cancel_and_submission_in_one_pass() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let first = submit(&helper, b"first");
        helper.advance_and_run_loop().unwrap();
        let (id_first, _) = helper.peer_next_query().unwrap();

        // The cancel of the first query and the submission of a second query
        // wait for the driver together.
        first.cancel(DoqError::ExcessiveLoad);
        let mut second = submit(&helper, b"second");
        helper.advance_and_run_loop().unwrap();

        // The server sees STOP_SENDING on the first stream and the second
        // query on a new stream. The driver tracks only the second stream.
        assert_eq!(
            helper.pipe.server.stream_send(id_first, b"x", false),
            Err(quiche::Error::StreamStopped(
                DoqError::ExcessiveLoad.to_wire()
            ))
        );
        let (id_second, data) = helper.peer_next_query().unwrap();
        assert_eq!(data, b"second");
        assert_ne!(id_second, id_first);
        assert_eq!(second.stream_id(), Some(id_second));
        assert_eq!(helper.driver.streams.len(), 1);
        assert!(helper.driver.streams.contains_key(&id_second));
    }

    #[tokio::test]
    async fn cancels_drain_in_one_wait() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let queries: Vec<DoqQuery> =
            (0..3).map(|_| submit(&helper, b"q")).collect();
        helper.advance_and_run_loop().unwrap();
        assert_eq!(helper.driver.streams.len(), 3);

        // Dropping the handles queues three cancels.
        drop(queries);

        // One call of `wait_for_data` handles all three cancels. It resolves,
        // so it is not pending.
        assert!(!wait_is_pending(&mut helper));
        assert!(helper.driver.cancel_rx.is_empty());
        assert!(helper.driver.streams.is_empty());
    }

    #[tokio::test]
    async fn peer_stop_sending_closes_connection_with_protocol_error() {
        // A client that receives STOP_SENDING closes the connection. It does
        // not fail only that stream.
        //
        // A 20-byte stream window leaves part of the 200-byte query unsent. The
        // server then sends STOP_SENDING for a stream whose send side is still
        // open. A second, small query shares the connection.
        let mut config = default_quiche_config();
        config.set_initial_max_stream_data_bidi_remote(20);
        let mut helper =
            DoqClientDriverTestHelper::with_config(4, &mut config).unwrap();
        let mut query = submit(&helper, &[0u8; 200]);
        let mut other = submit(&helper, b"other");
        helper.advance_and_run_loop().unwrap();
        let id = query.stream_id().unwrap();
        assert!(helper.driver.conn.as_ref().unwrap().send_pending(id));

        helper
            .pipe
            .server
            .stream_shutdown(id, quiche::Shutdown::Read, 0x9)
            .unwrap();
        helper.advance_and_run_loop().unwrap();

        // The connection closes with DOQ_PROTOCOL_ERROR, and both queries end
        // without a terminal item.
        let err = helper.pipe.client.local_error().unwrap();
        assert!(err.is_app);
        assert_eq!(err.error_code, DoqError::ProtocolError.to_wire());
        assert_eq!(next(&mut query), None);
        assert_eq!(next(&mut other), None);
        assert!(matches!(
            helper.sender.try_send_query(Bytes::from_static(b"late")),
            Err(TrySendQueryError::Closed(_))
        ));
    }

    #[tokio::test]
    async fn fin_without_response_closes_connection() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let mut query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();
        let (id, _) = helper.peer_next_query().unwrap();

        // The server ends the stream without a response. This is a protocol
        // error under RFC 9250 Section 4.3.3.
        helper.pipe.server.stream_send(id, b"", true).unwrap();
        helper.advance_and_run_loop().unwrap();

        let err = helper.pipe.client.local_error().unwrap();
        assert!(err.is_app);
        assert_eq!(err.error_code, DoqError::ProtocolError.to_wire());
        assert_eq!(next(&mut query), None);
        assert!(helper.driver.streams.is_empty());
    }

    #[tokio::test]
    async fn controller_drop_closes_with_no_error() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
        let mut query = submit(&helper, b"q");
        helper.advance_and_run_loop().unwrap();

        // Dropping the controller closes the connection with DOQ_NO_ERROR. The
        // query and sender handles do not keep it open.
        drop(helper.controller.take());
        helper.advance_and_run_loop().unwrap();

        let err = helper.pipe.client.local_error().unwrap();
        assert!(err.is_app);
        assert_eq!(err.error_code, DoqError::NoError.to_wire());
        assert_eq!(next(&mut query), None);
        assert!(helper.driver.closing);
    }

    #[tokio::test]
    async fn permits_equal_peer_streams_left() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();

        // After the first top-up the pool equals the peer's stream limit.
        assert_eq!(helper.driver.stream_credits.available_permits(), 100);
        assert_eq!(helper.pipe.client.peer_streams_left_bidi(), 100);

        // Two opened streams use two permits and two units of peer credit.
        let _a = submit(&helper, b"a");
        let _b = submit(&helper, b"b");
        helper.advance_and_run_loop().unwrap();
        assert_eq!(helper.driver.stream_credits.available_permits(), 98);
        assert_eq!(helper.pipe.client.peer_streams_left_bidi(), 98);
    }

    #[tokio::test]
    async fn idle_and_closing_wait_for_data_stay_pending() {
        let mut helper = DoqClientDriverTestHelper::new(4).unwrap();

        // With no work, the wait stays pending. It does not wake itself.
        assert!(wait_is_pending(&mut helper));

        // After the driver starts a close, the wait is pending again, and the
        // driver ignores a repeated close command.
        helper
            .controller()
            .close_connection(DoqError::NoError, Vec::new());
        helper.work_loop_iter().unwrap();
        assert!(helper.driver.closing);
        helper
            .controller()
            .close_connection(DoqError::ExcessiveLoad, Vec::new());
        helper.work_loop_iter().unwrap();
        assert!(wait_is_pending(&mut helper));
        let err = helper.pipe.client.local_error().unwrap();
        assert_eq!(err.error_code, DoqError::NoError.to_wire());

        // A dropped controller closes the command channel. The closed channel
        // does not wake the wait.
        helper.controller = None;
        assert!(wait_is_pending(&mut helper));
    }
}
