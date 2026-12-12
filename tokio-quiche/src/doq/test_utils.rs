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

//! Test-only helpers for the DoQ driver's unit tests, mirroring
//! `http3::driver::test_utils`'s `DriverTestHelper`.

use std::collections::VecDeque;
use std::time::Instant;

use anyhow::Context;
use bytes::Bytes;
use futures::FutureExt as _;
use quiche::doq;
use tokio::sync::mpsc::error::TryRecvError;

use crate::buf_factory::BufFactory;
use crate::doq::DoqClientController;
use crate::doq::DoqClientDriver;
use crate::doq::DoqController;
use crate::doq::DoqEvent;
use crate::doq::DoqQuery;
use crate::doq::DoqQuerySender;
use crate::doq::DoqResponder;
use crate::doq::DoqServerDriver;
use crate::doq::StreamFailed;
use crate::quic::HandshakeInfo;
use crate::ApplicationOverQuic as _;
use crate::QuicResult;

pub(crate) type Pipe = quiche::test_utils::Pipe<BufFactory>;

pub fn default_quiche_config() -> quiche::Config {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    config
        .load_cert_chain_from_pem_file("examples/cert.crt")
        .unwrap();
    config
        .load_priv_key_from_pem_file("examples/cert.key")
        .unwrap();
    config.set_application_protos(&[doq::DOQ_ALPN]).unwrap();
    config.set_initial_max_data(1_000_000);
    config.set_initial_max_stream_data_bidi_local(10_000);
    config.set_initial_max_stream_data_bidi_remote(10_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(5);
    config.verify_peer(false);
    config
}

/// Wraps a `Pipe` with a `DoqServerDriver` on the server side and a
/// client-role `doq::Connection` as the peer.
pub struct DoqDriverTestHelper {
    pub pipe: Pipe,
    pub driver: DoqServerDriver,
    pub controller: DoqController,
    pub peer: doq::Connection,
    /// Peer streams that `peer.poll` reported and `peer_next` has not read to
    /// `Done`.
    peer_ready: VecDeque<u64>,
}

impl DoqDriverTestHelper {
    pub fn new() -> QuicResult<Self> {
        Self::with_pipe(Pipe::with_config_and_buf(&mut default_quiche_config())?)
    }

    pub fn with_pipe(mut pipe: Pipe) -> QuicResult<Self> {
        pipe.handshake().context("handshake")?;

        Self::with_initialized_pipe(pipe)
    }

    pub(crate) fn with_initialized_pipe(mut pipe: Pipe) -> QuicResult<Self> {
        // The harness reserves space for a query, stop, and reset event per
        // initial stream credit, plus two lifecycle events.
        let initial_max_streams_bidi = pipe.client.peer_streams_left_bidi();
        let event_capacity = usize::try_from(initial_max_streams_bidi)
            .ok()
            .and_then(|n| n.checked_mul(3))
            .and_then(|n| n.checked_add(2))
            .expect("test event capacity must fit in usize");
        let (mut driver, controller) = DoqServerDriver::new(event_capacity)?;
        driver.on_conn_established(
            &mut pipe.server,
            &HandshakeInfo::new(Instant::now(), None),
        )?;

        let peer = doq::Connection::with_transport(&pipe.client)
            .context("create doq peer connection")?;

        Ok(Self {
            pipe,
            driver,
            controller,
            peer,
            peer_ready: VecDeque::new(),
        })
    }

    /// Runs one iteration of the driver's worker-loop steps, without
    /// advancing the pipe: `process_reads`, `process_writes`, then a
    /// single non-blocking poll of `wait_for_data`.
    pub fn work_loop_iter(&mut self) -> anyhow::Result<()> {
        self.driver
            .process_reads(&mut self.pipe.server)
            .map_err(anyhow::Error::from_boxed)
            .context("process_reads")?;
        self.driver
            .process_writes(&mut self.pipe.server)
            .map_err(anyhow::Error::from_boxed)
            .context("process_writes")?;
        tokio::task::unconstrained(
            self.driver.wait_for_data(&mut self.pipe.server),
        )
        .now_or_never()
        .unwrap_or(Ok(()))
        .map_err(anyhow::Error::from_boxed)
        .context("wait_for_data")?;
        Ok(())
    }

    /// Advances the pipe and runs the worker loop enough times for pending
    /// work on both ends to settle into a fixed point.
    pub fn advance_and_run_loop(&mut self) -> anyhow::Result<()> {
        for _ in 0..3 {
            self.pipe.advance()?;
            self.work_loop_iter()?;
        }
        self.pipe.advance()?;
        Ok(())
    }

    /// Delivers one client flight without advancing the server or completing
    /// the handshake.
    pub fn advance_client_to_server(&mut self) -> anyhow::Result<()> {
        let flight = quiche::test_utils::emit_flight(&mut self.pipe.client)?;
        quiche::test_utils::process_flight(&mut self.pipe.server, flight)?;
        Ok(())
    }

    /// Opens a fresh client-initiated bidi stream and sends `data` on it,
    /// framed with the DoQ length prefix and FIN, exactly as a real DoQ
    /// query is sent. [RFC 9250, Section 4.2] requires one query per stream.
    /// Returns the stream ID used.
    ///
    /// [RFC 9250, Section 4.2]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.2
    pub fn peer_send_query(&mut self, data: &[u8]) -> anyhow::Result<u64> {
        Ok(self.peer.send_query(&mut self.pipe.client, data)?)
    }

    /// Returns the next item the client-role peer reads, as a stream ID and
    /// a `DoqResponse`. The peer polls for readiness, then reads one stream
    /// with `recv_response`. Returns `Err(Done)` when no stream has an item.
    pub fn peer_next(&mut self) -> doq::Result<(u64, doq::DoqResponse)> {
        loop {
            let Some(&stream_id) = self.peer_ready.front() else {
                match self.peer.poll(&mut self.pipe.client)? {
                    (stream_id, doq::Event::Data) =>
                        self.peer_ready.push_back(stream_id),
                    (_, event) => panic!("unexpected peer event: {event:?}"),
                }

                continue;
            };

            match self.peer.recv_response(&mut self.pipe.client, stream_id) {
                Ok(item) => {
                    if matches!(
                        item,
                        doq::DoqResponse::Finished | doq::DoqResponse::Reset(_)
                    ) {
                        self.peer_ready.pop_front();
                    }

                    return Ok((stream_id, item));
                },

                Err(doq::Error::Done) => {
                    self.peer_ready.pop_front();
                },

                Err(e) => return Err(e),
            }
        }
    }

    /// Returns an explicit client-initiated bidirectional stream ID for tests
    /// that deliberately create malformed raw QUIC traffic.
    pub const fn raw_client_stream_id(index: u64) -> u64 {
        index * 4
    }

    /// Tries to receive the next `DoqEvent` from the controller.
    pub fn try_recv_event(&mut self) -> Result<DoqEvent, TryRecvError> {
        self.controller
            .event_receiver_mut()
            .expect("event receiver already taken")
            .try_recv()
    }

    /// Receives the next `DoqEvent`, asserting it's a `Query`, and returns
    /// its fields.
    pub fn expect_query_event(&mut self) -> (Bytes, bool, DoqResponder) {
        match self.try_recv_event() {
            Ok(DoqEvent::Query {
                data,
                is_0rtt,
                responder,
            }) => (data, is_0rtt, responder),
            other => panic!("expected DoqEvent::Query, got {other:?}"),
        }
    }
}

/// Wraps a `Pipe` with a `DoqClientDriver` on the client side and a
/// server-role `doq::Connection` as the peer.
///
/// Two modes change how the helper runs the driver:
///
/// 1. `without_handshake` skips the QUIC handshake and `on_conn_established`.
///    The driver then behaves as it does before the connection is established.
/// 2. Setting `gated` makes `work_loop_iter` call `process_reads` only after
///    the pipe delivered packets, and `process_writes` only on an established
///    connection. The IO worker gates the driver the same way
///    (`quic/io/connection_stage.rs`).
pub struct DoqClientDriverTestHelper {
    pub pipe: Pipe,
    pub driver: DoqClientDriver,
    /// `None` after a test drops the controller.
    pub controller: Option<DoqClientController>,
    pub sender: DoqQuerySender,
    /// The server-role peer. It reads from and writes to `pipe.server`.
    pub peer: doq::Connection,
    pub gated: bool,
    /// Whether the pipe delivered packets since the last `process_reads`.
    received_packets: bool,
}

impl DoqClientDriverTestHelper {
    /// Creates an established connection and runs one worker loop, so the
    /// driver adds its first stream credit.
    pub fn new(response_capacity: usize) -> QuicResult<Self> {
        Self::with_config(response_capacity, &mut default_quiche_config())
    }

    /// Like `new`, with a caller-supplied transport configuration.
    pub fn with_config(
        response_capacity: usize, config: &mut quiche::Config,
    ) -> QuicResult<Self> {
        let mut pipe = Pipe::with_config_and_buf(config)?;
        pipe.handshake().context("handshake")?;

        let mut helper = Self::from_pipe(pipe, response_capacity)?;
        helper.driver.on_conn_established(
            &mut helper.pipe.client,
            &HandshakeInfo::new(Instant::now(), None),
        )?;
        helper.work_loop_iter()?;

        Ok(helper)
    }

    /// Creates a helper with no handshake and no `on_conn_established` call.
    pub fn without_handshake(response_capacity: usize) -> QuicResult<Self> {
        Self::from_pipe(
            Pipe::with_config_and_buf(&mut default_quiche_config())?,
            response_capacity,
        )
    }

    fn from_pipe(pipe: Pipe, response_capacity: usize) -> QuicResult<Self> {
        let (driver, controller) = DoqClientDriver::new(response_capacity)?;
        let sender = controller.query_sender();
        let peer = doq::Connection::with_transport(&pipe.server)
            .context("create doq peer connection")?;

        Ok(Self {
            pipe,
            driver,
            controller: Some(controller),
            sender,
            peer,
            gated: false,
            received_packets: false,
        })
    }

    /// Returns the controller. Panics after a test dropped it.
    pub fn controller(&self) -> &DoqClientController {
        self.controller.as_ref().expect("controller was dropped")
    }

    /// Runs one iteration of the worker-loop steps, without advancing the
    /// pipe: `process_reads`, `process_writes`, then a single non-blocking
    /// poll of `wait_for_data`. In gated mode the first two steps follow the
    /// worker's conditions.
    pub fn work_loop_iter(&mut self) -> anyhow::Result<()> {
        let received = std::mem::take(&mut self.received_packets);
        let should_act = self.driver.should_act();

        if should_act && (!self.gated || received) {
            self.driver
                .process_reads(&mut self.pipe.client)
                .map_err(anyhow::Error::from_boxed)
                .context("process_reads")?;
        }

        if should_act && (!self.gated || self.pipe.client.is_established()) {
            self.driver
                .process_writes(&mut self.pipe.client)
                .map_err(anyhow::Error::from_boxed)
                .context("process_writes")?;
        }

        if should_act {
            tokio::task::unconstrained(
                self.driver.wait_for_data(&mut self.pipe.client),
            )
            .now_or_never()
            .unwrap_or(Ok(()))
            .map_err(anyhow::Error::from_boxed)
            .context("wait_for_data")?;
        }

        Ok(())
    }

    /// Delivers packets in both directions until none are left.
    pub fn advance(&mut self) -> anyhow::Result<()> {
        self.pipe.advance()?;
        self.received_packets = true;
        Ok(())
    }

    /// Advances the pipe and runs the worker loop enough times for pending
    /// work on both ends to settle into a fixed point.
    pub fn advance_and_run_loop(&mut self) -> anyhow::Result<()> {
        for _ in 0..4 {
            self.advance()?;
            self.work_loop_iter()?;
        }
        self.advance()?;
        Ok(())
    }

    /// Polls the server-role peer for its next event.
    pub fn peer_poll(&mut self) -> doq::Result<(u64, doq::Event)> {
        self.peer.poll(&mut self.pipe.server)
    }

    /// Returns the next complete query that the peer received, as a stream
    /// ID and the DNS message. Returns `None` when no query is ready.
    pub fn peer_next_query(&mut self) -> Option<(u64, Vec<u8>)> {
        match self.peer_poll() {
            Ok((id, doq::Event::Query { data, .. })) => Some((id, data)),
            Ok((_, event)) => panic!("unexpected peer event: {event:?}"),
            Err(doq::Error::Done) => None,
            Err(err) => panic!("unexpected peer error: {err:?}"),
        }
    }

    /// Sends one framed response from the peer on `stream_id`.
    pub fn peer_send_response(
        &mut self, stream_id: u64, data: &[u8], fin: bool,
    ) -> doq::Result<()> {
        self.peer
            .send_response(&mut self.pipe.server, stream_id, data, fin)
    }
}

/// Returns the next item of `query`. Panics if no item is ready now. This
/// keeps a failing test from waiting forever.
pub fn next(
    query: &mut DoqQuery,
) -> Option<Result<doq::DoqResponse, StreamFailed>> {
    query
        .next_response()
        .now_or_never()
        .expect("no item is ready")
}

/// Submits `data` as a query. Panics if the driver rejects it.
pub fn submit(helper: &DoqClientDriverTestHelper, data: &[u8]) -> DoqQuery {
    helper
        .sender
        .try_send_query(Bytes::copy_from_slice(data))
        .unwrap()
}

/// Returns a transport configuration with `streams` client streams allowed.
pub fn config_with_streams(streams: u64) -> quiche::Config {
    let mut config = default_quiche_config();
    config.set_initial_max_streams_bidi(streams);
    config
}
