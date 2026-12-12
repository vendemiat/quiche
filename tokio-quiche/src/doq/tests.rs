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

//! Unit tests for [`DoqServerDriver`](super::DoqServerDriver).
//!
//! Framing/protocol-error edge cases (split length prefix, truncated FIN,
//! second query, partial-write reassembly) are covered at the
//! `quiche::doq::Connection` level (`quiche/src/doq/connection.rs`); these
//! tests only exercise driver-level concerns that sit above `Connection`.
//!
//! `process_reads` always runs before `process_writes` within one
//! `work_loop_iter`/`advance_and_run_loop` round, and `process_writes`
//! sends `DoqEvent::HandshakeConfirmed` on its first call ever. So a
//! `Query` sent to the peer before that first round is always enqueued
//! ahead of `HandshakeConfirmed`, but tests that don't expect a `Query` in
//! their first round must still account for that leftover
//! `HandshakeConfirmed` sitting in the channel afterwards.

use std::future::Future as _;
use std::task::Context;
use std::task::Poll;

use bytes::Bytes;
use futures::FutureExt as _;
use quiche::doq;
use quiche::doq::DoqError;
use quiche::doq::DoqResponse;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::Semaphore;

use super::test_utils::config_with_streams;
use super::test_utils::default_quiche_config;
use super::test_utils::next;
use super::test_utils::submit;
use super::test_utils::DoqClientDriverTestHelper;
use super::test_utils::DoqDriverTestHelper;
use super::test_utils::Pipe;
use super::DoqClientDriver;
use super::DoqQuery;
use super::StreamClosed;
use super::TrySendQueryError;
use crate::ApplicationOverQuic as _;

#[tokio::test]
async fn query_event_and_response_roundtrip() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let stream_id = helper.peer_send_query(b"hello").unwrap();
    helper.advance_and_run_loop().unwrap();

    let (data, is_0rtt, responder) = helper.expect_query_event();
    assert_eq!(responder.stream_id(), stream_id);
    assert_eq!(data, Bytes::from_static(b"hello"));
    assert!(!is_0rtt);

    responder
        .send(Bytes::from_static(b"world"), true)
        .await
        .unwrap();
    helper.advance_and_run_loop().unwrap();

    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Message(b"world".to_vec())))
    );
    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Finished))
    );
    assert_eq!(helper.peer_next(), Err(doq::Error::Done));
}

#[tokio::test]
async fn zero_rtt_query_event_and_response_roundtrip() {
    let mut config = default_quiche_config();
    config.enable_early_data();

    let mut ticket_pipe = Pipe::with_config_and_buf(&mut config).unwrap();
    ticket_pipe.handshake().unwrap();
    let session = ticket_pipe.client.session().unwrap().to_vec();

    let mut pipe = Pipe::with_config_and_buf(&mut config).unwrap();
    pipe.client.set_session(&session).unwrap();
    let flight = quiche::test_utils::emit_flight(&mut pipe.client).unwrap();
    quiche::test_utils::process_flight(&mut pipe.server, flight).unwrap();

    let mut helper = DoqDriverTestHelper::with_initialized_pipe(pipe).unwrap();
    assert!(helper.pipe.client.is_in_early_data());
    assert!(helper.pipe.server.is_in_early_data());
    assert!(!helper.pipe.client.is_established());
    assert!(!helper.pipe.server.is_established());

    let stream_id = helper.peer_send_query(b"early").unwrap();
    helper.advance_client_to_server().unwrap();
    helper
        .driver
        .process_reads(&mut helper.pipe.server)
        .unwrap();

    let (data, is_0rtt, responder) = helper.expect_query_event();
    assert_eq!(data, Bytes::from_static(b"early"));
    assert!(is_0rtt);
    assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));

    helper.pipe.advance().unwrap();
    helper.work_loop_iter().unwrap();
    assert!(matches!(
        helper.try_recv_event(),
        Ok(super::DoqEvent::HandshakeConfirmed)
    ));
    assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));

    responder
        .send(Bytes::from_static(b"response"), true)
        .await
        .unwrap();
    helper.advance_and_run_loop().unwrap();

    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Message(b"response".to_vec())))
    );
    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Finished))
    );
    assert_eq!(helper.peer_next(), Err(doq::Error::Done));
    assert!(responder.closed().now_or_never().is_some());
}

#[tokio::test]
async fn multi_response_zone_transfer() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let stream_id = helper.peer_send_query(b"axfr").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();

    for chunk in [&b"r1"[..], &b"r2"[..], &b"r3"[..]] {
        let fin = chunk == b"r3";
        responder
            .send(Bytes::copy_from_slice(chunk), fin)
            .await
            .unwrap();
        helper.advance_and_run_loop().unwrap();
    }

    for chunk in [&b"r1"[..], &b"r2"[..], &b"r3"[..]] {
        assert_eq!(
            helper.peer_next(),
            Ok((stream_id, doq::DoqResponse::Message(chunk.to_vec())))
        );
    }
    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Finished))
    );
}

/// Per-query backpressure: with the test-only responder channel capacity
/// of 1, a second `send()` on the same responder blocks until the driver
/// drains the first message, then completes once it does.
///
/// Polled manually (rather than via `tokio::spawn` + a real/virtual
/// timeout) so the assertion is deterministic: a `Future` that hasn't
/// resolved is directly observable as `Poll::Pending`, with no dependency
/// on the runtime actually scheduling a second task.
#[tokio::test]
async fn backpressure_blocks_second_send_until_drained() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    helper.peer_send_query(b"axfr").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();

    responder
        .send(Bytes::from_static(b"r1"), false)
        .await
        .unwrap();

    let mut second_send =
        Box::pin(responder.send(Bytes::from_static(b"r2"), true));
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);

    assert_eq!(second_send.as_mut().poll(&mut cx), Poll::Pending);

    // Drains "r1", freeing the one slot in the bounded channel.
    helper.work_loop_iter().unwrap();

    assert_eq!(second_send.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
}

#[tokio::test]
async fn concurrent_out_of_order_responses() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let stream_a = helper.peer_send_query(b"q1").unwrap();
    let stream_b = helper.peer_send_query(b"q2").unwrap();
    helper.advance_and_run_loop().unwrap();

    let (data_first, _, responder_first) = helper.expect_query_event();
    let (_, _, responder_second) = helper.expect_query_event();

    let (stream_q1, responder_q1, stream_q2, responder_q2) =
        if data_first == Bytes::from_static(b"q1") {
            (stream_a, responder_first, stream_b, responder_second)
        } else {
            (stream_a, responder_second, stream_b, responder_first)
        };

    // Answer the second query first.
    responder_q2
        .send(Bytes::from_static(b"resp-q2"), true)
        .await
        .unwrap();
    helper.advance_and_run_loop().unwrap();

    assert_eq!(
        helper.peer_next(),
        Ok((stream_q2, doq::DoqResponse::Message(b"resp-q2".to_vec())))
    );
    assert_eq!(
        helper.peer_next(),
        Ok((stream_q2, doq::DoqResponse::Finished))
    );

    responder_q1
        .send(Bytes::from_static(b"resp-q1"), true)
        .await
        .unwrap();
    helper.advance_and_run_loop().unwrap();

    assert_eq!(
        helper.peer_next(),
        Ok((stream_q1, doq::DoqResponse::Message(b"resp-q1".to_vec())))
    );
    assert_eq!(
        helper.peer_next(),
        Ok((stream_q1, doq::DoqResponse::Finished))
    );
}

#[tokio::test]
async fn stop_sending_does_not_release_peer_bidi_stream_credit() {
    let mut config = super::test_utils::default_quiche_config();
    config.set_initial_max_streams_bidi(2);
    let mut helper = DoqDriverTestHelper::with_pipe(
        quiche::test_utils::Pipe::with_config_and_buf(&mut config).unwrap(),
    )
    .unwrap();
    let credits = helper.pipe.client.peer_streams_left_bidi();

    for _ in 0..credits {
        let stream_id = helper.peer_send_query(b"q").unwrap();
        helper.advance_and_run_loop().unwrap();
        helper
            .pipe
            .client
            .stream_shutdown(stream_id, quiche::Shutdown::Read, 0)
            .unwrap();
        helper.advance_and_run_loop().unwrap();
    }

    assert!(matches!(
        helper.peer_send_query(b"q").unwrap_err().downcast_ref(),
        Some(doq::Error::TransportError(quiche::Error::StreamLimit))
    ));
}

#[tokio::test]
async fn handshake_confirmed_emitted_once() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    helper.work_loop_iter().unwrap();
    assert!(matches!(
        helper.try_recv_event(),
        Ok(super::DoqEvent::HandshakeConfirmed)
    ));

    helper.work_loop_iter().unwrap();
    assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));
}

/// A client that resets a stream before finishing its query never gets a
/// responder created for it, so there's nothing to clean up on the
/// driver's side, and the connection keeps working normally afterwards.
#[tokio::test]
async fn client_reset_before_query_completes_is_noop() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let abandoned = DoqDriverTestHelper::raw_client_stream_id(1);
    helper
        .pipe
        .client
        .stream_send(abandoned, b"partial", false)
        .unwrap();
    helper
        .pipe
        .client
        .stream_shutdown(abandoned, quiche::Shutdown::Write, 42)
        .unwrap();
    helper.advance_and_run_loop().unwrap();

    // [RFC 9250, Section 4.3.1] requires the server to echo the client's
    // RESET_STREAM; the raw client-role peer connection observes it here.
    //
    // [RFC 9250, Section 4.3.1]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.3.1
    let mut buf = [0; 16];
    assert_eq!(
        helper.pipe.client.stream_recv(abandoned, &mut buf),
        Err(quiche::Error::StreamReset(42))
    );

    assert!(matches!(
        helper.try_recv_event(),
        Ok(super::DoqEvent::PeerReset { stream_id, code: 42 })
            if stream_id == abandoned
    ));
    assert!(matches!(
        helper.try_recv_event(),
        Ok(super::DoqEvent::HandshakeConfirmed)
    ));
    assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));

    // The connection is otherwise unaffected: a fresh query still works.
    let stream_id = helper.peer_send_query(b"still works").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (data, _, responder) = helper.expect_query_event();
    assert_eq!(data, Bytes::from_static(b"still works"));

    responder
        .send(Bytes::from_static(b"ok"), true)
        .await
        .unwrap();
    helper.advance_and_run_loop().unwrap();
    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Message(b"ok".to_vec())))
    );
}

#[tokio::test]
async fn client_stop_sending_resolves_responder_closed() {
    // Preserve zero, known DoQ, unknown, and large raw peer error codes.
    for code in [
        0,
        DoqError::RequestCancelled.to_wire(),
        0x1234,
        (1 << 62) - 1,
    ] {
        let mut helper = DoqDriverTestHelper::new().unwrap();
        let stream_id = helper.peer_send_query(b"q").unwrap();
        helper.advance_and_run_loop().unwrap();
        // Take the query responder and drain the handshake event. Later empty
        // queue checks must show whether a cancellation event was emitted.
        let (_, _, responder) = helper.expect_query_event();
        assert_eq!(responder.stream_id(), stream_id);
        assert!(matches!(
            helper.try_recv_event(),
            Ok(super::DoqEvent::HandshakeConfirmed)
        ));

        // Shut down the client's read side to send STOP_SENDING for the
        // server's response direction. Deliver it before queuing a response.
        helper
            .pipe
            .client
            .stream_shutdown(stream_id, quiche::Shutdown::Read, code)
            .unwrap();
        helper.advance_and_run_loop().unwrap();
        // With no response to write, the driver has not observed the stop yet.
        // The responder stays open and no PeerStopped event is queued.
        assert!(responder.closed().now_or_never().is_none());
        assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));

        // Queue a final response, then run the driver. Its write attempt must
        // detect the stop, drop the responder receiver, and report the code.
        responder
            .send(Bytes::from_static(b"resp"), true)
            .await
            .unwrap();
        helper.work_loop_iter().unwrap();
        // Closure must already be observable. The event must carry the same
        // stream ID and raw error code supplied by the client.
        assert!(responder.closed().now_or_never().is_some());
        assert!(matches!(
            helper.try_recv_event(),
            Ok(super::DoqEvent::PeerStopped {
                stream_id: id,
                code: observed,
            }) if id == stream_id && observed == code
        ));
        // Both response operations fail once the driver has closed the channel.
        assert_eq!(
            responder.send(Bytes::from_static(b"too-late"), true).await,
            Err(StreamClosed)
        );
        assert_eq!(
            responder.reset(DoqError::RequestCancelled).await,
            Err(StreamClosed)
        );
        // Extra packet exchanges and driver iterations must not duplicate the
        // cancellation event that was already delivered.
        helper.advance_and_run_loop().unwrap();
        assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));
    }
}

#[tokio::test]
async fn peer_reset_preserves_codes_once() {
    for code in [
        0,
        DoqError::RequestCancelled.to_wire(),
        0x1234,
        (1 << 62) - 1,
    ] {
        let mut helper = DoqDriverTestHelper::new().unwrap();
        let resets = helper.pipe.server.stats().reset_stream_count_remote;
        helper
            .pipe
            .client
            .stream_send(0, b"partial", false)
            .unwrap();
        helper
            .pipe
            .client
            .stream_shutdown(0, quiche::Shutdown::Write, code)
            .unwrap();
        helper.advance_and_run_loop().unwrap();
        assert_eq!(
            helper.pipe.server.stats().reset_stream_count_remote,
            resets + 1
        );
        assert!(matches!(
            helper.try_recv_event(),
            Ok(super::DoqEvent::PeerReset {
                stream_id: 0,
                code: observed,
            }) if observed == code
        ));
        assert!(matches!(
            helper.try_recv_event(),
            Ok(super::DoqEvent::HandshakeConfirmed)
        ));
        let mut buf = [0; 16];
        assert_eq!(
            helper.pipe.client.stream_recv(0, &mut buf),
            Err(quiche::Error::StreamReset(code))
        );
        helper.advance_and_run_loop().unwrap();
        assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));
    }
}

#[tokio::test]
async fn reset_after_complete_query_fin_is_not_observed() {
    let mut helper = DoqDriverTestHelper::new().unwrap();
    let stream_id = helper.peer_send_query(b"q").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();
    assert!(matches!(
        helper.try_recv_event(),
        Ok(super::DoqEvent::HandshakeConfirmed)
    ));
    let resets = helper.pipe.server.stats().reset_stream_count_remote;
    helper
        .pipe
        .client
        .stream_shutdown(stream_id, quiche::Shutdown::Write, 0x1234)
        .unwrap();
    helper.advance_and_run_loop().unwrap();
    assert_eq!(
        helper.pipe.server.stats().reset_stream_count_remote,
        resets + 1
    );
    assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));
    assert!(responder.closed().now_or_never().is_none());
    responder
        .send(Bytes::from_static(b"resp"), true)
        .await
        .unwrap();
    helper.advance_and_run_loop().unwrap();
    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Message(b"resp".to_vec())))
    );
    assert_eq!(
        helper.peer_next(),
        Ok((stream_id, doq::DoqResponse::Finished))
    );
    assert!(responder.closed().now_or_never().is_some());
}

#[tokio::test]
async fn peer_stop_code_is_observed_on_response_flush() {
    let mut config = default_quiche_config();
    config.set_initial_max_stream_data_bidi_local(20);
    let mut helper = DoqDriverTestHelper::with_pipe(
        Pipe::with_config_and_buf(&mut config).unwrap(),
    )
    .unwrap();
    let stream_id = helper.peer_send_query(b"q").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();
    assert!(matches!(
        helper.try_recv_event(),
        Ok(super::DoqEvent::HandshakeConfirmed)
    ));
    responder
        .send(Bytes::from(vec![b'x'; 200]), true)
        .await
        .unwrap();
    helper.work_loop_iter().unwrap();
    assert!(responder.closed().now_or_never().is_none());

    helper
        .pipe
        .client
        .stream_shutdown(stream_id, quiche::Shutdown::Read, 0x1234)
        .unwrap();
    helper.pipe.advance().unwrap();

    helper.work_loop_iter().unwrap();
    assert!(responder.closed().now_or_never().is_some());
    assert!(matches!(
        helper.try_recv_event(),
        Ok(super::DoqEvent::PeerStopped {
            stream_id: id,
            code: 0x1234,
        }) if id == stream_id
    ));
    helper.advance_and_run_loop().unwrap();
    assert!(matches!(helper.try_recv_event(), Err(TryRecvError::Empty)));
}

/// A response too large to frame (`Error::MessageTooLarge`, only possible
/// from `send_response`) abandons just that one transaction via
/// `reset_stream`, without affecting the rest of the connection.
#[tokio::test]
async fn message_too_large_resets_stream() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let stream_id = helper.peer_send_query(b"q").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();

    let oversized = Bytes::from(vec![0u8; 65536]);
    responder.send(oversized, true).await.unwrap();
    helper.advance_and_run_loop().unwrap();

    // The driver maps `MessageTooLarge` to a stream reset with the wire
    // error `DoqError::InternalError`, which the peer observes here.
    assert_eq!(
        helper.peer_next(),
        Ok((
            stream_id,
            doq::DoqResponse::Reset(DoqError::InternalError.to_wire())
        ))
    );
    assert!(responder.closed().now_or_never().is_some());
}

/// Dropping the whole `DoqController` (both halves: the command sender and
/// the event receiver) makes `wait_for_data` close the connection via the
/// `event_sender.closed()` branch, and a second call afterwards must not
/// panic.
#[tokio::test]
async fn controller_drop_closes_connection_without_panicking() {
    // Destructured (rather than `drop(helper.controller)`) so dropping one
    // field doesn't leave `helper` partially moved and unusable for the
    // `driver`/`pipe` calls below.
    let helper = DoqDriverTestHelper::new().unwrap();
    let DoqDriverTestHelper {
        mut pipe,
        mut driver,
        controller,
        ..
    } = helper;
    drop(controller);

    driver.process_reads(&mut pipe.server).unwrap();
    driver.process_writes(&mut pipe.server).unwrap();
    tokio::task::unconstrained(driver.wait_for_data(&mut pipe.server))
        .now_or_never()
        .unwrap_or(Ok(()))
        .unwrap();

    let err = pipe
        .server
        .local_error()
        .expect("driver should have closed the connection");
    assert!(err.is_app);
    assert_eq!(err.error_code, DoqError::NoError.to_wire());

    // A second round must not panic.
    driver.process_reads(&mut pipe.server).unwrap();
    driver.process_writes(&mut pipe.server).unwrap();
    tokio::task::unconstrained(driver.wait_for_data(&mut pipe.server))
        .now_or_never()
        .unwrap_or(Ok(()))
        .unwrap();
}

#[tokio::test]
async fn close_connection_command() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    helper
        .controller
        .close_connection(DoqError::ProtocolError, b"bye".to_vec());
    helper.work_loop_iter().unwrap();

    let err = helper
        .pipe
        .server
        .local_error()
        .expect("CloseConnection command should close the connection");
    assert!(err.is_app);
    assert_eq!(err.error_code, DoqError::ProtocolError.to_wire());
    assert_eq!(err.reason, b"bye");
}

/// A fatal protocol violation detected by `quiche::doq::Connection::poll`
/// (here: a truncated STREAM FIN) makes `Connection` itself close the whole
/// connection with `DoqError::ProtocolError`, not just fail the one stream.
#[tokio::test]
async fn protocol_error_closes_connection() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let stream_id = DoqDriverTestHelper::raw_client_stream_id(0);
    let mut wire = Vec::new();
    doq::write_dns_message(&mut wire, b"hello").unwrap();
    // Send everything but the last byte, with FIN: a truncated message.
    helper
        .pipe
        .client
        .stream_send(stream_id, &wire[..wire.len() - 1], true)
        .unwrap();
    helper.advance_and_run_loop().unwrap();

    let err = helper
        .pipe
        .server
        .local_error()
        .expect("truncated FIN should be a fatal protocol error");
    assert!(err.is_app);
    assert_eq!(err.error_code, DoqError::ProtocolError.to_wire());
    assert_eq!(err.reason, b"DoQ protocol error");
}

/// Exercise the driver's partial-write path. Limit the server's response
/// stream window to 20 bytes and send a 200-byte response, so
/// `send_response` can write only the prefix and must retain the remainder.
/// Each `advance_and_run_loop` then provides the peer's window update and
/// gives `flush_stream` a chance to send more bytes. The peer must receive
/// one complete response followed by `Finished`, rather than a truncated or
/// duplicated response.
#[tokio::test]
async fn partial_write_parks_and_flushes_on_writable() {
    let mut config = super::test_utils::default_quiche_config();
    config.set_initial_max_stream_data_bidi_local(20);

    let mut helper = DoqDriverTestHelper::with_pipe(
        quiche::test_utils::Pipe::with_config_and_buf(&mut config).unwrap(),
    )
    .unwrap();

    let stream_id = helper.peer_send_query(b"q").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();

    let large = Bytes::from(vec![b'x'; 200]);
    responder.send(large.clone(), true).await.unwrap();

    let mut got_response = None;
    let mut got_finished = false;
    for _ in 0..50 {
        helper.advance_and_run_loop().unwrap();

        loop {
            match helper.peer_next() {
                Ok((id, doq::DoqResponse::Message(data))) => {
                    assert_eq!(id, stream_id);
                    assert!(
                        got_response.is_none(),
                        "expected exactly one Response"
                    );
                    got_response = Some(data);
                },
                Ok((id, doq::DoqResponse::Finished)) => {
                    assert_eq!(id, stream_id);
                    // Finished is emitted once, after all response bytes drain.
                    got_finished = true;
                },
                Err(doq::Error::Done) => break,
                other => panic!("unexpected event: {other:?}"),
            }
        }

        if got_finished {
            break;
        }
    }

    assert!(got_finished, "did not receive Finished within 50 rounds");
    assert_eq!(got_response, Some(large.to_vec()));
}

/// `DoqResponder::reset` abandons the transaction with `RESET_STREAM`
/// carrying the given error code, and resolves the responder's `closed()`.
#[tokio::test]
async fn responder_reset_sends_reset_stream() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let stream_id = helper.peer_send_query(b"q").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();

    responder.reset(DoqError::RequestCancelled).await.unwrap();
    helper.advance_and_run_loop().unwrap();

    assert_eq!(
        helper.peer_next(),
        Ok((
            stream_id,
            doq::DoqResponse::Reset(DoqError::RequestCancelled.to_wire())
        ))
    );
    assert!(responder.closed().now_or_never().is_some());
}

/// A consumer that drops its `DoqResponder` without a final `send`/`reset`
/// call abandons the transaction: the driver resets the stream with
/// `DoqError::InternalError` rather than leaving it open indefinitely.
#[tokio::test]
async fn dropped_responder_without_final_call_resets_stream() {
    let mut helper = DoqDriverTestHelper::new().unwrap();

    let stream_id = helper.peer_send_query(b"q").unwrap();
    helper.advance_and_run_loop().unwrap();
    let (_, _, responder) = helper.expect_query_event();

    drop(responder);
    helper.advance_and_run_loop().unwrap();

    assert_eq!(
        helper.peer_next(),
        Ok((
            stream_id,
            doq::DoqResponse::Reset(DoqError::InternalError.to_wire())
        ))
    );
}

// Tests for the async client driver. Each test drives the client driver on
// `pipe.client` and a server-role `quiche::doq::Connection` on `pipe.server`.
// The default helper connection allows 100 client streams. Tests that need
// stream-limit pressure lower the limit to 1.
#[tokio::test]
async fn constructor_limits() {
    // The smallest and the largest capacity are valid.
    let largest = Semaphore::MAX_PERMITS;
    assert!(DoqClientDriver::new(1).is_ok());
    assert!(DoqClientDriver::new(largest).is_ok());

    // Zero and any value above the semaphore maximum return an
    // `InvalidInput` error that names the value.
    for capacity in [0, largest + 1, usize::MAX] {
        let err = DoqClientDriver::new(capacity).err().unwrap();
        let err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            err.to_string(),
            format!("invalid DoQ response capacity: {capacity}")
        );
    }
}

#[tokio::test]
async fn would_block_before_establishment_and_at_zero_credit() {
    // Before establishment the driver has granted no credit.
    let helper = DoqClientDriverTestHelper::without_handshake(4).unwrap();
    let data = Bytes::from_static(b"q");
    assert_eq!(
        helper.sender.try_send_query(data.clone()).unwrap_err(),
        TrySendQueryError::WouldBlock(data.clone())
    );

    // With one allowed stream, the first query takes the only credit. The
    // second query has no credit, and the call returns its bytes.
    let mut config = config_with_streams(1);
    let helper = DoqClientDriverTestHelper::with_config(4, &mut config).unwrap();
    let _first = submit(&helper, b"first");
    let err = helper.sender.try_send_query(data.clone()).unwrap_err();
    assert_eq!(err, TrySendQueryError::WouldBlock(data.clone()));
    assert_eq!(err.into_data(), data);
}

#[tokio::test]
async fn ready_waits_for_max_streams() {
    // The server allows one stream. One query uses it.
    let mut config = config_with_streams(1);
    let mut helper =
        DoqClientDriverTestHelper::with_config(4, &mut config).unwrap();
    let mut query = submit(&helper, b"q");
    helper.advance_and_run_loop().unwrap();
    assert_eq!(query.stream_id(), Some(0));

    // No credit is left, so `ready` waits.
    let sender = helper.sender.clone();
    let mut ready = Box::pin(sender.ready());
    assert!(ready.as_mut().now_or_never().is_none());

    // The server answers and finishes its side. The client reads the
    // response. The server then collects the stream and raises the limit
    // with MAX_STREAMS. The driver adds one credit for it.
    let (id, _) = helper.peer_next_query().unwrap();
    helper.peer_send_response(id, b"r", true).unwrap();
    helper.advance_and_run_loop().unwrap();
    assert_eq!(
        next(&mut query),
        Some(Ok(DoqResponse::Message(b"r".to_vec())))
    );
    assert_eq!(next(&mut query), Some(Ok(DoqResponse::Finished)));
    helper.advance_and_run_loop().unwrap();
    assert!(matches!(ready.as_mut().now_or_never(), Some(Ok(()))));
}

#[tokio::test]
async fn round_trip() {
    let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
    let mut query = submit(&helper, b"hello");
    helper.advance_and_run_loop().unwrap();

    // The server receives the query bytes without the length prefix.
    let (id, data) = helper.peer_next_query().unwrap();
    assert_eq!(data, b"hello");
    assert_eq!(query.stream_id(), Some(id));

    // One response with FIN gives one item, then the terminal item.
    helper.peer_send_response(id, b"world", true).unwrap();
    helper.advance_and_run_loop().unwrap();
    assert_eq!(
        next(&mut query),
        Some(Ok(DoqResponse::Message(b"world".to_vec())))
    );
    assert_eq!(next(&mut query), Some(Ok(DoqResponse::Finished)));
    assert_eq!(next(&mut query), None);
}

#[tokio::test]
async fn round_trip_with_worker_gating() {
    // In gated mode the loop calls `process_reads` only after packets
    // arrive. A submission has no packet, so `wait_for_data` must open the
    // stream.
    let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
    helper.gated = true;
    let mut query = submit(&helper, b"gated");
    helper.work_loop_iter().unwrap();
    assert!(query.stream_id().is_some());
    helper.advance().unwrap();

    let (id, data) = helper.peer_next_query().unwrap();
    assert_eq!(data, b"gated");
    helper.peer_send_response(id, b"ok", true).unwrap();
    helper.advance_and_run_loop().unwrap();
    assert_eq!(
        next(&mut query),
        Some(Ok(DoqResponse::Message(b"ok".to_vec())))
    );
    assert_eq!(next(&mut query), Some(Ok(DoqResponse::Finished)));
}

#[tokio::test]
async fn multiple_responses_then_finished() {
    // A zone-transfer style stream: three messages, FIN on the last one.
    let mut helper = DoqClientDriverTestHelper::new(8).unwrap();
    let mut query = submit(&helper, b"axfr");
    helper.advance_and_run_loop().unwrap();
    let (id, _) = helper.peer_next_query().unwrap();

    helper.peer_send_response(id, b"one", false).unwrap();
    helper.peer_send_response(id, b"two", false).unwrap();
    helper.peer_send_response(id, b"three", true).unwrap();
    helper.advance_and_run_loop().unwrap();

    // Each message is one item, in order. One `Finished` ends the query.
    for expected in [&b"one"[..], b"two", b"three"] {
        assert_eq!(
            next(&mut query),
            Some(Ok(DoqResponse::Message(expected.to_vec())))
        );
    }
    assert_eq!(next(&mut query), Some(Ok(DoqResponse::Finished)));
    assert_eq!(next(&mut query), None);
}

#[tokio::test]
async fn client_concurrent_out_of_order_responses() {
    let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
    let mut queries: Vec<DoqQuery> = (0..3)
        .map(|i| submit(&helper, format!("q{i}").as_bytes()))
        .collect();
    helper.advance_and_run_loop().unwrap();

    let mut received = Vec::new();
    while let Some(query) = helper.peer_next_query() {
        received.push(query);
    }
    assert_eq!(received.len(), 3);

    // The server answers in the reverse order. Each answer carries the
    // query text, so a mix-up between streams is visible.
    for (id, data) in received.iter().rev() {
        let mut answer = b"answer to ".to_vec();
        answer.extend_from_slice(data);
        helper.peer_send_response(*id, &answer, true).unwrap();
    }
    helper.advance_and_run_loop().unwrap();

    for (i, query) in queries.iter_mut().enumerate() {
        let expected = format!("answer to q{i}").into_bytes();
        assert_eq!(next(query), Some(Ok(DoqResponse::Message(expected))));
        assert_eq!(next(query), Some(Ok(DoqResponse::Finished)));
    }
}

#[tokio::test]
async fn peer_reset_stream_ends_one_query() {
    let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
    let mut reset = submit(&helper, b"reset");
    let mut other = submit(&helper, b"other");
    helper.advance_and_run_loop().unwrap();
    let (id_reset, _) = helper.peer_next_query().unwrap();
    let (id_other, _) = helper.peer_next_query().unwrap();

    // The server resets the first stream with a raw code. The second query
    // continues.
    helper
        .peer
        .reset_stream(&mut helper.pipe.server, id_reset, 0x77)
        .unwrap();
    helper.peer_send_response(id_other, b"fine", true).unwrap();
    helper.advance_and_run_loop().unwrap();

    assert_eq!(next(&mut reset), Some(Ok(DoqResponse::Reset(0x77))));
    assert_eq!(next(&mut reset), None);
    assert_eq!(
        next(&mut other),
        Some(Ok(DoqResponse::Message(b"fine".to_vec())))
    );
    assert_eq!(next(&mut other), Some(Ok(DoqResponse::Finished)));
    assert!(helper.pipe.client.local_error().is_none());
}

#[tokio::test]
async fn close_connection_closes_and_ends_queries() {
    let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
    let mut query = submit(&helper, b"q");
    helper.advance_and_run_loop().unwrap();

    // The command closes the connection with the given code and reason.
    helper
        .controller()
        .close_connection(DoqError::ExcessiveLoad, b"bye".to_vec());
    helper.advance_and_run_loop().unwrap();

    let err = helper.pipe.client.local_error().unwrap();
    assert!(err.is_app);
    assert_eq!(err.error_code, DoqError::ExcessiveLoad.to_wire());
    assert_eq!(err.reason, b"bye");

    // The open query ends without a terminal item. New queries and waits
    // fail.
    assert_eq!(next(&mut query), None);
    assert!(matches!(
        helper.sender.try_send_query(Bytes::from_static(b"late")),
        Err(TrySendQueryError::Closed(_))
    ));
    assert!(helper.sender.ready().await.is_err());
}

#[tokio::test]
async fn driver_drop_before_establishment() {
    // No handshake runs, and `on_conn_established` never runs. This is the
    // state after a failed handshake.
    let (driver, controller) = DoqClientDriver::new(4).unwrap();
    let sender = controller.query_sender();
    let mut ready = Box::pin(sender.ready());
    assert!(ready.as_mut().now_or_never().is_none());
    assert!(controller.closed().now_or_never().is_none());

    // Dropping the driver closes the semaphore and the command channel.
    drop(driver);
    assert!(matches!(ready.as_mut().now_or_never(), Some(Err(_))));
    assert!(controller.closed().now_or_never().is_some());
    let data = Bytes::from_static(b"q");
    assert_eq!(
        sender.try_send_query(data.clone()).unwrap_err(),
        TrySendQueryError::Closed(data)
    );
}

#[tokio::test]
async fn stream_id_before_and_after_open() {
    let mut helper = DoqClientDriverTestHelper::new(4).unwrap();
    let mut query = submit(&helper, b"q");

    // The stream ID is not known before the driver opens the stream.
    assert_eq!(query.stream_id(), None);
    helper.advance_and_run_loop().unwrap();
    assert_eq!(query.stream_id(), Some(0));
    assert_eq!(query.opened().await, Ok(0));

    // A second query waits on `opened` and sees the next client stream ID.
    let mut second = submit(&helper, b"second");
    assert_eq!(second.stream_id(), None);
    helper.advance_and_run_loop().unwrap();
    assert_eq!(second.opened().await, Ok(4));
    assert_eq!(second.stream_id(), Some(4));
}
