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

use std::time::Duration;

use crate::fixtures::TEST_CERT_FILE;
use crate::fixtures::TEST_KEY_FILE;

use bytes::Bytes;
use domain::base::iana::Class;
use domain::base::iana::Rcode;
use domain::base::Message;
use domain::base::MessageBuilder;
use domain::base::Name;
use domain::base::Rtype;
use futures::StreamExt;
use tokio::time::timeout;
use tokio_quiche::doq::DoqClientController;
use tokio_quiche::doq::DoqClientDriver;
use tokio_quiche::doq::DoqController;
use tokio_quiche::doq::DoqError;
use tokio_quiche::doq::DoqEvent;
use tokio_quiche::doq::DoqResponse;
use tokio_quiche::doq::DoqServerDriver;
use tokio_quiche::doq::DOQ_ALPN;
use tokio_quiche::doq::DOQ_PORT;
use tokio_quiche::listen;
use tokio_quiche::metrics::DefaultMetrics;
use tokio_quiche::quic::connect_with_config;
use tokio_quiche::settings::CertificateKind;
use tokio_quiche::settings::Hooks;
use tokio_quiche::settings::QuicSettings;
use tokio_quiche::settings::TlsCertificatePaths;
use tokio_quiche::socket::Socket;
use tokio_quiche::ConnectionParams;
use tokio_quiche::QuicConnection;
use tokio_quiche::QuicConnectionStream;
use tokio_quiche::QuicResult;

/// Returns DoQ settings shared by the test client and server.
fn doq_settings() -> QuicSettings {
    let mut settings = QuicSettings::default();
    settings.alpn = vec![DOQ_ALPN.to_vec()];
    settings.enable_dgram = false;
    settings.max_idle_timeout = Some(Duration::from_secs(30));
    settings
}

/// A connected DoQ client and server pair on loopback.
struct DoqPair {
    /// Controller of the client driver.
    client_controller: DoqClientController,
    /// Client connection, used to read its audit stats.
    client_connection: QuicConnection,
    /// Controller of the server driver. It owns the server event receiver.
    server_controller: DoqController,
    /// Listener stream. It must stay alive while the test runs.
    _listener: QuicConnectionStream<DefaultMetrics>,
}

/// Starts a DoQ server on an ephemeral loopback UDP port and connects a DoQ
/// client to it. `capacity` is the server event capacity and the client
/// response capacity. Returns once the client handshake is complete and the
/// server has accepted the connection.
async fn connect_doq_pair(capacity: usize) -> QuicResult<DoqPair> {
    // Server: listen on an ephemeral loopback UDP port.
    let server_socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let server_addr = server_socket.local_addr()?;
    let tls = TlsCertificatePaths {
        cert: TEST_CERT_FILE,
        private_key: TEST_KEY_FILE,
        kind: CertificateKind::X509,
    };
    let mut listeners = listen(
        [server_socket],
        ConnectionParams::new_server(doq_settings(), tls, Hooks::default()),
        DefaultMetrics,
    )?;
    let mut incoming = listeners.remove(0);

    // The client handshake needs a running accept loop. Accept one
    // connection in a task and hand the controller back to the test. The task
    // also returns the listener stream so that it stays alive.
    let accept = tokio::spawn(async move {
        let connection = incoming
            .next()
            .await
            .expect("listener should yield a connection")
            .expect("connection should be accepted");
        let (driver, controller) = DoqServerDriver::new(capacity)
            .expect("server driver should be created");
        connection.start(driver);
        (incoming, controller)
    });

    // Client: connect a UDP socket to the server and start the handshake.
    let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    client_socket.connect(server_addr).await?;
    let mut client_settings = doq_settings();
    client_settings.verify_peer = false;
    let client_params =
        ConnectionParams::new_client(client_settings, None, Hooks::default());
    let (client_driver, client_controller) = DoqClientDriver::new(capacity)?;
    let client_connection = connect_with_config(
        Socket::try_from(client_socket)?,
        Some("127.0.0.1"),
        &client_params,
        client_driver,
    )
    .await?;

    let (listener, server_controller) = accept.await.expect("accept task");
    Ok(DoqPair {
        client_controller,
        client_connection,
        server_controller,
        _listener: listener,
    })
}

/// When `DoqClientController::closed()` resolves, the audit stats of the
/// client connection must already hold the local close code.
#[tokio::test]
async fn client_close_code_is_recorded_when_closed_resolves() -> QuicResult<()> {
    // Keep the server controller, and with it the server event receiver,
    // alive until the end of the test. If the receiver drops, the server
    // closes the connection first and the test would not check the client
    // close path.
    let pair = connect_doq_pair(1).await?;
    let audit = pair.client_connection.audit_log_stats().clone();

    // No close has happened yet, so the audit stats hold the default code.
    assert_eq!(audit.sent_conn_close_application_error_code(), -1);

    // Close the connection from the client side with a DoQ error code.
    pair.client_controller
        .close_connection(DoqError::ExcessiveLoad, b"test close".to_vec());

    // Wait until the controller reports that the connection is closed.
    timeout(Duration::from_secs(10), pair.client_controller.closed())
        .await
        .expect("closed() should resolve after close_connection()");

    // The close code must be in the audit stats as soon as closed() resolves.
    // The test does not wait or poll before this read.
    assert_eq!(
        audit.sent_conn_close_application_error_code(),
        DoqError::ExcessiveLoad.to_wire() as i64
    );
    Ok(())
}

/// A query sent through the public client API reaches the server driver as a
/// `DoqEvent::Query`. The response sent through the responder reaches the
/// client query as one message followed by `Finished`.
#[tokio::test]
async fn public_client_round_trip_through_server_driver() -> QuicResult<()> {
    let wait = Duration::from_secs(10);
    // DNS-like query with Message ID 0. The bytes are opaque to DoQ.
    let query_bytes = Bytes::from_static(b"\x00\x00\x01\x00\x00\x01\x00\x00");
    let response_bytes = Bytes::from_static(b"\x00\x00\x81\x80\x00\x01\x00\x01");

    // Connect a client and a server. The server controller owns the event
    // receiver and stays alive until the end of the test.
    let mut pair = connect_doq_pair(4).await?;

    // Wait until the peer allows a stream. The credit starts at zero.
    let sender = pair.client_controller.query_sender();
    let ready = timeout(wait, sender.ready())
        .await
        .expect("ready() should resolve");
    assert!(matches!(ready, Ok(())));

    // Queue the query. The driver opens one bidirectional stream for it.
    let mut query = sender
        .try_send_query(query_bytes.clone())
        .expect("query should be accepted");

    // Server: take the event receiver and wait for the query event. Skip
    // the handshake event.
    let mut events = pair
        .server_controller
        .take_event_receiver()
        .expect("event receiver should be available");
    let (data, responder) = loop {
        let event = timeout(wait, events.recv())
            .await
            .expect("server event should arrive")
            .expect("event channel should stay open");
        match event {
            DoqEvent::HandshakeConfirmed => continue,
            DoqEvent::Query {
                data, responder, ..
            } => break (data, responder),
            other => panic!("unexpected event: {other:?}"),
        }
    };

    // The server must see the exact query bytes.
    assert_eq!(data, query_bytes);

    // Server: send one response and close the stream with FIN.
    responder
        .send(response_bytes.clone(), true)
        .await
        .expect("response should be queued");

    // Client: read the response message, then the end of the stream, then
    // the end of the query.
    let item = timeout(wait, query.next_response())
        .await
        .expect("response should arrive");
    match item {
        Some(Ok(DoqResponse::Message(resp))) =>
            assert_eq!(resp, response_bytes.to_vec()),
        other => panic!("expected a response message, got {other:?}"),
    }
    let item = timeout(wait, query.next_response())
        .await
        .expect("finish should arrive");
    assert!(matches!(item, Some(Ok(DoqResponse::Finished))));
    let item = timeout(wait, query.next_response())
        .await
        .expect("end of query should arrive");
    assert!(item.is_none());
    Ok(())
}

/// Builds a DNS query for a record type of the root zone. DoQ requires
/// Message ID 0.
fn root_zone_query(qtype: Rtype) -> Bytes {
    let mut builder = MessageBuilder::new_vec();
    builder.header_mut().set_id(0);
    let mut question = builder.question();
    question
        .push((Name::<Vec<u8>>::root(), qtype, Class::IN))
        .expect("question should fit");
    Bytes::from(question.finish())
}

/// Returns a UDP socket connected to `host`. Uses IPv6 if the name lookup
/// returns an IPv6 address and the system has a route to it. Uses IPv4
/// otherwise.
async fn connect_udp(
    host: &str, port: u16,
) -> std::io::Result<tokio::net::UdpSocket> {
    let mut addrs: Vec<_> =
        tokio::net::lookup_host((host, port)).await?.collect();
    // Try the IPv6 addresses first: `false` sorts before `true`.
    addrs.sort_by_key(|addr| addr.is_ipv4());

    let mut result = Err(std::io::ErrorKind::AddrNotAvailable.into());
    for addr in addrs {
        let local = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        // `connect` sends no packets. It fails if there is no route.
        result = async {
            let socket = tokio::net::UdpSocket::bind(local).await?;
            socket.connect(addr).await?;
            Ok(socket)
        }
        .await;
        if result.is_ok() {
            break;
        }
    }
    result
}

/// The async client works with a public DoQ server. It sends two queries on
/// one connection before it reads a response. Each query gets its own
/// authoritative answer, then `Finished`.
///
/// The server is `h.root-servers.net`, so the test asks for records of the
/// root zone. The test needs access to UDP port 853 on the Internet. Run it
/// with `--ignored`.
#[tokio::test]
#[ignore = "needs Internet access to h.root-servers.net on UDP port 853"]
async fn interop_root_server_answers_concurrent_queries() -> QuicResult<()> {
    const SERVER: &str = "h.root-servers.net";
    let wait = Duration::from_secs(10);

    let socket = connect_udp(SERVER, DOQ_PORT).await?;

    // The default CA certificates do not include the issuer of the server
    // certificate, so the test cannot verify the server.
    let mut settings = doq_settings();
    settings.verify_peer = false;
    let params = ConnectionParams::new_client(settings, None, Hooks::default());
    let (driver, controller) = DoqClientDriver::new(4)?;
    let connection = timeout(
        wait,
        connect_with_config(
            Socket::try_from(socket)?,
            Some(SERVER),
            &params,
            driver,
        ),
    )
    .await
    .expect("handshake should finish")?;

    // Send both queries before reading a response.
    let sender = controller.query_sender();
    timeout(wait, sender.ready())
        .await
        .expect("ready() should resolve")?;
    let mut queries = Vec::new();
    for qtype in [Rtype::SOA, Rtype::NS] {
        let query = sender
            .try_send_query(root_zone_query(qtype))
            .expect("query should be accepted");
        queries.push((qtype, query));
    }

    for (qtype, mut query) in queries {
        let item = timeout(wait, query.next_response())
            .await
            .expect("response should arrive");
        let Some(Ok(DoqResponse::Message(data))) = item else {
            panic!("expected a {qtype} response message, got {item:?}");
        };

        // The response must answer this query and not the other one.
        let message = Message::from_octets(data).expect("valid DNS header");
        assert_eq!(message.header().id(), 0);
        assert!(message.header().qr());
        assert!(message.header().aa());
        assert_eq!(message.header().rcode(), Rcode::NOERROR);
        let question = message.sole_question().expect("one question");
        assert!(question.qname().is_root());
        assert_eq!(question.qtype(), qtype);
        assert!(message.header_counts().ancount() > 0);

        // A query that is not a zone transfer has one response.
        let item = timeout(wait, query.next_response())
            .await
            .expect("finish should arrive");
        assert!(matches!(item, Some(Ok(DoqResponse::Finished))));
    }

    // The connection is still open. Close it without an error.
    let audit = connection.audit_log_stats().clone();
    assert_eq!(audit.sent_conn_close_application_error_code(), -1);
    controller.close_connection(DoqError::NoError, Vec::new());
    timeout(wait, controller.closed())
        .await
        .expect("closed() should resolve after close_connection()");
    assert_eq!(
        audit.sent_conn_close_application_error_code(),
        DoqError::NoError.to_wire() as i64
    );
    Ok(())
}
