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

//! DoQ controller orchestration and transaction concurrency.

use std::sync::Arc;

use domain::base::iana::exterr::ExtendedErrorCode;
use domain::base::iana::Rcode;
use domain::base::Message;
use tokio_quiche::doq::is_replayable_opcode;
use tokio_quiche::doq::DoqController;
use tokio_quiche::doq::DoqError;
use tokio_quiche::doq::DoqEvent;
use tokio_quiche::doq::DoqResponder;

use crate::config::ServerConfig;
use crate::dns::DoqDnsQuery;
use crate::dns::DoqDnsResponse;
use crate::request::Request;
use crate::upstream::Upstream;
use crate::upstream::UpstreamError;

/// Process DoQ events for one connection.
pub(crate) async fn serve(
    mut controller: DoqController, upstream: Arc<dyn Upstream>,
    config: ServerConfig,
) {
    let Some(mut events) = controller.take_event_receiver() else {
        return;
    };

    while let Some(event) = events.recv().await {
        if let DoqEvent::Query {
            data,
            is_0rtt,
            responder,
        } = event
        {
            let query = match Message::from_octets(data)
                .ok()
                .and_then(|message| DoqDnsQuery::try_from(message).ok())
            {
                Some(query) => query,
                None => {
                    controller.close_connection(
                        DoqError::ProtocolError,
                        b"invalid dns query".to_vec(),
                    );
                    continue;
                },
            };

            if is_0rtt && !is_replayable_opcode(query.opcode()) {
                // [RFC 9250, Section 4.5]: "Servers supporting 0-RTT MUST NOT
                // immediately process non-replayable transactions received in
                // 0-RTT data but instead MUST adopt one of the following
                // behaviors:"
                //
                // [RFC 9250, Section 4.5]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.5
                tokio::spawn(send_terminal(
                    responder,
                    query.failed_reponse(Rcode::REFUSED, vec![
                        ExtendedErrorCode::from_int(26).into(),
                    ]),
                ));
                continue;
            }

            if query.is_xfr() {
                // The proxy does not forward zone transfers.
                // Answer AXFR and IXFR queries with NOTIMP directly.
                tokio::spawn(send_terminal(
                    responder,
                    query.failed_reponse(Rcode::NOTIMP, vec![]),
                ));
                continue;
            }

            let permit = match Arc::clone(&config.concurrent_transactions)
                .try_acquire_owned()
            {
                Ok(permit) => permit,
                Err(_) => {
                    // [RFC 8914, Section 4.15]: "The server is unable to answer
                    // the query, as it was not fully functional when the query
                    // was received."
                    //
                    // [RFC 8914, Section 4.15]: https://datatracker.ietf.org/doc/html/rfc8914#section-4.15
                    tokio::spawn(send_terminal(
                        responder,
                        query.failed_reponse(Rcode::SERVFAIL, vec![
                            ExtendedErrorCode::NOT_READY.into(),
                        ]),
                    ));
                    continue;
                },
            };

            let upstream = Arc::clone(&upstream);
            let config = config.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let mut request = match Request::new(
                    config.transaction_timeout,
                    query,
                    upstream,
                ) {
                    Ok(request) => request,
                    Err(_) => {
                        send_terminal(responder, Err(())).await;
                        return;
                    },
                };
                match request.respond(&responder).await {
                    Ok(()) => {},
                    Err(UpstreamError::Cancelled) => {},
                    Err(error) => {
                        // Attach EDE 23 only to deadline and network errors,
                        let ede = matches!(
                            error,
                            UpstreamError::DeadlineExceeded(_) |
                                UpstreamError::Network(_)
                        )
                        .then(|| ExtendedErrorCode::NETWORK_ERROR.into());
                        send_terminal(
                            responder,
                            request.failed_reponse(
                                Rcode::SERVFAIL,
                                ede.into_iter().collect(),
                            ),
                        )
                        .await;
                    },
                }
            });
        }
    }
}

/// Send a final DNS response or reset the DoQ stream if delivery fails.
async fn send_terminal<E>(
    responder: DoqResponder, response: Result<DoqDnsResponse<bytes::Bytes>, E>,
) {
    if let Ok(response) = response {
        if responder.send(response.into_bytes(), true).await.is_ok() {
            return;
        }
    }

    let _ = responder.reset(DoqError::InternalError).await;
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use domain::base::iana::Class;
    use domain::base::iana::Opcode;
    use domain::base::iana::OptRcode;
    use domain::base::iana::Rtype;
    use domain::base::name::Name;
    use domain::base::MessageBuilder;
    use domain::base::Record;
    use domain::base::Ttl;
    use domain::rdata::Ns;
    use domain::rdata::A;
    use futures::StreamExt;
    use tokio::net::UdpSocket;
    use tokio::sync::Notify;
    use tokio::sync::Semaphore;
    use tokio::task::JoinHandle;
    use tokio::task::JoinSet;
    use tokio::time::Instant;
    use tokio_quiche::doq::DoqServerDriver;
    use tokio_quiche::quic::connect_with_config;
    use tokio_quiche::quic::HandshakeInfo;
    use tokio_quiche::quic::QuicheConnection;
    use tokio_quiche::settings::CertificateKind;
    use tokio_quiche::settings::Hooks;
    use tokio_quiche::settings::TlsCertificatePaths;
    use tokio_quiche::socket::Socket;
    use tokio_quiche::ApplicationOverQuic;
    use tokio_quiche::ConnectionParams;
    use tokio_quiche::QuicResult;

    use super::*;
    use crate::dns::query;
    use crate::doq_settings;
    use crate::event_capacity;
    use crate::upstream::ResponseSequence;
    use crate::upstream::TcpUpstream;
    use crate::upstream::UdpUpstream;
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    /// BoringSSL `ssl_early_data_accepted`: the server accepted 0-RTT.
    const EARLY_DATA_ACCEPTED: u32 = 2;

    /// BoringSSL `ssl_early_data_unsupported_for_session`: the resumed
    /// session does not allow 0-RTT.
    const EARLY_DATA_UNSUPPORTED_FOR_SESSION: u32 = 7;

    #[derive(Default)]
    struct PendingUpstream {
        /// Count resolver invocations for the test assertion.
        calls: AtomicUsize,
        /// Notify the test after the resolve future starts executing.
        started: Notify,
        /// Notify the test when cancellation drops the resolve future.
        dropped: Notify,
    }

    /// Notify the test when Rust drops the pending future's local guard.
    struct DropSignal<'a>(&'a Notify);

    impl Drop for DropSignal<'_> {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    impl Upstream for PendingUpstream {
        fn resolve<'a>(
            &'a self, _query: &'a Message<bytes::Bytes>,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ResponseSequence, UpstreamError>>
                    + Send
                    + 'a,
            >,
        > {
            // Record the upstream operation created for the client query.
            self.calls.fetch_add(1, Ordering::Relaxed);

            Box::pin(async move {
                // Keep an observable guard alive until cancellation drops this
                // pending future.
                let _drop_signal = DropSignal(&self.dropped);
                // Signal only after the resolve future begins executing.
                self.started.notify_one();
                // Keep the upstream operation active until cancellation.
                future::pending().await
            })
        }
    }

    #[derive(Clone)]
    struct ClientControl {
        close: Arc<Notify>,
    }

    impl ClientControl {
        fn close(&self) {
            self.close.notify_one();
        }
    }

    struct QueryClient {
        control: ClientControl,
    }

    impl QueryClient {
        fn new() -> (Self, ClientControl) {
            let control = ClientControl {
                close: Arc::new(Notify::new()),
            };

            // Return a separate handle so the test can close the client after
            // moving `QueryClient` into the connection worker.
            (
                Self {
                    control: control.clone(),
                },
                control,
            )
        }
    }

    impl ApplicationOverQuic for QueryClient {
        fn on_conn_established(
            &mut self, qconn: &mut QuicheConnection, _info: &HandshakeInfo,
        ) -> QuicResult<()> {
            let query = query(0, Rtype::A);
            let mut wire = Vec::new();
            quiche::doq::write_dns_message(&mut wire, &query).unwrap();
            qconn.stream_send(0, &wire, true)?;
            Ok(())
        }

        fn should_act(&self) -> bool {
            // Keep polling `wait_for_data` so the test can close the
            // connection.
            true
        }

        fn wait_for_data(
            &mut self, qconn: &mut QuicheConnection,
        ) -> impl Future<Output = QuicResult<()>> + Send {
            let close = Arc::clone(&self.control.close);
            async move {
                // Wait until the test requests client disconnection.
                close.notified().await;
                // Close here because this callback owns mutable access to the
                // raw QUIC connection.
                let _ = qconn.close(false, 0, b"test complete");
                Ok(())
            }
        }

        // Ignore inbound application data in this send-and-close test client.
        fn process_reads(
            &mut self, _qconn: &mut QuicheConnection,
        ) -> QuicResult<()> {
            Ok(())
        }

        // Leave writes empty; the established callback sends the query and
        // `wait_for_data` closes the connection.
        fn process_writes(
            &mut self, _qconn: &mut QuicheConnection,
        ) -> QuicResult<()> {
            Ok(())
        }
    }

    /// Return a network error for every lookup and count the calls.
    #[derive(Default)]
    struct NetworkUpstream {
        calls: AtomicUsize,
    }

    impl Upstream for NetworkUpstream {
        fn resolve<'a>(
            &'a self, _query: &'a Message<Bytes>,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ResponseSequence, UpstreamError>>
                    + Send
                    + 'a,
            >,
        > {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {
                Err(UpstreamError::Network(std::io::Error::other(
                    "test network failure",
                )))
            })
        }
    }

    /// Return malformed DNS bytes or a response to another question.
    struct InvalidUpstream {
        /// Select a valid response to a different question when true.
        mismatched: bool,
    }

    impl Upstream for InvalidUpstream {
        fn resolve<'a>(
            &'a self, query: &'a Message<Bytes>,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ResponseSequence, UpstreamError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                let response = if self.mismatched {
                    let other = Message::from_octets(crate::dns::query(
                        query.header().id(),
                        Rtype::AAAA,
                    ))
                    .unwrap();
                    MessageBuilder::new_bytes()
                        .start_answer(&other, Rcode::NOERROR)?
                        .additional()
                        .into_message()
                        .into_octets()
                } else {
                    Bytes::from_static(b"invalid")
                };
                let (mut sender, sequence) = ResponseSequence::channel(1);
                sender.send(response, true).await?;
                Ok(sequence)
            })
        }
    }

    /// Return one response with an OPT record and the configured full RCODE.
    struct OptRcodeUpstream {
        rcode: OptRcode,
    }

    impl Upstream for OptRcodeUpstream {
        fn resolve<'a>(
            &'a self, query: &'a Message<Bytes>,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ResponseSequence, UpstreamError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                let mut additional = MessageBuilder::new_bytes()
                    .start_answer(query, self.rcode.rcode())?
                    .additional();
                additional.opt(|opt| {
                    opt.set_rcode(self.rcode);
                    opt.padding(8)?;
                    Ok(())
                })?;
                let response = additional.into_message().into_octets();
                let (mut sender, sequence) = ResponseSequence::channel(1);
                sender.send(response, true).await?;
                Ok(sequence)
            })
        }
    }

    /// Answer every query with NOERROR and count the calls.
    ///
    /// When `hold` is set, the answer to a query of that type waits until the
    /// test calls `release.notify_one()`.
    #[derive(Default)]
    struct AnswerUpstream {
        /// Count resolver invocations for the test assertion.
        calls: AtomicUsize,
        hold: Option<Rtype>,
        /// Notify the test after a held query starts executing.
        held_started: Notify,
        /// Release the held answer.
        release: Notify,
    }

    impl Upstream for AnswerUpstream {
        fn resolve<'a>(
            &'a self, query: &'a Message<Bytes>,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ResponseSequence, UpstreamError>>
                    + Send
                    + 'a,
            >,
        > {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                let qtype = query.sole_question().unwrap().qtype();
                if self.hold == Some(qtype) {
                    self.held_started.notify_one();
                    self.release.notified().await;
                }
                let response = MessageBuilder::new_bytes()
                    .start_answer(query, Rcode::NOERROR)?
                    .additional()
                    .into_message()
                    .into_octets();
                let (mut sender, sequence) = ResponseSequence::channel(1);
                sender.send(response, true).await?;
                Ok(sequence)
            })
        }
    }

    /// Build a DNS query with the requested type, opcode, and EDNS mode.
    fn test_query(qtype: Rtype, opcode: Opcode, edns: bool) -> Bytes {
        let source = Message::from_octets(query(0, qtype)).unwrap();
        let mut builder = MessageBuilder::new_bytes();
        builder.header_mut().set_opcode(opcode);
        let mut questions = builder.question();
        for question in source.question() {
            questions.push(question.unwrap()).unwrap();
        }
        if edns {
            let mut additional = questions.additional();
            additional
                .opt(|opt| {
                    opt.set_udp_payload_size(1232);
                    Ok(())
                })
                .unwrap();
            additional.into_message().into_octets()
        } else {
            questions.into_message().into_octets()
        }
    }

    fn large_udp_response(query: &Message<Bytes>, padding: u16) -> Bytes {
        let mut answer = MessageBuilder::new_bytes()
            .start_answer(query, Rcode::NOERROR)
            .unwrap();
        answer
            .push(Record::new(
                query.sole_question().unwrap().into_qname(),
                Class::IN,
                Ttl::from_secs(300),
                A::from_octets(192, 0, 2, 1),
            ))
            .unwrap();
        let name_server = Name::vec_from_str("ns.example.").unwrap();
        let mut authority = answer.authority();
        authority
            .push(Record::new(
                Name::vec_from_str("example.").unwrap(),
                Class::IN,
                Ttl::from_secs(301),
                Ns::new(name_server.clone()),
            ))
            .unwrap();
        let mut additional = authority.additional();
        additional
            .push(Record::new(
                name_server,
                Class::IN,
                Ttl::from_secs(302),
                A::from_octets(192, 0, 2, 2),
            ))
            .unwrap();
        additional
            .opt(|opt| {
                opt.set_udp_payload_size(1400);
                opt.padding(padding)?;
                Ok(())
            })
            .unwrap();
        additional.into_message().into_octets()
    }

    fn padded_edns_query() -> Bytes {
        let source =
            Message::from_octets(test_query(Rtype::A, Opcode::QUERY, false))
                .unwrap();
        let mut questions = MessageBuilder::new_bytes().question();
        questions.push(source.sole_question().unwrap()).unwrap();
        let mut additional = questions.additional();
        additional
            .opt(|opt| {
                opt.set_udp_payload_size(1232);
                opt.padding(8)?;
                Ok(())
            })
            .unwrap();
        additional.into_message().into_octets()
    }

    async fn large_udp_round_trip(bind_address: &str, edns: bool) {
        let upstream_socket = UdpSocket::bind(bind_address).await.unwrap();
        let upstream =
            Arc::new(UdpUpstream::new(upstream_socket.local_addr().unwrap()));
        let (server_addr, server_task) = start_server_on(
            upstream,
            ServerConfig::default(),
            1,
            false,
            bind_address,
        )
        .await;
        let query = if edns {
            padded_edns_query()
        } else {
            test_query(Rtype::A, Opcode::QUERY, false)
        };
        let expected_query = Message::from_octets(query.clone()).unwrap();
        let response_task = tokio::spawn(async move {
            let mut buffer = vec![0; 1400];
            let (len, peer) = tokio::time::timeout(
                TEST_TIMEOUT,
                upstream_socket.recv_from(&mut buffer),
            )
            .await
            .expect("UDP upstream should receive the query")
            .unwrap();
            buffer.truncate(len);
            let upstream_query =
                Message::from_octets(Bytes::from(buffer)).unwrap();
            assert!(!upstream_query.header().qr());
            assert_eq!(
                upstream_query.sole_question().unwrap(),
                expected_query.sole_question().unwrap()
            );
            let opt = upstream_query.opt().unwrap();
            assert_eq!(opt.udp_payload_size(), 1400);
            if let Some(expected_opt) = expected_query.opt() {
                assert_eq!(opt.opt(), expected_opt.opt());
            } else {
                assert!(opt.opt().is_empty());
            }

            let base = large_udp_response(&upstream_query, 0);
            let response = large_udp_response(
                &upstream_query,
                u16::try_from(1400 - base.len()).unwrap(),
            );
            assert_eq!(response.len(), 1400);
            let parsed = Message::from_octets(response.clone()).unwrap();
            assert!(parsed.is_answer(&upstream_query));
            assert!(!parsed.header().tc());
            tokio::time::timeout(
                TEST_TIMEOUT,
                upstream_socket.send_to(&response, peer),
            )
            .await
            .expect("UDP upstream should send the response")
            .unwrap();
            response
        });

        let mut events = send_raw_query(server_addr, &query).await;
        let upstream_response = tokio::time::timeout(TEST_TIMEOUT, response_task)
            .await
            .expect("UDP response task should finish")
            .unwrap();
        assert_eq!(events.len(), 2);
        let quiche::doq::DoqResponse::Message(data) = events.remove(0) else {
            panic!("expected DoQ response");
        };
        let response = Message::from_octets(Bytes::from(data)).unwrap();
        assert_eq!(response.header().id(), 0);
        assert!(response.header().qr());
        assert!(!response.header().tc());
        assert_eq!(response.header().rcode(), Rcode::NOERROR);
        assert!(response.is_answer(&Message::from_octets(query).unwrap()));
        if edns {
            let mut expected = upstream_response.to_vec();
            // Set the expected DNS ID to zero for the DoQ response.
            expected[..2].copy_from_slice(&[0, 0]);
            assert_eq!(response.as_slice(), expected);
        } else {
            assert!(response.opt().is_none());
            assert_eq!(response.header_counts().ancount(), 1);
            assert_eq!(response.header_counts().nscount(), 1);
            assert_eq!(response.header_counts().arcount(), 1);
            let answers = response
                .answer()
                .unwrap()
                .limit_to::<A>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(answers.len(), 1);
            assert_eq!(*answers[0].data(), A::from_octets(192, 0, 2, 1));
            assert_eq!(answers[0].ttl(), Ttl::from_secs(300));
            let authorities = response
                .authority()
                .unwrap()
                .limit_to::<Ns<_>>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(authorities.len(), 1);
            assert_eq!(authorities[0].data().nsdname().to_string(), "ns.example");
            assert_eq!(authorities[0].ttl(), Ttl::from_secs(301));
            let additional = response
                .additional()
                .unwrap()
                .limit_to::<A>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(additional.len(), 1);
            assert_eq!(*additional[0].data(), A::from_octets(192, 0, 2, 2));
            assert_eq!(additional[0].ttl(), Ttl::from_secs(302));
        }
        assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
        tokio::time::timeout(TEST_TIMEOUT, server_task)
            .await
            .expect("server should stop after client closes")
            .unwrap();
    }

    #[tokio::test]
    async fn ipv4_doq_to_udp_preserves_large_response() {
        for edns in [false, true] {
            large_udp_round_trip("127.0.0.1:0", edns).await;
        }
    }

    #[tokio::test]
    async fn ipv6_doq_to_udp_preserves_large_response() {
        for edns in [false, true] {
            large_udp_round_trip("[::1]:0", edns).await;
        }
    }

    #[tokio::test]
    async fn doq_to_tcp_preserves_query_response_wire_and_tc() {
        // Exercise both TC values with and without EDNS.
        for (edns, tc) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream =
                Arc::new(TcpUpstream::new(listener.local_addr().unwrap()));
            let (server_addr, server_task) =
                start_server(upstream, ServerConfig::default(), 1).await;
            let query = if edns {
                padded_edns_query()
            } else {
                test_query(Rtype::A, Opcode::QUERY, false)
            };
            let client_query = Message::from_octets(query.clone()).unwrap();
            let mut expected_response = MessageBuilder::new_bytes()
                .start_answer(&client_query, Rcode::NOERROR)
                .unwrap();
            expected_response.header_mut().set_id(0);
            expected_response.header_mut().set_tc(tc);
            // Compare an answer in every case and an OPT option with EDNS.
            expected_response
                .push(Record::new(
                    client_query.sole_question().unwrap().into_qname(),
                    Class::IN,
                    Ttl::from_secs(300),
                    A::from_octets(192, 0, 2, 1),
                ))
                .unwrap();
            let mut additional = expected_response.additional();
            if edns {
                additional
                    .opt(|opt| {
                        opt.set_udp_payload_size(1232);
                        opt.padding(8)?;
                        Ok(())
                    })
                    .unwrap();
            }
            let expected_response = additional.into_message().into_octets();
            let upstream_response = expected_response.clone();
            let expected_query = query.clone();
            let peer = tokio::spawn(async move {
                // Receive the query forwarded by the DoQ server.
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut prefix = [0; 2];
                stream.read_exact(&mut prefix).await.unwrap();
                let mut received =
                    vec![0; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut received).await.unwrap();
                // Ignore the new upstream ID; all other query bytes must match.
                let mut expected = expected_query.to_vec();
                expected[..2].copy_from_slice(&received[..2]);
                assert_eq!(received, expected);

                // The TCP upstream replies with the forwarded query ID.
                let mut response = upstream_response.to_vec();
                response[..2].copy_from_slice(&received[..2]);
                // Return one complete TCP frame to the DoQ server.
                let mut framed = Vec::with_capacity(2 + response.len());
                framed.extend_from_slice(
                    &u16::try_from(response.len()).unwrap().to_be_bytes(),
                );
                framed.extend_from_slice(&response);
                stream.write_all(&framed).await.unwrap();
            });

            // Send a client query to the DoQ server and collect its events.
            let mut events = send_raw_query(server_addr, &query).await;
            tokio::time::timeout(TEST_TIMEOUT, peer)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(events.len(), 2);
            // The DoQ client receives the response forwarded by the server.
            let quiche::doq::DoqResponse::Message(data) = events.remove(0) else {
                panic!("expected DoQ response");
            };
            // Compare the received DoQ bytes with the expected response.
            assert_eq!(&data[..], &expected_response[..]);
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn tcp_failures_map_to_terminal_servfail() {
        #[derive(Clone, Copy)]
        enum Failure {
            Malformed,
            Mismatched,
            MissingAnswer,
            PrefixEof,
            BodyEof,
            Timeout,
        }

        // Cover invalid replies, incomplete TCP frames, and no reply.
        for failure in [
            Failure::Malformed,
            Failure::Mismatched,
            Failure::MissingAnswer,
            Failure::PrefixEof,
            Failure::BodyEof,
            Failure::Timeout,
        ] {
            for edns in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let upstream =
                    Arc::new(TcpUpstream::new(listener.local_addr().unwrap()));
                let config = if matches!(failure, Failure::Timeout) {
                    ServerConfig {
                        transaction_timeout: Duration::from_millis(100),
                        ..ServerConfig::default()
                    }
                } else {
                    ServerConfig::default()
                };
                let (server_addr, server_task) =
                    start_server(upstream, config, 1).await;
                let peer = tokio::spawn(async move {
                    // Read the query forwarded by the DoQ server.
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut prefix = [0; 2];
                    stream.read_exact(&mut prefix).await.unwrap();
                    let mut query =
                        vec![0; usize::from(u16::from_be_bytes(prefix))];
                    stream.read_exact(&mut query).await.unwrap();
                    match failure {
                        Failure::Malformed => {
                            // Send a complete frame with an invalid DNS body.
                            stream.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
                        },
                        Failure::Mismatched | Failure::MissingAnswer => {
                            let query =
                                Message::from_octets(Bytes::from(query)).unwrap();
                            let mut response = MessageBuilder::new_bytes()
                                .start_answer(&query, Rcode::NOERROR)
                                .unwrap()
                                .additional()
                                .into_message()
                                .into_octets()
                                .to_vec();
                            if matches!(failure, Failure::Mismatched) {
                                // Change the DNS ID so the reply cannot match.
                                response[0] ^= 1;
                            } else {
                                // Declare an answer record without its bytes.
                                response[6..8]
                                    .copy_from_slice(&1u16.to_be_bytes());
                            }
                            let prefix = u16::try_from(response.len())
                                .unwrap()
                                .to_be_bytes();
                            let mut framed = prefix.to_vec();
                            framed.extend_from_slice(&response);
                            stream.write_all(&framed).await.unwrap();
                        },
                        Failure::PrefixEof => {
                            // Close after one byte of the length prefix.
                            stream.write_all(&[0]).await.unwrap();
                        },
                        Failure::BodyEof => {
                            // Advertise four body bytes but send only one.
                            stream.write_all(&[0, 4, 1]).await.unwrap();
                        },
                        Failure::Timeout => {
                            // Keep the connection open past the deadline.
                            tokio::time::sleep(TEST_TIMEOUT).await;
                        },
                    }
                });

                // The DoQ client sends a query and collects the reply events.
                let query = test_query(Rtype::A, Opcode::QUERY, edns);
                let mut events = send_raw_query(server_addr, &query).await;
                // EOF and timeout get EDE 23 only when the client uses EDNS.
                let network = matches!(
                    failure,
                    Failure::PrefixEof | Failure::BodyEof | Failure::Timeout
                );
                assert_eq!(events.len(), 2);
                assert_dns_response(
                    events.remove(0),
                    &query,
                    Rcode::SERVFAIL,
                    (network && edns).then_some(ExtendedErrorCode::NETWORK_ERROR),
                );
                assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
                if matches!(failure, Failure::Timeout) {
                    // Stop the peer still waiting past the server deadline.
                    peer.abort();
                } else {
                    tokio::time::timeout(TEST_TIMEOUT, peer)
                        .await
                        .unwrap()
                        .unwrap();
                }
                tokio::time::timeout(TEST_TIMEOUT, server_task)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
    }

    /// Bind a UDP socket and a TCP listener to the same loopback port.
    ///
    /// The TCP listener is nonblocking, so `accept` reports a pending
    /// connection without waiting.
    async fn bind_udp_and_tcp() -> (UdpSocket, std::net::TcpListener) {
        loop {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let Ok(listener) =
                std::net::TcpListener::bind(socket.local_addr().unwrap())
            else {
                continue;
            };
            listener.set_nonblocking(true).unwrap();
            return (socket, listener);
        }
    }

    /// Assert that no TCP connection waits on `listener`.
    fn assert_no_tcp_connection(listener: &std::net::TcpListener) {
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    /// Receive one UDP upstream query and the address that sent it.
    async fn recv_udp_query(socket: &UdpSocket) -> (Message<Bytes>, SocketAddr) {
        let mut buffer = vec![0; 1400];
        let (len, peer) =
            tokio::time::timeout(TEST_TIMEOUT, socket.recv_from(&mut buffer))
                .await
                .expect("UDP upstream should receive the query")
                .unwrap();
        buffer.truncate(len);
        (Message::from_octets(Bytes::from(buffer)).unwrap(), peer)
    }

    /// Accept one TCP upstream connection.
    async fn accept_tcp(listener: &TcpListener) -> TcpStream {
        let (stream, _) = tokio::time::timeout(TEST_TIMEOUT, listener.accept())
            .await
            .expect("TCP upstream should accept a connection")
            .unwrap();
        stream
    }

    /// Read one length-prefixed DNS query from a TCP upstream connection.
    async fn read_tcp_query(stream: &mut TcpStream) -> Message<Bytes> {
        let mut prefix = [0; 2];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut query = vec![0; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut query).await.unwrap();
        Message::from_octets(Bytes::from(query)).unwrap()
    }

    /// Write one length-prefixed DNS response to a TCP upstream connection.
    async fn write_tcp_response(stream: &mut TcpStream, response: &[u8]) {
        let mut framed = u16::try_from(response.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(response);
        stream.write_all(&framed).await.unwrap();
    }

    /// Wait until the peer closes a TCP upstream connection.
    async fn assert_tcp_closed(stream: &mut TcpStream) {
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(TEST_TIMEOUT, stream.read(&mut byte))
                .await
                .expect("TCP upstream connection should close")
                .unwrap(),
            0
        );
    }

    /// Build an empty NOERROR response to `query` with the given TC bit.
    fn answer_with_tc(query: &Message<Bytes>, tc: bool) -> Bytes {
        let mut answer = MessageBuilder::new_bytes()
            .start_answer(query, Rcode::NOERROR)
            .unwrap();
        answer.header_mut().set_tc(tc);
        answer.additional().into_message().into_octets()
    }

    /// Start a loopback DoQ listener for the requested number of connections.
    async fn start_server<U: Upstream + 'static>(
        upstream: Arc<U>, config: ServerConfig, connections: usize,
    ) -> (SocketAddr, JoinHandle<()>) {
        start_server_with_0rtt(upstream, config, connections, false).await
    }

    /// Start a loopback DoQ listener with the given `--disable-0rtt` setting.
    async fn start_server_with_0rtt<U: Upstream + 'static>(
        upstream: Arc<U>, config: ServerConfig, connections: usize,
        disable_0rtt: bool,
    ) -> (SocketAddr, JoinHandle<()>) {
        start_server_on(
            upstream,
            config,
            connections,
            disable_0rtt,
            "127.0.0.1:0",
        )
        .await
    }

    async fn start_server_on<U: Upstream + 'static>(
        upstream: Arc<U>, config: ServerConfig, connections: usize,
        disable_0rtt: bool, bind_address: &str,
    ) -> (SocketAddr, JoinHandle<()>) {
        let server_socket = UdpSocket::bind(bind_address).await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let settings = doq_settings(disable_0rtt);
        let event_capacity =
            event_capacity(settings.initial_max_streams_bidi).unwrap();
        let mut listeners = tokio_quiche::listen(
            [server_socket],
            ConnectionParams::new_server(
                settings,
                TlsCertificatePaths {
                    cert: "examples/cert.crt",
                    private_key: "examples/cert.key",
                    kind: CertificateKind::X509,
                },
                Hooks::default(),
            ),
            tokio_quiche::metrics::DefaultMetrics,
        )
        .unwrap();
        let mut listener = listeners.remove(0);
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            for _ in 0..connections {
                let connection = listener.next().await.unwrap().unwrap();
                let (driver, controller) =
                    DoqServerDriver::new(event_capacity).unwrap();
                connection.start(driver);
                let upstream = Arc::clone(&upstream);
                let config = config.clone();
                tasks.spawn(serve(controller, upstream, config));
            }
            while let Some(task) = tasks.join_next().await {
                task.unwrap();
            }
        });
        (server_addr, task)
    }

    /// Send every QUIC packet currently queued for the loopback server.
    async fn send_pending_packets(
        socket: &UdpSocket, conn: &mut quiche::Connection,
        server_addr: SocketAddr,
    ) {
        let mut outgoing = [0; 1500];
        loop {
            match conn.send(&mut outgoing) {
                Ok((len, _)) => {
                    socket.send_to(&outgoing[..len], server_addr).await.unwrap();
                },
                Err(quiche::Error::Done) => break,
                Err(error) => panic!("client packet send failed: {error:?}"),
            }
        }
    }

    /// Process one datagram or QUIC timeout before the shared deadline.
    async fn receive_packet(
        socket: &UdpSocket, conn: &mut quiche::Connection, deadline: Instant,
    ) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "client packet should arrive");
        let wait = conn.timeout().unwrap_or(remaining).min(remaining);
        // The buffer lives across the await. Keep its bytes out of the
        // future's inline state to avoid large caller stack frames.
        let mut incoming = vec![0; 65_535];
        match tokio::time::timeout(wait, socket.recv_from(&mut incoming)).await {
            Ok(Ok((len, from))) => {
                conn.recv(&mut incoming[..len], quiche::RecvInfo {
                    from,
                    to: socket.local_addr().unwrap(),
                })
                .unwrap();
            },
            Ok(Err(error)) => panic!("client socket receive failed: {error}"),
            Err(_) => conn.on_timeout(),
        }
    }

    /// Process Retry and return before sending the post-Retry Initial.
    /// Leave the handshake pending so callers can queue 0-RTT data.
    async fn raw_client_after_retry(
        server_addr: SocketAddr, session: Option<&[u8]>, deadline: Instant,
    ) -> (UdpSocket, quiche::Connection, quiche::doq::Connection) {
        let bind_address = if server_addr.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        };
        let socket = UdpSocket::bind(bind_address).await.unwrap();
        let local_addr = socket.local_addr().unwrap();
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        config
            .set_application_protos(&[quiche::doq::DOQ_ALPN])
            .unwrap();
        config.verify_peer(false);
        config.enable_early_data();
        config.set_initial_max_data(1_000_000);
        config.set_initial_max_stream_data_bidi_local(65_535);
        config.set_initial_max_stream_data_bidi_remote(65_535);
        config.set_initial_max_streams_bidi(10);
        let scid = quiche::ConnectionId::from_ref(&[7; quiche::MAX_CONN_ID_LEN]);
        let mut conn = quiche::connect(
            Some("localhost"),
            &scid,
            local_addr,
            server_addr,
            &mut config,
        )
        .unwrap();
        if let Some(session) = session {
            conn.set_session(session).unwrap();
        }
        let doq = quiche::doq::Connection::with_transport(&conn).unwrap();
        let mut outgoing = [0; 1500];
        let (len, _) = conn.send(&mut outgoing).unwrap();
        socket.send_to(&outgoing[..len], server_addr).await.unwrap();
        // The buffer lives across the await. Keep its bytes out of the
        // future's inline state to avoid large caller stack frames.
        let mut incoming = vec![0; 65_535];
        let (len, from) =
            tokio::time::timeout_at(deadline, socket.recv_from(&mut incoming))
                .await
                .expect("server Retry should arrive")
                .unwrap();
        let mut retry = incoming[..len].to_vec();
        assert_eq!(
            quiche::Header::from_slice(&mut retry, quiche::MAX_CONN_ID_LEN)
                .unwrap()
                .ty,
            quiche::Type::Retry
        );
        conn.recv(&mut incoming[..len], quiche::RecvInfo {
            from,
            to: local_addr,
        })
        .unwrap();
        (socket, conn, doq)
    }

    /// Complete a fresh client's handshake after Retry.
    async fn raw_established_client(
        server_addr: SocketAddr, deadline: Instant,
    ) -> (UdpSocket, quiche::Connection, quiche::doq::Connection) {
        let (socket, mut conn, doq) =
            raw_client_after_retry(server_addr, None, deadline).await;
        send_pending_packets(&socket, &mut conn, server_addr).await;
        while !conn.is_established() {
            receive_packet(&socket, &mut conn, deadline).await;
            send_pending_packets(&socket, &mut conn, server_addr).await;
        }
        (socket, conn, doq)
    }

    /// Collect DoQ events per stream until `stream_id` reaches stream FIN.
    async fn collect_until_finished(
        socket: &UdpSocket, conn: &mut quiche::Connection,
        doq: &mut quiche::doq::Connection, server_addr: SocketAddr,
        deadline: Instant,
        events: &mut HashMap<u64, Vec<quiche::doq::DoqResponse>>, stream_id: u64,
    ) {
        while !events.get(&stream_id).is_some_and(|events| {
            events.contains(&quiche::doq::DoqResponse::Finished)
        }) {
            receive_packet(socket, conn, deadline).await;
            loop {
                match doq.poll(conn) {
                    Ok((id, quiche::doq::Event::Data)) => {
                        // Read the stream to `Done` or a terminal item.
                        loop {
                            match doq.recv_response(conn, id) {
                                Ok(item) => {
                                    let terminal = matches!(
                                        item,
                                        quiche::doq::DoqResponse::Finished |
                                            quiche::doq::DoqResponse::Reset(_)
                                    );
                                    events.entry(id).or_default().push(item);

                                    if terminal {
                                        break;
                                    }
                                },
                                Err(quiche::doq::Error::Done) => break,
                                Err(error) => {
                                    panic!("unexpected DoQ error: {error:?}")
                                },
                            }
                        }
                    },
                    Ok((_, event)) => panic!("unexpected DoQ event: {event:?}"),
                    Err(quiche::doq::Error::Done) => break,
                    Err(error) => panic!("unexpected DoQ error: {error:?}"),
                }
            }
            // Flush tracked streams when QUIC makes room for query bytes.
            for id in conn.writable().collect::<Vec<_>>() {
                doq.flush_query(conn, id).unwrap();
            }
            send_pending_packets(socket, conn, server_addr).await;
        }
    }

    /// Collect DoQ events through stream FIN and close the client.
    async fn collect_response(
        socket: &UdpSocket, conn: &mut quiche::Connection,
        doq: &mut quiche::doq::Connection, server_addr: SocketAddr,
        deadline: Instant, stream_id: u64,
    ) -> Vec<quiche::doq::DoqResponse> {
        let mut events = HashMap::new();
        collect_until_finished(
            socket,
            conn,
            doq,
            server_addr,
            deadline,
            &mut events,
            stream_id,
        )
        .await;
        conn.close(false, 0, b"test complete").unwrap();
        send_pending_packets(socket, conn, server_addr).await;
        let events_stream_ids = events.keys().copied().collect::<Vec<_>>();
        assert_eq!(events_stream_ids, [stream_id]);
        events.remove(&stream_id).unwrap()
    }

    /// Send a query after a fresh handshake and wait for the server to close
    /// the connection.
    async fn send_raw_query_until_closed(
        server_addr: SocketAddr, query: &[u8],
    ) -> quiche::ConnectionError {
        let deadline = Instant::now() + TEST_TIMEOUT;
        let (socket, mut conn, mut doq) =
            raw_established_client(server_addr, deadline).await;
        doq.send_query(&mut conn, query).unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;
        while conn.peer_error().is_none() {
            receive_packet(&socket, &mut conn, deadline).await;
            send_pending_packets(&socket, &mut conn, server_addr).await;
        }
        conn.peer_error().unwrap().clone()
    }

    /// Send a query after a fresh handshake and collect its DoQ events.
    async fn send_raw_query(
        server_addr: SocketAddr, query: &Bytes,
    ) -> Vec<quiche::doq::DoqResponse> {
        let deadline = Instant::now() + TEST_TIMEOUT;
        let (socket, mut conn, mut doq) =
            raw_established_client(server_addr, deadline).await;
        let stream_id = doq.send_query(&mut conn, query).unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;
        collect_response(
            &socket,
            &mut conn,
            &mut doq,
            server_addr,
            deadline,
            stream_id,
        )
        .await
    }

    /// Collect a session ticket without creating upstream DNS work.
    async fn acquire_session(server_addr: SocketAddr) -> Vec<u8> {
        let deadline = Instant::now() + TEST_TIMEOUT;
        let (socket, mut conn, _doq) =
            raw_established_client(server_addr, deadline).await;
        while conn.session().is_none() {
            receive_packet(&socket, &mut conn, deadline).await;
            send_pending_packets(&socket, &mut conn, server_addr).await;
        }
        let session = conn.session().unwrap().to_vec();
        conn.close(false, 0, b"test complete").unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;
        session
    }

    /// Check DNS response fields and EDE against the expected values.
    fn assert_dns_response(
        event: quiche::doq::DoqResponse, query: &Bytes, rcode: Rcode,
        ede: Option<ExtendedErrorCode>,
    ) {
        let quiche::doq::DoqResponse::Message(data) = event else {
            panic!("expected DoQ response, got {event:?}");
        };
        let response = Message::from_octets(Bytes::from(data)).unwrap();
        let query = Message::from_octets(query.clone()).unwrap();
        assert_eq!(response.header().id(), 0);
        assert!(response.header().qr());
        assert_eq!(response.header().rcode(), rcode);
        assert!(response.is_answer(&query));
        if query.opt().is_none() {
            assert!(response.opt().is_none());
        }
        let actual_ede = response
            .opt()
            .and_then(|opt| opt.opt().extended_error())
            .map(|error| error.code());
        assert_eq!(actual_ede, ede);
    }

    /// Send a resumed query after Retry and collect its events.
    ///
    /// Queue the query before the handshake completes. With `early_data`, the
    /// client must send it in 0-RTT. Without it, the client must lack 0-RTT
    /// keys and sends the query once the handshake completes.
    ///
    /// Returns the events and the client's BoringSSL early data reason.
    async fn send_raw_resumed_query(
        server_addr: SocketAddr, session: &[u8], query: &Bytes, early_data: bool,
    ) -> (Vec<quiche::doq::DoqResponse>, u32) {
        let deadline = Instant::now() + TEST_TIMEOUT;
        let (socket, mut conn, mut doq) =
            raw_client_after_retry(server_addr, Some(session), deadline).await;
        let mut outgoing = [0; 1500];
        // Hold the post-Retry Initial until the query is queued.
        let (len, _) = conn.send(&mut outgoing).unwrap();
        let resumed_initial = outgoing[..len].to_vec();
        assert_eq!(conn.is_in_early_data(), early_data);
        assert!(!conn.is_established());
        let stream_id = doq.send_query(&mut conn, query).unwrap();
        assert_eq!(stream_id, 0);
        socket.send_to(&resumed_initial, server_addr).await.unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;
        let events = collect_response(
            &socket,
            &mut conn,
            &mut doq,
            server_addr,
            deadline,
            stream_id,
        )
        .await;
        (events, conn.early_data_reason())
    }

    #[tokio::test]
    async fn network_failure_sends_terminal_servfail_with_conditional_ede() {
        for edns in [false, true] {
            let upstream = Arc::new(NetworkUpstream::default());
            let (server_addr, server_task) =
                start_server(Arc::clone(&upstream), ServerConfig::default(), 1)
                    .await;
            let query = test_query(Rtype::A, Opcode::QUERY, edns);
            let mut events = send_raw_query(server_addr, &query).await;
            assert_eq!(events.len(), 2);
            assert_dns_response(
                events.remove(0),
                &query,
                Rcode::SERVFAIL,
                edns.then_some(ExtendedErrorCode::NETWORK_ERROR),
            );
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);

            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after client closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn udp_socket_failure_sends_terminal_servfail_with_conditional_ede() {
        for edns in [false, true] {
            let upstream =
                Arc::new(UdpUpstream::new("127.0.0.1:0".parse().unwrap()));
            let (server_addr, server_task) =
                start_server(upstream, ServerConfig::default(), 1).await;
            let query = test_query(Rtype::A, Opcode::QUERY, edns);
            let mut events = send_raw_query(server_addr, &query).await;
            assert_eq!(events.len(), 2);
            assert_dns_response(
                events.remove(0),
                &query,
                Rcode::SERVFAIL,
                edns.then_some(ExtendedErrorCode::NETWORK_ERROR),
            );
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after client closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn udp_timeout_sends_terminal_servfail_with_conditional_ede() {
        for edns in [false, true] {
            let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream =
                Arc::new(UdpUpstream::new(upstream_socket.local_addr().unwrap()));
            let config = ServerConfig {
                transaction_timeout: Duration::from_millis(100),
                ..ServerConfig::default()
            };
            let (server_addr, server_task) =
                start_server(upstream, config, 1).await;
            let query = test_query(Rtype::A, Opcode::QUERY, edns);
            let mut events = send_raw_query(server_addr, &query).await;
            assert_eq!(events.len(), 2);
            assert_dns_response(
                events.remove(0),
                &query,
                Rcode::SERVFAIL,
                edns.then_some(ExtendedErrorCode::NETWORK_ERROR),
            );
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            let mut buffer = [0; 1400];
            let (len, _) = tokio::time::timeout(
                TEST_TIMEOUT,
                upstream_socket.recv_from(&mut buffer),
            )
            .await
            .expect("UDP upstream should receive the query")
            .unwrap();
            let upstream_query = Message::from_octets(&buffer[..len]).unwrap();
            assert!(!upstream_query.header().qr());
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after client closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn malformed_udp_response_sends_servfail_without_ede() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream =
            Arc::new(UdpUpstream::new(upstream_socket.local_addr().unwrap()));
        let (server_addr, server_task) =
            start_server(upstream, ServerConfig::default(), 1).await;
        let response_task = tokio::spawn(async move {
            let mut buffer = [0; 1400];
            let (_, peer) = upstream_socket.recv_from(&mut buffer).await.unwrap();
            upstream_socket.send_to(b"invalid", peer).await.unwrap();
        });

        let query = test_query(Rtype::A, Opcode::QUERY, true);
        let mut events = send_raw_query(server_addr, &query).await;
        assert_eq!(events.len(), 2);
        assert_dns_response(events.remove(0), &query, Rcode::SERVFAIL, None);
        assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
        tokio::time::timeout(TEST_TIMEOUT, response_task)
            .await
            .expect("UDP upstream should send its invalid response")
            .unwrap();
        tokio::time::timeout(TEST_TIMEOUT, server_task)
            .await
            .expect("server should stop after client closes")
            .unwrap();
    }

    #[tokio::test]
    async fn mismatched_udp_response_sends_servfail_without_ede() {
        enum Mismatch {
            WrongQuestion,
            WrongId,
        }

        for mismatch in [Mismatch::WrongQuestion, Mismatch::WrongId] {
            let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream =
                Arc::new(UdpUpstream::new(upstream_socket.local_addr().unwrap()));
            let (server_addr, server_task) =
                start_server(upstream, ServerConfig::default(), 1).await;
            let response_task = tokio::spawn(async move {
                let mut buffer = [0; 1400];
                let (len, peer) = tokio::time::timeout(
                    TEST_TIMEOUT,
                    upstream_socket.recv_from(&mut buffer),
                )
                .await
                .expect("UDP upstream should receive the query")
                .unwrap();
                let upstream_query =
                    Message::from_octets(Bytes::copy_from_slice(&buffer[..len]))
                        .unwrap();
                let response = match mismatch {
                    Mismatch::WrongQuestion => {
                        let wrong_question = Message::from_octets(query(
                            upstream_query.header().id(),
                            Rtype::AAAA,
                        ))
                        .unwrap();
                        MessageBuilder::new_bytes()
                            .start_answer(&wrong_question, Rcode::NOERROR)
                            .unwrap()
                            .additional()
                            .into_message()
                            .into_octets()
                    },
                    Mismatch::WrongId => {
                        let mut answer = MessageBuilder::new_bytes()
                            .start_answer(&upstream_query, Rcode::NOERROR)
                            .unwrap();
                        answer
                            .header_mut()
                            .set_id(upstream_query.header().id().wrapping_add(1));
                        answer.additional().into_message().into_octets()
                    },
                };
                tokio::time::timeout(
                    TEST_TIMEOUT,
                    upstream_socket.send_to(&response, peer),
                )
                .await
                .expect("UDP upstream should send the response")
                .unwrap();
            });

            let query = test_query(Rtype::A, Opcode::QUERY, true);
            let mut events = send_raw_query(server_addr, &query).await;
            assert_eq!(events.len(), 2);
            assert_dns_response(events.remove(0), &query, Rcode::SERVFAIL, None);
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            tokio::time::timeout(TEST_TIMEOUT, response_task)
                .await
                .expect("UDP response task should finish")
                .unwrap();
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after client closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn closing_client_cancels_udp_transaction_and_releases_capacity() {
        let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream =
            Arc::new(UdpUpstream::new(upstream_socket.local_addr().unwrap()));
        let config = ServerConfig {
            concurrent_transactions: Arc::new(Semaphore::new(1)),
            ..ServerConfig::default()
        };
        let concurrent_transactions = Arc::clone(&config.concurrent_transactions);
        let (server_addr, server_task) = start_server(upstream, config, 1).await;
        let deadline = Instant::now() + TEST_TIMEOUT;
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_socket.connect(server_addr).await.unwrap();
        let (client, control) = QueryClient::new();
        let mut client_settings = doq_settings(true);
        client_settings.verify_peer = false;
        let _connection = tokio::time::timeout_at(
            deadline,
            connect_with_config(
                Socket::try_from(client_socket).unwrap(),
                Some("localhost"),
                &ConnectionParams::new_client(
                    client_settings,
                    None,
                    Hooks::default(),
                ),
                client,
            ),
        )
        .await
        .expect("client connection should complete")
        .unwrap();
        let mut buffer = [0; 1400];
        tokio::time::timeout_at(deadline, upstream_socket.recv_from(&mut buffer))
            .await
            .expect("UDP upstream should receive the query")
            .unwrap();
        control.close();

        let permit =
            tokio::time::timeout(TEST_TIMEOUT, concurrent_transactions.acquire())
                .await
                .expect("client close should release the transaction permit")
                .unwrap();
        drop(permit);
        tokio::time::timeout(TEST_TIMEOUT, server_task)
            .await
            .expect("server should stop after client closes")
            .unwrap();
    }

    #[tokio::test]
    async fn udp_response_without_tc_does_not_open_tcp() {
        // Cover a small response and one that fills the UDP receive buffer.
        for fill_buffer in [false, true] {
            let (udp_socket, listener) = bind_udp_and_tcp().await;
            let upstream =
                Arc::new(UdpUpstream::new(udp_socket.local_addr().unwrap()));
            let (server_addr, server_task) =
                start_server(upstream, ServerConfig::default(), 1).await;
            let peer = tokio::spawn(async move {
                let (udp_query, client) = recv_udp_query(&udp_socket).await;
                let response = if fill_buffer {
                    let base = large_udp_response(&udp_query, 0);
                    large_udp_response(
                        &udp_query,
                        u16::try_from(1400 - base.len()).unwrap(),
                    )
                } else {
                    answer_with_tc(&udp_query, false)
                };
                udp_socket.send_to(&response, client).await.unwrap();
                response
            });

            let query = padded_edns_query();
            let mut events = send_raw_query(server_addr, &query).await;
            let upstream_response = tokio::time::timeout(TEST_TIMEOUT, peer)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(upstream_response.len() == 1400, fill_buffer);
            assert_eq!(events.len(), 2);
            let quiche::doq::DoqResponse::Message(data) = events.remove(0) else {
                panic!("expected DoQ response");
            };
            // The DoQ response is the UDP response with DNS ID zero.
            let mut expected = upstream_response.to_vec();
            expected[..2].copy_from_slice(&[0, 0]);
            assert_eq!(&data[..], &expected[..]);
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_no_tcp_connection(&listener);
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn valid_truncated_udp_response_is_retried_once_over_tcp() {
        // Cover clients with and without EDNS and a truncated TCP response.
        for (edns, tcp_tc) in [(false, false), (true, false), (true, true)] {
            let (udp_socket, listener) = bind_udp_and_tcp().await;
            let upstream =
                Arc::new(UdpUpstream::new(udp_socket.local_addr().unwrap()));
            let (server_addr, server_task) =
                start_server(upstream, ServerConfig::default(), 1).await;
            let query = if edns {
                padded_edns_query()
            } else {
                test_query(Rtype::A, Opcode::QUERY, false)
            };
            let expected_query = query.clone();
            let peer = tokio::spawn(async move {
                let (udp_query, client) = recv_udp_query(&udp_socket).await;
                udp_socket
                    .send_to(&answer_with_tc(&udp_query, true), client)
                    .await
                    .unwrap();

                let listener = TcpListener::from_std(listener).unwrap();
                let mut stream = accept_tcp(&listener).await;
                let tcp_query = read_tcp_query(&mut stream).await;
                // The TCP query is the client query with only a new ID.
                let mut expected = expected_query.to_vec();
                expected[..2].copy_from_slice(&tcp_query.as_slice()[..2]);
                assert_eq!(tcp_query.as_slice(), &expected[..]);

                // Answer with more bytes than the UDP receive buffer holds.
                let mut response = Message::from_octets(
                    large_udp_response(&tcp_query, 3000).to_vec(),
                )
                .unwrap();
                response.header_mut().set_tc(tcp_tc);
                let response = response.into_octets();
                assert!(response.len() > 1400);
                write_tcp_response(&mut stream, &response).await;
                (response, listener.into_std().unwrap())
            });

            let mut events = send_raw_query(server_addr, &query).await;
            let (upstream_response, listener) =
                tokio::time::timeout(TEST_TIMEOUT, peer)
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(events.len(), 2);
            let quiche::doq::DoqResponse::Message(data) = events.remove(0) else {
                panic!("expected DoQ response");
            };
            let response = Message::from_octets(Bytes::from(data)).unwrap();
            assert_eq!(response.header().id(), 0);
            assert_eq!(response.header().rcode(), Rcode::NOERROR);
            assert_eq!(response.header().tc(), tcp_tc);
            assert!(response.is_answer(&Message::from_octets(query).unwrap()));
            if edns {
                let mut expected = upstream_response;
                expected[..2].copy_from_slice(&[0, 0]);
                assert_eq!(response.as_slice(), &expected[..]);
            } else {
                assert!(response.opt().is_none());
                assert_eq!(response.header_counts().ancount(), 1);
            }
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            // The peer task accepted the first TCP connection with
            // `accept_tcp` and answered the retried query on it. Check that no
            // second TCP connection waits on the listener.
            assert_no_tcp_connection(&listener);
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn invalid_or_failed_udp_response_does_not_open_tcp() {
        #[derive(Clone, Copy)]
        enum Failure {
            WrongId,
            WrongQuestion,
            MissingAnswer,
            Timeout,
        }

        // Each invalid response sets TC. The timeout case sends no response.
        for failure in [
            Failure::WrongId,
            Failure::WrongQuestion,
            Failure::MissingAnswer,
            Failure::Timeout,
        ] {
            let (udp_socket, listener) = bind_udp_and_tcp().await;
            let upstream =
                Arc::new(UdpUpstream::new(udp_socket.local_addr().unwrap()));
            let config = if matches!(failure, Failure::Timeout) {
                ServerConfig {
                    transaction_timeout: Duration::from_millis(100),
                    ..ServerConfig::default()
                }
            } else {
                ServerConfig::default()
            };
            let (server_addr, server_task) =
                start_server(upstream, config, 1).await;
            let peer = tokio::spawn(async move {
                let (udp_query, client) = recv_udp_query(&udp_socket).await;
                let response = match failure {
                    Failure::WrongId => {
                        let mut answer = MessageBuilder::new_bytes()
                            .start_answer(&udp_query, Rcode::NOERROR)
                            .unwrap();
                        answer
                            .header_mut()
                            .set_id(udp_query.header().id().wrapping_add(1));
                        answer.header_mut().set_tc(true);
                        answer.additional().into_message().into_octets()
                    },
                    Failure::WrongQuestion => {
                        let other = Message::from_octets(query(
                            udp_query.header().id(),
                            Rtype::AAAA,
                        ))
                        .unwrap();
                        answer_with_tc(&other, true)
                    },
                    Failure::MissingAnswer => {
                        let mut response =
                            answer_with_tc(&udp_query, true).to_vec();
                        // Declare an answer record without its bytes.
                        response[6..8].copy_from_slice(&1u16.to_be_bytes());
                        Bytes::from(response)
                    },
                    // Keep the socket open without a response.
                    Failure::Timeout => return udp_socket,
                };
                udp_socket.send_to(&response, client).await.unwrap();
                udp_socket
            });

            let query = test_query(Rtype::A, Opcode::QUERY, true);
            let mut events = send_raw_query(server_addr, &query).await;
            let _udp_socket = tokio::time::timeout(TEST_TIMEOUT, peer)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(events.len(), 2);
            assert_dns_response(
                events.remove(0),
                &query,
                Rcode::SERVFAIL,
                matches!(failure, Failure::Timeout)
                    .then_some(ExtendedErrorCode::NETWORK_ERROR),
            );
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_no_tcp_connection(&listener);
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn failed_tcp_retry_sends_terminal_servfail() {
        #[derive(Clone, Copy)]
        enum Failure {
            Mismatched,
            Eof,
            Deadline,
        }

        const TRANSACTION_TIMEOUT: Duration = Duration::from_millis(600);
        const UDP_DELAY: Duration = Duration::from_millis(300);

        for failure in [Failure::Mismatched, Failure::Eof, Failure::Deadline] {
            let (udp_socket, listener) = bind_udp_and_tcp().await;
            let upstream =
                Arc::new(UdpUpstream::new(udp_socket.local_addr().unwrap()));
            let config = if matches!(failure, Failure::Deadline) {
                ServerConfig {
                    transaction_timeout: TRANSACTION_TIMEOUT,
                    ..ServerConfig::default()
                }
            } else {
                ServerConfig::default()
            };
            let (server_addr, server_task) =
                start_server(upstream, config, 1).await;
            let peer = tokio::spawn(async move {
                let (udp_query, client) = recv_udp_query(&udp_socket).await;
                if matches!(failure, Failure::Deadline) {
                    // Use part of the deadline before the TCP retry starts.
                    tokio::time::sleep(UDP_DELAY).await;
                }
                udp_socket
                    .send_to(&answer_with_tc(&udp_query, true), client)
                    .await
                    .unwrap();

                let listener = TcpListener::from_std(listener).unwrap();
                let mut stream = accept_tcp(&listener).await;
                let accepted_at = Instant::now();
                let tcp_query = read_tcp_query(&mut stream).await;
                match failure {
                    Failure::Mismatched => {
                        let mut response =
                            answer_with_tc(&tcp_query, false).to_vec();
                        // Change the DNS ID so the reply cannot match.
                        response[0] ^= 1;
                        write_tcp_response(&mut stream, &response).await;
                    },
                    Failure::Eof => drop(stream),
                    Failure::Deadline => {
                        // A restarted timeout would keep the retry open for
                        // the full transaction timeout.
                        assert_tcp_closed(&mut stream).await;
                        assert!(
                            accepted_at.elapsed() <
                                TRANSACTION_TIMEOUT - UDP_DELAY / 2
                        );
                    },
                }
                listener.into_std().unwrap()
            });

            let query = test_query(Rtype::A, Opcode::QUERY, true);
            let mut events = send_raw_query(server_addr, &query).await;
            let listener = tokio::time::timeout(TEST_TIMEOUT, peer)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(events.len(), 2);
            assert_dns_response(
                events.remove(0),
                &query,
                Rcode::SERVFAIL,
                (!matches!(failure, Failure::Mismatched))
                    .then_some(ExtendedErrorCode::NETWORK_ERROR),
            );
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_no_tcp_connection(&listener);
            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    /// Check that a client close during a TCP retry cancels the retry and
    /// releases the transaction permit.
    ///
    /// The UDP peer answers with TC=1, so the server retries over TCP. The TCP
    /// peer reads the retried query but never answers it. The client then
    /// closes the connection while the retry is in flight.
    #[tokio::test]
    async fn closing_client_cancels_tcp_retry_and_releases_capacity() {
        let (udp_socket, listener) = bind_udp_and_tcp().await;
        let upstream =
            Arc::new(UdpUpstream::new(udp_socket.local_addr().unwrap()));
        // Allow one transaction. A permit that the request does not release
        // blocks the `acquire` at the end of the test.
        let config = ServerConfig {
            concurrent_transactions: Arc::new(Semaphore::new(1)),
            ..ServerConfig::default()
        };
        let concurrent_transactions = Arc::clone(&config.concurrent_transactions);
        let (server_addr, server_task) = start_server(upstream, config, 1).await;
        let (retry_tx, retry_rx) = oneshot::channel();
        // Answer the UDP query with TC=1. Accept the TCP retry and read its
        // query, but do not answer it.
        let peer = tokio::spawn(async move {
            let (udp_query, client) = recv_udp_query(&udp_socket).await;
            udp_socket
                .send_to(&answer_with_tc(&udp_query, true), client)
                .await
                .unwrap();
            let listener = TcpListener::from_std(listener).unwrap();
            let mut stream = accept_tcp(&listener).await;
            read_tcp_query(&mut stream).await;
            // Tell the test that the TCP retry is in flight.
            retry_tx.send(()).unwrap();
            // Cancellation closes the TCP retry connection.
            assert_tcp_closed(&mut stream).await;
        });

        // `QueryClient` sends one query when the connection is established.
        let deadline = Instant::now() + TEST_TIMEOUT;
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_socket.connect(server_addr).await.unwrap();
        let (client, control) = QueryClient::new();
        let mut client_settings = doq_settings(true);
        client_settings.verify_peer = false;
        let _connection = tokio::time::timeout_at(
            deadline,
            connect_with_config(
                Socket::try_from(client_socket).unwrap(),
                Some("localhost"),
                &ConnectionParams::new_client(
                    client_settings,
                    None,
                    Hooks::default(),
                ),
                client,
            ),
        )
        .await
        .expect("client connection should complete")
        .unwrap();
        // Close the client only after the TCP retry starts.
        tokio::time::timeout_at(deadline, retry_rx)
            .await
            .expect("truncated UDP response should start the TCP retry")
            .unwrap();
        control.close();

        tokio::time::timeout(TEST_TIMEOUT, peer)
            .await
            .unwrap()
            .unwrap();
        // The only permit is free only if the cancelled request released it.
        let permit =
            tokio::time::timeout(TEST_TIMEOUT, concurrent_transactions.acquire())
                .await
                .expect("client close should release the transaction permit")
                .unwrap();
        drop(permit);
        tokio::time::timeout(TEST_TIMEOUT, server_task)
            .await
            .expect("server should stop after client closes")
            .unwrap();
    }

    #[tokio::test]
    async fn deadline_sends_terminal_servfail_with_conditional_ede() {
        for edns in [false, true] {
            let upstream = Arc::new(PendingUpstream::default());
            let (server_addr, server_task) = start_server(
                Arc::clone(&upstream),
                ServerConfig {
                    transaction_timeout: Duration::from_millis(100),
                    ..ServerConfig::default()
                },
                1,
            )
            .await;
            let query = test_query(Rtype::A, Opcode::QUERY, edns);
            let mut events = send_raw_query(server_addr, &query).await;
            assert_eq!(events.len(), 2);
            assert_dns_response(
                events.remove(0),
                &query,
                Rcode::SERVFAIL,
                edns.then_some(ExtendedErrorCode::NETWORK_ERROR),
            );
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);

            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after client closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn invalid_upstream_responses_send_servfail_without_ede() {
        for mismatched in [false, true] {
            let (server_addr, server_task) = start_server(
                Arc::new(InvalidUpstream { mismatched }),
                ServerConfig::default(),
                1,
            )
            .await;
            let query = test_query(Rtype::A, Opcode::QUERY, true);
            let mut events = send_raw_query(server_addr, &query).await;
            assert_eq!(events.len(), 2);
            assert_dns_response(events.remove(0), &query, Rcode::SERVFAIL, None);
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);

            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after client closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn upstream_opt_follows_client_edns_support() {
        // Each case lists: client sends OPT, upstream full RCODE, and the
        // expected full RCODE in the DoQ response.
        let cases = [
            (false, OptRcode::NOERROR, OptRcode::NOERROR),
            (false, OptRcode::BADVERS, OptRcode::SERVFAIL),
            (true, OptRcode::NOERROR, OptRcode::NOERROR),
            (true, OptRcode::BADVERS, OptRcode::BADVERS),
        ];
        for (edns, upstream_rcode, expected_rcode) in cases {
            let (server_addr, server_task) = start_server(
                Arc::new(OptRcodeUpstream {
                    rcode: upstream_rcode,
                }),
                ServerConfig::default(),
                1,
            )
            .await;
            let query = test_query(Rtype::A, Opcode::QUERY, edns);
            let mut events = send_raw_query(server_addr, &query).await;
            assert_eq!(events.len(), 2);
            let quiche::doq::DoqResponse::Message(data) = events.remove(0) else {
                panic!("expected DoQ response");
            };
            let response = Message::from_octets(Bytes::from(data)).unwrap();
            let query = Message::from_octets(query).unwrap();
            assert_eq!(response.header().id(), 0);
            assert!(response.is_answer(&query));
            assert_eq!(response.opt_rcode(), expected_rcode);
            assert_eq!(response.opt().is_some(), edns);
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);

            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after client closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn zone_transfer_is_answered_with_notimp_without_upstream_work() {
        for qtype in [Rtype::AXFR, Rtype::IXFR] {
            for edns in [false, true] {
                let upstream = Arc::new(NetworkUpstream::default());
                let (server_addr, server_task) = start_server(
                    Arc::clone(&upstream),
                    ServerConfig::default(),
                    1,
                )
                .await;
                let query = test_query(qtype, Opcode::QUERY, edns);
                let mut events = send_raw_query(server_addr, &query).await;
                assert_eq!(events.len(), 2);
                assert_dns_response(
                    events.remove(0),
                    &query,
                    Rcode::NOTIMP,
                    None,
                );
                assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
                assert_eq!(upstream.calls.load(Ordering::Relaxed), 0);

                tokio::time::timeout(TEST_TIMEOUT, server_task)
                    .await
                    .expect("server should stop after client closes")
                    .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn non_replayable_zero_rtt_query_is_refused_without_upstream_work() {
        for edns in [false, true] {
            let upstream = Arc::new(NetworkUpstream::default());
            let (server_addr, server_task) =
                start_server(Arc::clone(&upstream), ServerConfig::default(), 2)
                    .await;

            let session = acquire_session(server_addr).await;

            let query = test_query(Rtype::A, Opcode::UPDATE, edns);
            let (mut events, early_data_reason) =
                send_raw_resumed_query(server_addr, &session, &query, true).await;
            assert_eq!(early_data_reason, EARLY_DATA_ACCEPTED);
            assert_eq!(events.len(), 2);
            assert_dns_response(
                events.remove(0),
                &query,
                Rcode::REFUSED,
                edns.then_some(ExtendedErrorCode::from_int(26)),
            );
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_eq!(upstream.calls.load(Ordering::Relaxed), 0);

            // End the listener after checking the ticket and resumed response.
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[tokio::test]
    async fn replayable_zero_rtt_query_is_forwarded() {
        for edns in [false, true] {
            let upstream = Arc::new(AnswerUpstream::default());
            let (server_addr, server_task) =
                start_server(Arc::clone(&upstream), ServerConfig::default(), 2)
                    .await;

            let session = acquire_session(server_addr).await;

            let query = test_query(Rtype::A, Opcode::QUERY, edns);
            let (mut events, early_data_reason) =
                send_raw_resumed_query(server_addr, &session, &query, true).await;
            assert_eq!(early_data_reason, EARLY_DATA_ACCEPTED);
            assert_eq!(events.len(), 2);
            assert_dns_response(events.remove(0), &query, Rcode::NOERROR, None);
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);

            // End the listener after checking the ticket and resumed response.
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[tokio::test]
    async fn disabled_zero_rtt_forwards_resumed_non_replayable_query() {
        for edns in [false, true] {
            let upstream = Arc::new(AnswerUpstream::default());
            let (server_addr, server_task) = start_server_with_0rtt(
                Arc::clone(&upstream),
                ServerConfig::default(),
                2,
                true,
            )
            .await;

            let session = acquire_session(server_addr).await;

            // The session ticket does not allow 0-RTT, so the client sends the
            // query in 1-RTT and the server forwards it instead of refusing it.
            let query = test_query(Rtype::A, Opcode::UPDATE, edns);
            let (mut events, early_data_reason) =
                send_raw_resumed_query(server_addr, &session, &query, false)
                    .await;
            assert_eq!(early_data_reason, EARLY_DATA_UNSUPPORTED_FOR_SESSION);
            assert_eq!(events.len(), 2);
            assert_dns_response(events.remove(0), &query, Rcode::NOERROR, None);
            assert_eq!(events.remove(0), quiche::doq::DoqResponse::Finished);
            assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);

            // End the listener after checking the ticket and resumed response.
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[tokio::test]
    async fn invalid_query_closes_connection_without_upstream_work() {
        let mut malformed_qname = query(0, Rtype::A).to_vec();
        // Byte 12 is the first QNAME label length. A length of 64 exceeds
        // DNS's 63-octet label limit, making the QNAME malformed.
        malformed_qname[12] = 64;
        let mut response_form = query(0, Rtype::A).to_vec();
        // Set the QR flag in the header's third byte to make this a response.
        response_form[2] |= 0x80;
        let cases = [
            vec![0; 11],
            malformed_qname,
            response_form,
            query(1, Rtype::A).to_vec(),
        ];
        for invalid in cases {
            let upstream = Arc::new(NetworkUpstream::default());
            let (server_addr, server_task) =
                start_server(Arc::clone(&upstream), ServerConfig::default(), 1)
                    .await;
            let error = send_raw_query_until_closed(server_addr, &invalid).await;
            assert!(error.is_app);
            assert_eq!(error.error_code, DoqError::ProtocolError.to_wire());
            assert_eq!(upstream.calls.load(Ordering::Relaxed), 0);

            tokio::time::timeout(TEST_TIMEOUT, server_task)
                .await
                .expect("server should stop after closing the connection")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn concurrent_queries_are_answered_out_of_order() {
        let upstream = Arc::new(AnswerUpstream {
            hold: Some(Rtype::A),
            ..Default::default()
        });
        let (server_addr, server_task) =
            start_server(Arc::clone(&upstream), ServerConfig::default(), 1).await;
        let deadline = Instant::now() + TEST_TIMEOUT;
        let (socket, mut conn, mut doq) =
            raw_established_client(server_addr, deadline).await;
        let held_query = test_query(Rtype::A, Opcode::QUERY, false);
        let other_query = test_query(Rtype::AAAA, Opcode::QUERY, false);
        let held_id = doq.send_query(&mut conn, &held_query).unwrap();
        let other_id = doq.send_query(&mut conn, &other_query).unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;

        // Collect the second answer while the upstream holds the first one.
        let mut events = HashMap::new();
        collect_until_finished(
            &socket,
            &mut conn,
            &mut doq,
            server_addr,
            deadline,
            &mut events,
            other_id,
        )
        .await;
        tokio::time::timeout_at(deadline, upstream.held_started.notified())
            .await
            .expect("held upstream query should start");
        assert!(!events.contains_key(&held_id));
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);

        upstream.release.notify_one();
        collect_until_finished(
            &socket,
            &mut conn,
            &mut doq,
            server_addr,
            deadline,
            &mut events,
            held_id,
        )
        .await;
        conn.close(false, 0, b"test complete").unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;

        assert_eq!(events.len(), 2);
        for (id, query) in [(held_id, &held_query), (other_id, &other_query)] {
            let mut stream_events = events.remove(&id).unwrap();
            assert_eq!(stream_events.len(), 2);
            assert_dns_response(
                stream_events.remove(0),
                query,
                Rcode::NOERROR,
                None,
            );
            assert_eq!(
                stream_events.remove(0),
                quiche::doq::DoqResponse::Finished
            );
        }

        tokio::time::timeout(TEST_TIMEOUT, server_task)
            .await
            .expect("server should stop after client closes")
            .unwrap();
    }

    #[tokio::test]
    async fn active_transaction_limit_is_shared_across_connections() {
        let upstream = Arc::new(AnswerUpstream {
            hold: Some(Rtype::A),
            ..Default::default()
        });
        let config = ServerConfig {
            concurrent_transactions: Arc::new(Semaphore::new(1)),
            ..ServerConfig::default()
        };
        let concurrent_transactions = Arc::clone(&config.concurrent_transactions);
        let (server_addr, server_task) =
            start_server(Arc::clone(&upstream), config, 3).await;
        let deadline = Instant::now() + TEST_TIMEOUT;
        let (socket, mut conn, mut doq) =
            raw_established_client(server_addr, deadline).await;
        let held_query = test_query(Rtype::A, Opcode::QUERY, true);
        let held_id = doq.send_query(&mut conn, &held_query).unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;
        tokio::time::timeout_at(deadline, upstream.held_started.notified())
            .await
            .expect("first upstream query should start");

        let other_query = test_query(Rtype::AAAA, Opcode::QUERY, true);
        let mut overloaded = send_raw_query(server_addr, &other_query).await;
        assert_eq!(overloaded.len(), 2);
        assert_dns_response(
            overloaded.remove(0),
            &other_query,
            Rcode::SERVFAIL,
            Some(ExtendedErrorCode::NOT_READY),
        );
        assert_eq!(overloaded.remove(0), quiche::doq::DoqResponse::Finished);

        let non_edns_query = test_query(Rtype::AAAA, Opcode::QUERY, false);
        let non_edns_id = doq.send_query(&mut conn, &non_edns_query).unwrap();
        send_pending_packets(&socket, &mut conn, server_addr).await;
        let mut events = HashMap::new();
        collect_until_finished(
            &socket,
            &mut conn,
            &mut doq,
            server_addr,
            deadline,
            &mut events,
            non_edns_id,
        )
        .await;
        assert_eq!(events.len(), 1);
        let mut overloaded = events.remove(&non_edns_id).unwrap();
        assert_eq!(overloaded.len(), 2);
        assert_dns_response(
            overloaded.remove(0),
            &non_edns_query,
            Rcode::SERVFAIL,
            None,
        );
        assert_eq!(overloaded.remove(0), quiche::doq::DoqResponse::Finished);
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);

        upstream.release.notify_one();
        let mut held = collect_response(
            &socket,
            &mut conn,
            &mut doq,
            server_addr,
            deadline,
            held_id,
        )
        .await;
        assert_dns_response(held.remove(0), &held_query, Rcode::NOERROR, None);
        assert_eq!(held.remove(0), quiche::doq::DoqResponse::Finished);
        let permit =
            tokio::time::timeout(TEST_TIMEOUT, concurrent_transactions.acquire())
                .await
                .expect("completed transaction should release its permit")
                .unwrap();
        drop(permit);

        let mut accepted = send_raw_query(server_addr, &other_query).await;
        assert_eq!(accepted.len(), 2);
        assert_dns_response(
            accepted.remove(0),
            &other_query,
            Rcode::NOERROR,
            None,
        );
        assert_eq!(accepted.remove(0), quiche::doq::DoqResponse::Finished);
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);
        tokio::time::timeout(TEST_TIMEOUT, server_task)
            .await
            .expect("server should stop after clients close")
            .unwrap();
    }

    #[tokio::test]
    async fn cancels_pending_upstream_when_client_closes_connection() {
        const TEST_TIMEOUT: Duration = Duration::from_secs(5);

        let upstream = Arc::new(PendingUpstream::default());

        // Use loopback UDP because the public server listener only accepts
        // UDP-backed `QuicListener`s.
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let settings = doq_settings(true);
        let event_capacity =
            event_capacity(settings.initial_max_streams_bidi).unwrap();
        let mut listeners = tokio_quiche::listen(
            [server_socket],
            ConnectionParams::new_server(
                settings,
                TlsCertificatePaths {
                    cert: "examples/cert.crt",
                    private_key: "examples/cert.key",
                    kind: CertificateKind::X509,
                },
                Hooks::default(),
            ),
            tokio_quiche::metrics::DefaultMetrics,
        )
        .unwrap();
        let mut listener = listeners.remove(0);
        let server_upstream = Arc::clone(&upstream);
        let server_task = tokio::spawn(async move {
            let connection = listener.next().await.unwrap().unwrap();
            let (driver, controller) =
                DoqServerDriver::new(event_capacity).unwrap();
            connection.start(driver);
            serve(controller, server_upstream, ServerConfig {
                transaction_timeout: Duration::from_secs(30),
                ..ServerConfig::default()
            })
            .await;
        });

        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_socket.connect(server_addr).await.unwrap();
        let (client, control) = QueryClient::new();
        let mut client_settings = doq_settings(true);
        client_settings.verify_peer = false;
        let _connection = tokio::time::timeout(
            TEST_TIMEOUT,
            connect_with_config(
                Socket::try_from(client_socket).unwrap(),
                Some("localhost"),
                &ConnectionParams::new_client(
                    client_settings,
                    None,
                    Hooks::default(),
                ),
                client,
            ),
        )
        .await
        .expect("client connection should complete")
        .unwrap();

        tokio::time::timeout(TEST_TIMEOUT, upstream.started.notified())
            .await
            .expect("upstream resolve should start");
        // Close the client connection so driver teardown closes the real
        // responder and cancels the pending upstream future.
        control.close();

        tokio::time::timeout(TEST_TIMEOUT, upstream.dropped.notified())
            .await
            .expect("upstream future should be dropped before its deadline");
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
        tokio::time::timeout(TEST_TIMEOUT, server_task)
            .await
            .expect("server task should stop after the client closes")
            .unwrap();
    }
}
