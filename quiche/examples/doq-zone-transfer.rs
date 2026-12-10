// Copyright (C) 2024, Cloudflare, Inc.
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

//! DNS zone transfer over QUIC (DoQ) client example.
//!
//! This example demonstrates how to perform AXFR zone transfers over DoQ.

#[macro_use]
extern crate log;

use ring::rand::*;

use std::collections::HashMap;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::BufWriter;
use std::io::Write;

const MAX_DATAGRAM_SIZE: usize = 1350;

/// How long to wait for the server's REQUIRED STREAM FIN after the closing SOA
/// has been received, before treating the stream as "dangling" and tearing the
/// connection down with DOQ_PROTOCOL_ERROR.
///
/// See [RFC 9250, Section 4.2].
///
/// [RFC 9250, Section 4.2]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.2
const FIN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

use quiche::doq::*;

mod doq_common;
use doq_common::*;

use domain::base::iana::Rcode;
use domain::base::iana::Rtype;
use domain::base::message::Message;
use domain::base::zonefile_fmt::DisplayKind;
use domain::base::zonefile_fmt::ZonefileFmt;
use domain::rdata::AllRecordData;

struct ZoneTransfer {
    zone: String,
    start_time: std::time::Instant,
    messages_received: usize,
    total_bytes: usize,
    records_written: usize,
    // Set when the server returns a non-zero RCODE or an unparseable message.
    failed: bool,
    // Number of SOA records seen. An AXFR response is bracketed by the zone's
    // SOA: the first SOA is the zone apex SOA (written to the file), and the
    // second SOA marks the end of the transfer and MUST NOT be written — a zone
    // file has exactly one SOA.
    // See [RFC 5936, Section 2.2].
    //
    // [RFC 5936, Section 2.2]: https://datatracker.ietf.org/doc/html/rfc5936#section-2.2
    soa_seen: u32,
    // Set once the closing SOA has been seen, i.e. the zone DATA is complete.
    // Note: the DoQ response is only fully terminated once the server also
    // sends the STREAM FIN; this flag alone is not enough.
    // See [RFC 9250, Section 4.2].
    //
    // [RFC 9250, Section 4.2]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.2
    complete: bool,
    // When the closing SOA was seen, used to bound how long we wait for the
    // server's required STREAM FIN before declaring a dangling stream.
    complete_at: Option<std::time::Instant>,
    // Set if data arrives after the closing SOA, which is forbidden; it is a
    // fatal DoQ protocol error.
    // See [RFC 5936, Section 2.2].
    //
    // [RFC 5936, Section 2.2]: https://datatracker.ietf.org/doc/html/rfc5936#section-2.2
    protocol_error: bool,
    // Records are streamed to this file as each message is parsed, so the full
    // zone is persisted without ever holding the whole transfer in memory.
    out_path: String,
    out: BufWriter<File>,
}

fn main() {
    env_logger::builder().format_timestamp_nanos().init();

    let mut buf = [0; 65535];
    let mut out = [0; MAX_DATAGRAM_SIZE];

    let mut args = std::env::args();
    let cmd = &args.next().unwrap();

    if args.len() < 2 {
        println!("Usage: {cmd} <server> <zone>");
        println!();
        println!("Examples:");
        println!("  {cmd} 127.0.0.1 example.com");
        println!("  {cmd} 127.0.0.1:853 example.com");
        println!("  {cmd} [::1] example.com");
        println!("  {cmd} ns.example.com example.com");
        return;
    }

    let server_str = args.next().unwrap();
    let zone = args.next().unwrap();

    let Some(out_path) = zone_file_name(&zone) else {
        eprintln!("Zone name '{}' cannot be used as a file name", zone);
        return;
    };

    // Resolve the server address (accepts IPs, bracketed IPv6, and host names)
    // and derive the TLS SNI server name, defaulting to the DoQ port.
    let (peer_addr, server_name) = match resolve_server(&server_str, DOQ_PORT) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Failed to resolve server address '{}': {}", server_str, e);
            return;
        },
    };

    // Setup the event loop.
    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);

    // Bind to appropriate address family.
    let bind_addr = match peer_addr {
        std::net::SocketAddr::V4(_) => "0.0.0.0:0",
        std::net::SocketAddr::V6(_) => "[::]:0",
    };

    let mut socket =
        mio::net::UdpSocket::bind(bind_addr.parse().unwrap()).unwrap();
    poll.registry()
        .register(&mut socket, mio::Token(0), mio::Interest::READABLE)
        .unwrap();

    // Create the QUIC configuration.
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();

    // Configure for DoQ.
    config.set_application_protos(&[DOQ_ALPN]).unwrap();
    // WARNING: Peer verification is disabled — do NOT use in production.
    // In production, call config.load_verify_locations_from_file() with a
    // trusted CA bundle and remove this line so the server certificate is
    // authenticated.
    config.verify_peer(false);
    warn!("Peer verification disabled — do NOT use in production");

    config.set_max_idle_timeout(120000); // 2 minutes for zone transfers
    config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);

    // Larger limits for zone transfers.
    config.set_initial_max_data(100_000_000); // 100MB
    config.set_initial_max_stream_data_bidi_local(50_000_000); // 50MB
    config.set_initial_max_stream_data_bidi_remote(50_000_000);
    config.set_initial_max_streams_bidi(10); // Allow multiple concurrent
                                             // transfers
    config.set_initial_max_streams_uni(0);

    // Generate a random source connection ID.
    let mut scid = [0; quiche::MAX_CONN_ID_LEN];
    SystemRandom::new().fill(&mut scid[..]).unwrap();
    let scid = quiche::ConnectionId::from_ref(&scid);

    let local_addr = socket.local_addr().unwrap();

    // Create the QUIC connection. server_name is the TLS SNI, which
    // resolve_server() leaves unset (None) for IP-literal targets.
    let mut conn = quiche::connect(
        server_name.as_deref(),
        &scid,
        local_addr,
        peer_addr,
        &mut config,
    )
    .unwrap();
    let mut doq_conn = Connection::with_transport(&conn).unwrap();

    info!(
        "Connecting to {} for AXFR zone transfer of {}",
        peer_addr, zone
    );

    // Initial handshake.
    let (write, send_info) = conn.send(&mut out).expect("initial send failed");
    while let Err(e) = socket.send_to(&out[..write], send_info.to) {
        if e.kind() == std::io::ErrorKind::WouldBlock {
            continue;
        }
        panic!("send() failed: {:?}", e);
    }

    let mut transfer_started = false;
    let mut active_transfers: HashMap<u64, ZoneTransfer> = HashMap::new();

    loop {
        // Wake no later than the dangling-stream grace deadline so a transfer
        // whose data is complete but whose STREAM FIN never arrives can be
        // torn down promptly rather than lingering until the idle timeout.
        // See [RFC 9250, Section 4.2].
        //
        // [RFC 9250, Section 4.2]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.2
        let mut timeout = conn.timeout();
        let now = std::time::Instant::now();
        for t in active_transfers.values() {
            if let Some(at) = t.complete_at {
                let remaining = (at + FIN_GRACE).saturating_duration_since(now);
                timeout = Some(timeout.map_or(remaining, |c| c.min(remaining)));
            }
        }
        poll.poll(&mut events, timeout).unwrap();

        // Read incoming UDP packets.
        'read: loop {
            if events.is_empty() {
                debug!("timed out");
                conn.on_timeout();
                break 'read;
            }

            let (len, from) = match socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        debug!("recv() would block");
                        break 'read;
                    }
                    panic!("recv() failed: {:?}", e);
                },
            };

            let recv_info = quiche::RecvInfo {
                to: local_addr,
                from,
            };

            match conn.recv(&mut buf[..len], recv_info) {
                Ok(_) => {},
                Err(e) => {
                    error!("recv failed: {:?}", e);
                    continue 'read;
                },
            };
        }

        if conn.is_closed() {
            info!("connection closed, {:?}", conn.stats());
            break;
        }

        // Start the zone transfer once connected. It is started at most once.
        if conn.is_established() && !transfer_started {
            transfer_started = true;
            info!("Connection established, sending AXFR request");

            // Build the zone transfer query.
            let query = match build_dns_query(&zone, Rtype::AXFR) {
                Ok(q) => q,
                Err(e) => {
                    eprintln!("Failed to build zone transfer query: {}", e);
                    break;
                },
            };

            // Stream received records straight to a zone file so the full
            // zone is written out without buffering it in memory.
            // `create_new` fails if the path already exists, also as a
            // symlink or a directory. So this run never truncates, writes or
            // removes a file that it did not create.
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out_path)
            {
                Ok(file) => match doq_conn.send_query(&mut conn, &query) {
                    Ok(stream_id) => {
                        info!("Sent AXFR request on stream {}", stream_id);

                        active_transfers.insert(stream_id, ZoneTransfer {
                            zone: zone.clone(),
                            start_time: std::time::Instant::now(),
                            messages_received: 0,
                            total_bytes: 0,
                            records_written: 0,
                            failed: false,
                            soa_seen: 0,
                            complete: false,
                            complete_at: None,
                            protocol_error: false,
                            out_path: out_path.clone(),
                            out: BufWriter::new(file),
                        });
                    },
                    Err(e) => {
                        error!("Failed to send query: {:?}", e);
                        let _ = std::fs::remove_file(&out_path);
                        break;
                    },
                },
                Err(e) => {
                    // No query is sent. The packets sent below in this loop
                    // pass carry the close.
                    eprintln!("Failed to create zone file {}: {}", out_path, e);
                    conn.close(
                        true,
                        DoqError::NoError.to_wire(),
                        b"zone file error",
                    )
                    .ok();
                },
            }
        }

        // Process DoQ events. `poll` reports the readable AXFR stream.
        // `recv_response` reassembles the stream and removes the DNS length
        // prefix before returning each complete response.
        'doq: loop {
            let stream_id = match doq_conn.poll(&mut conn) {
                Ok((stream_id, Event::Data)) => stream_id,
                Ok(_) => unreachable!("client received unexpected event"),
                Err(Error::Done) => break,
                Err(Error::ProtocolError) => {
                    error!("DoQ protocol error; connection close is pending");
                    break;
                },
                Err(e) => {
                    error!("DoQ response processing failed: {:?}", e);
                    break;
                },
            };

            // Read until `recv_response` returns `Done`, `Finished`, or
            // `Reset`. `poll` reports the stream again only after `Done`.
            loop {
                let item = match doq_conn.recv_response(&mut conn, stream_id) {
                    Ok(item) => item,
                    Err(Error::Done) => break,
                    Err(Error::ProtocolError) => {
                        error!("DoQ protocol error; connection close is pending");
                        break 'doq;
                    },
                    Err(e) => {
                        // `poll` does not report the stream again after this
                        // error, so close the connection.
                        error!("DoQ response processing failed: {:?}", e);
                        conn.close(
                            true,
                            DoqError::InternalError.to_wire(),
                            b"response read failed",
                        )
                        .ok();
                        break 'doq;
                    },
                };

                // `Finished` and `Reset` are the last item of the stream:
                // `recv_response` stops tracking the stream, and another call
                // for it returns `Error::UnknownStream`. The check at the end
                // of this loop uses `stream_end` to stop reading after `item`
                // is handled.
                let stream_end =
                    matches!(item, DoqResponse::Finished | DoqResponse::Reset(_));

                let is_fin = match item {
                    DoqResponse::Message(data) => {
                        if let Some(transfer) =
                            active_transfers.get_mut(&stream_id)
                        {
                            transfer.messages_received += 1;
                            transfer.total_bytes += data.len() + 2;

                            match write_message_records(transfer, &data) {
                                Ok(rcode) if rcode == Rcode::NOERROR => {},
                                Ok(rcode) => {
                                    eprintln!(
                                        "Transfer failed with rcode: {rcode}"
                                    );
                                    transfer.failed = true;
                                },
                                Err(e) => {
                                    eprintln!(
                                        "Failed to process DNS message: {}",
                                        e
                                    );
                                    transfer.failed = true;
                                },
                            }
                        }
                        false
                    },
                    DoqResponse::Finished => true,
                    DoqResponse::Reset(code) => {
                        error!("AXFR stream {} was reset: {}", stream_id, code);
                        if let Some(transfer) =
                            active_transfers.get_mut(&stream_id)
                        {
                            transfer.failed = true;
                        }
                        false
                    },
                    _ => unreachable!("client received unexpected item"),
                };

                // A transfer ends only on the QUIC STREAM FIN — which the
                // server MUST send after the last response — or on a DNS
                // failure / DoQ protocol error. The closing SOA confirms the
                // zone DATA is complete but is NOT itself the end of the DoQ
                // response, so we never finalize on it alone; the "dangling"
                // case (closing SOA seen, FIN missing) is bounded by the grace
                // timer in the main loop.
                // See [RFC 9250, Section 4.2].
                //
                // [RFC 9250, Section 4.2]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.2
                let done = active_transfers
                    .get(&stream_id)
                    .map(|t| is_fin || t.failed || t.protocol_error)
                    .unwrap_or(false);
                if done {
                    // Stream finished: flush the zone file and finalize the
                    // transfer.
                    if let Some(mut transfer) =
                        active_transfers.remove(&stream_id)
                    {
                        if let Err(e) = transfer.out.flush() {
                            eprintln!("Failed to flush zone file: {}", e);
                        }

                        let elapsed = transfer.start_time.elapsed();
                        if transfer.failed {
                            // DNS-level failure (non-zero RCODE) or malformed
                            // message; a transaction failure, not a DoQ
                            // protocol error.
                            let _ = std::fs::remove_file(&transfer.out_path);
                            println!("\nAXFR Transfer FAILED:");
                            println!("  Zone: {}", transfer.zone);
                            println!(
                                "  Messages received: {}",
                                transfer.messages_received
                            );
                            println!("  Duration: {:?}", elapsed);
                            conn.close(
                                true,
                                DoqError::NoError.to_wire(),
                                b"done",
                            )
                            .ok();
                        } else if transfer.protocol_error {
                            // Data after the closing SOA is forbidden: a fatal
                            // DoQ protocol error.
                            // See [RFC 5936, Section 2.2].
                            //
                            // [RFC 5936, Section 2.2]: https://datatracker.ietf.org/doc/html/rfc5936#section-2.2
                            let _ = std::fs::remove_file(&transfer.out_path);
                            println!("\nAXFR Transfer FAILED (protocol error):");
                            println!("  Zone: {}", transfer.zone);
                            println!(
                                "  Reason: data received after the closing SOA"
                            );
                            println!("  Duration: {:?}", elapsed);
                            conn.close(
                                true,
                                DoqError::ProtocolError.to_wire(),
                                b"data after soa",
                            )
                            .ok();
                        } else if !transfer.complete {
                            // STREAM FIN before the closing SOA: truncated
                            // transfer ("STREAM FIN before receiving all the
                            // expected responses") -> DOQ_PROTOCOL_ERROR.
                            let _ = std::fs::remove_file(&transfer.out_path);
                            println!("\nAXFR Transfer INCOMPLETE (truncated):");
                            println!("  Zone: {}", transfer.zone);
                            println!(
                                "  Messages received: {}",
                                transfer.messages_received
                            );
                            println!(
                                "  Records written: {}",
                                transfer.records_written
                            );
                            println!(
                                "  Reason: STREAM FIN before the closing SOA"
                            );
                            println!("  Duration: {:?}", elapsed);
                            conn.close(
                                true,
                                DoqError::ProtocolError.to_wire(),
                                b"truncated",
                            )
                            .ok();
                        } else {
                            // closing SOA + STREAM FIN: a clean, complete
                            // transfer.
                            println!("\nAXFR Transfer Complete:");
                            println!("  Zone: {}", transfer.zone);
                            println!(
                                "  Messages received: {}",
                                transfer.messages_received
                            );
                            println!(
                                "  Records written: {}",
                                transfer.records_written
                            );
                            println!("  Zone file: {}", transfer.out_path);
                            println!("  Total bytes: {}", transfer.total_bytes);
                            println!("  Duration: {:?}", elapsed);
                            println!(
                                "  Throughput: {:.2} KB/s",
                                (transfer.total_bytes as f64 / 1024.0) /
                                    elapsed.as_secs_f64()
                            );

                            // Client is done; close with DOQ_NO_ERROR once
                            // nothing else is in flight.
                            // See [RFC 9250, Section 4.4].
                            //
                            // [RFC 9250, Section 4.4]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.4
                            if active_transfers.is_empty() {
                                info!(
                                    "All transfers complete, closing connection"
                                );
                                conn.close(
                                    true,
                                    DoqError::NoError.to_wire(),
                                    b"done",
                                )
                                .ok();
                            }
                        }
                    }
                }

                // `Finished` and `Reset` end the stream, so it has nothing more
                // to read.
                if stream_end {
                    break;
                }
            }
        }

        // Probe every writable stream. A tracked query must be flushed even
        // after its bytes drain, because this detects a later STOP_SENDING.
        for stream_id in conn.writable() {
            let pending = doq_conn.send_pending(stream_id);
            match doq_conn.flush_query(&mut conn, stream_id) {
                Ok(()) if pending => {
                    debug!("Flushed pending query on stream {}", stream_id)
                },
                Ok(()) => {},
                Err(Error::UnknownStream) => {},
                Err(Error::ProtocolError) => {
                    error!("DoQ protocol error; connection close is pending");
                    break;
                },
                Err(e) => {
                    error!("Failed to flush query stream {}: {:?}", stream_id, e);
                    break;
                },
            }
        }

        // Tear down any "dangling" stream: the closing SOA was received (zone
        // data is complete) but the server has not sent the REQUIRED STREAM FIN
        // within the grace period, so the connection is aborted with
        // DOQ_PROTOCOL_ERROR. The zone data itself is complete, so the file is
        // kept.
        // See [RFC 9250, Section 4.2].
        //
        // [RFC 9250, Section 4.2]: https://datatracker.ietf.org/doc/html/rfc9250#section-4.2
        let now = std::time::Instant::now();
        let dangling: Vec<u64> = active_transfers
            .iter()
            .filter(|(_, t)| {
                t.complete_at
                    .is_some_and(|at| now.duration_since(at) >= FIN_GRACE)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in dangling {
            if let Some(mut transfer) = active_transfers.remove(&id) {
                let _ = transfer.out.flush();
                println!("\nAXFR data complete, but server omitted STREAM FIN:");
                println!("  Zone: {}", transfer.zone);
                println!("  Records written: {}", transfer.records_written);
                println!("  Zone file: {}", transfer.out_path);
                println!("  Tearing down with DOQ_PROTOCOL_ERROR");
            }
            conn.close(true, DoqError::ProtocolError.to_wire(), b"missing fin")
                .ok();
        }

        // Generate outgoing QUIC packets.
        loop {
            let (write, send_info) = match conn.send(&mut out) {
                Ok(v) => v,
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    error!("send failed: {:?}", e);
                    conn.close(false, DoqError::InternalError.to_wire(), b"fail")
                        .ok();
                    break;
                },
            };

            if let Err(e) = socket.send_to(&out[..write], send_info.to) {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    break;
                }
                panic!("send() failed: {:?}", e);
            }
        }

        if conn.is_closed() {
            info!("connection closed, {:?}", conn.stats());
            break;
        }
    }

    // If the loop exited (connection closed/timed out) with transfers still in
    // flight, classify each by how far it got. A transfer that received the
    // closing SOA has complete, valid zone data (the file is kept) but never
    // saw the STREAM FIN; one that did not is truncated (the partial file is
    // discarded so an incomplete zone — which would still have a single SOA and
    // look superficially valid — is not left on disk).
    for (_, mut transfer) in active_transfers.drain() {
        let _ = transfer.out.flush();
        if transfer.complete {
            println!("\nAXFR data complete, but connection closed before FIN:");
            println!("  Zone: {}", transfer.zone);
            println!("  Records written: {}", transfer.records_written);
            println!("  Zone file: {}", transfer.out_path);
            println!("  Note: missing STREAM FIN");
        } else {
            let _ = std::fs::remove_file(&transfer.out_path);
            println!("\nAXFR Transfer INCOMPLETE (truncated):");
            println!("  Zone: {}", transfer.zone);
            println!("  Messages received: {}", transfer.messages_received);
            println!("  Records written: {}", transfer.records_written);
            println!("  Reason: connection closed before the closing SOA");
        }
    }
}

/// Parse a single DNS message and append its answer-section records to the
/// transfer's zone file in presentation (zone-file) format.
///
/// Records are written out as they are parsed and never retained, so the full
/// zone is persisted to disk without ever buffering it in memory. Returns the
/// message RCODE so the caller can detect a failed transfer (a non-zero RCODE).
fn write_message_records(
    transfer: &mut ZoneTransfer, dns_data: &[u8],
) -> std::result::Result<Rcode, Box<dyn std::error::Error>> {
    let msg = Message::from_octets(dns_data)?;

    let rcode = msg.header().rcode();
    if rcode != Rcode::NOERROR {
        return Ok(rcode);
    }

    // We already saw the closing SOA, yet more data arrived: nothing may
    // follow the closing SOA. Treat it as a fatal DoQ protocol error.
    // See [RFC 5936, Section 2.2].
    //
    // [RFC 5936, Section 2.2]: https://datatracker.ietf.org/doc/html/rfc5936#section-2.2
    if transfer.complete {
        transfer.protocol_error = true;
        return Ok(rcode);
    }

    for record in msg.answer()? {
        let record = record?;
        let is_soa = record.rtype() == Rtype::SOA;

        // An AXFR stream is bracketed by the zone's SOA. The first SOA is the
        // zone apex SOA and is written; the second SOA is the end-of-transfer
        // marker and must NOT be written, otherwise the resulting zone file
        // would contain two SOA records and be invalid.
        // See [RFC 5936, Section 2.2].
        //
        // [RFC 5936, Section 2.2]: https://datatracker.ietf.org/doc/html/rfc5936#section-2.2
        if is_soa {
            transfer.soa_seen += 1;
            if transfer.soa_seen >= 2 {
                transfer.complete = true;
                transfer.complete_at = Some(std::time::Instant::now());
                break;
            }
        }

        if let Some(record) = record.into_record::<AllRecordData<_, _>>()? {
            // `Display` is not zone-file format: it writes an SRV target
            // without its trailing dot, and the root target as nothing.
            writeln!(
                transfer.out,
                "{}",
                record.display_zonefile(DisplayKind::Simple)
            )?;
            transfer.records_written += 1;
        }
    }

    Ok(rcode)
}

/// Returns the zone file name for `zone` in the current directory: `zone`
/// without its trailing dots, or `root` for the root zone, followed by
/// `.zone`. Returns `None` if `zone` has a path separator (`/` or `\`) or a
/// NUL, so the name cannot point outside the current directory.
fn zone_file_name(zone: &str) -> Option<String> {
    if zone.contains(['/', '\\', '\0']) {
        return None;
    }

    let stem = zone.trim_end_matches('.');
    let stem = if stem.is_empty() { "root" } else { stem };

    Some(format!("{stem}.zone"))
}
