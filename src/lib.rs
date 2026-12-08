//! A bidirectional-stream ping protocol over mutually authenticated PQ QUIC.

pub mod identity;

use std::time::{Duration, Instant};

use quinn::crypto::rustls::NoInitialCipherSuite;
use quinn::{Connection, ConnectionError, Endpoint, RecvStream, SendStream};

pub const MAX_PING_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("QUIC TLS configuration error: {0}")]
    NoInitialCipherSuite(#[from] NoInitialCipherSuite),
    #[error("failed to start connecting: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("connection lost: {0}")]
    Connection(#[from] ConnectionError),
    #[error("failed to write to stream: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("failed to read stream: {0}")]
    Read(#[from] quinn::ReadToEndError),
    #[error("stream was already closed: {0}")]
    ClosedStream(#[from] quinn::ClosedStream),
    #[error("pong payload differs from ping")]
    EchoMismatch,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Builds a ping payload of `size` bytes whose first 8 bytes carry `seq`.
///
/// Payloads shorter than 8 bytes carry a truncated sequence number; the echo
/// check compares full payloads, so this only affects readability of a capture.
pub fn ping_payload(seq: u64, size: usize) -> Vec<u8> {
    let mut payload = vec![0u8; size];
    let seq_bytes = seq.to_be_bytes();
    let header = seq_bytes.len().min(size);
    payload[..header].copy_from_slice(&seq_bytes[..header]);
    for (i, byte) in payload[header..].iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    payload
}

/// Accepts connections until `endpoint` is closed, echoing every stream of each.
///
pub async fn run_echo_server(endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            if let Ok(connection) = incoming.await {
                let _ = serve_connection(connection).await;
            }
        });
    }
}

/// Echoes every bidirectional stream opened by the peer until it goes away.
pub async fn serve_connection(connection: Connection) -> Result<()> {
    loop {
        let (send, recv) = match connection.accept_bi().await {
            Ok(streams) => streams,
            // A peer that closed cleanly, or an endpoint shutting down, is a
            // normal end of service rather than a failure.
            Err(
                ConnectionError::ApplicationClosed(_)
                | ConnectionError::ConnectionClosed(_)
                | ConnectionError::LocallyClosed,
            ) => return Ok(()),
            Err(e) => return Err(e.into()),
        };

        let remote = connection.remote_address();
        tokio::spawn(async move {
            if let Err(e) = echo_stream(send, recv).await {
                eprintln!("stream from {remote} failed: {e}");
            }
        });
    }
}

async fn echo_stream(mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    let payload = recv.read_to_end(MAX_PING_BYTES).await?;
    send.write_all(&payload).await?;
    send.finish()?;
    Ok(())
}

/// Sends one ping and waits for the echo, returning the round-trip time.
pub async fn ping(connection: &Connection, payload: &[u8]) -> Result<Duration> {
    let start = Instant::now();

    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(payload).await?;
    send.finish()?;
    let echoed = recv.read_to_end(MAX_PING_BYTES).await?;

    let rtt = start.elapsed();
    if echoed != payload {
        return Err(Error::EchoMismatch);
    }
    Ok(rtt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_payload_carries_sequence_number() {
        let payload = ping_payload(0x0102_0304_0506_0708, 16);
        assert_eq!(
            payload.len(),
            16,
            "payload must be exactly the requested size"
        );
        assert_eq!(
            &payload[..8],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            "first 8 bytes must be the big-endian sequence number"
        );
    }

    #[test]
    fn ping_payload_handles_sizes_below_the_header() {
        assert!(
            ping_payload(u64::MAX, 0).is_empty(),
            "a zero-size payload must not panic on the truncated header"
        );
        assert_eq!(
            ping_payload(u64::MAX, 3),
            vec![0xff, 0xff, 0xff],
            "a short payload must carry a truncated sequence number"
        );
    }
}
