//! TURN-inspired minimal TCP relay client.
//!
//! A lightweight TCP relay protocol used as a last-resort connectivity
//! fallback when direct strategies and hole punching fail (e.g. both peers
//! behind symmetric NATs).
//!
//! ## Protocol
//!
//! All messages are length-prefixed frames over TCP:
//!   `[4B length BE] [1B message type] [body…]`
//!
//! Client → Server: REGISTER (0x01), CONNECT (0x02), KEEPALIVE (0x03)
//! Server → Client: REGISTERED (0x81), CONNECTED (0x82), ERROR (0x83), PONG (0x84)
//!
//! After CONNECTED, the relay enters raw TCP proxy mode — no more relay
//! framing. The two TCP streams are bidirectionally copied. The relay never
//! sees application plaintext; run your own E2EE on top.
//!
//! ## Why custom instead of full TURN (RFC 5766)?
//!
//! Full TURN requires HMAC-SHA1, UDP support, and the full
//! Allocate/Refresh/Send/ChannelData lifecycle. This protocol is TCP-only,
//! has zero crypto dependencies, and is forward-secret by construction when
//! an encrypted session runs on top of the bridged stream.
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;

use thiserror::Error;

// ─── Constants ──────────────────────────────────────────────────────────────

/// Timeout for TCP connection to the relay server.
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

/// Timeout for reading a relay control frame (REGISTERED, CONNECTED, etc.).
const RELAY_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum relay frame body size (64 KiB — generous for control messages).
const MAX_RELAY_BODY_SIZE: u32 = 65536;

/// Length-prefix size in bytes.
const LENGTH_PREFIX_SIZE: usize = 4;

// ─── Error Types ────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("connection timed out")]
    TimedOut,

    #[error("relay frame too large: {size} bytes")]
    FrameTooLarge { size: u32 },

    #[error("relay protocol error: {0}")]
    Protocol(String),

    #[error("relay server error (code {code}): {message}")]
    ServerError { code: u8, message: String },

    #[error("relay closed connection")]
    ConnectionClosed,

    #[error("unexpected relay frame type: {0:#04x}")]
    UnexpectedFrame(u8),

    #[error("config error: {0}")]
    Config(String),
}

// ─── Protocol Types ─────────────────────────────────────────────────────────

/// Relay message types (client → server).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRequest {
    Register = 0x01,
    Connect = 0x02,
    Keepalive = 0x03,
}

/// Relay message types (server → client).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayResponse {
    Registered = 0x81,
    Connected = 0x82,
    Error = 0x83,
    Pong = 0x84,
}

/// Parsed relay frame.
#[derive(Debug)]
struct RelayFrame {
    msg_type: u8,
    body: Vec<u8>,
}

// ─── Configuration ──────────────────────────────────────────────────────────

/// Relay server configuration.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RelayConfig {
    /// Relay server hostname or IP.
    pub host: String,
    /// Relay server TCP port.
    pub port: u16,
    /// Optional pre-shared key for authentication.
    /// Sent as the body of REGISTER. May be empty for open relays.
    #[serde(default)]
    pub auth_token: String,
}

impl RelayConfig {
    /// Get the relay server address as `host:port`.
    pub fn addr_str(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Return the address as a SocketAddr (best-effort parse).
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.addr_str().parse::<SocketAddr>().ok()
    }
}

// ─── Slowloris-Resistant Reads ──────────────────────────────────────────────

/// Read exactly `buf.len()` bytes with a per-byte 1s timeout.
///
/// Each individual `read()` call gets its own timeout rather than one
/// timeout for the entire read, preventing an attacker from holding a
/// connection open by trickling data (Slowloris-style reads).
async fn read_exact_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), RelayError> {
    let mut read_pos = 0;
    while read_pos < buf.len() {
        match time::timeout(Duration::from_secs(1), reader.read(&mut buf[read_pos..])).await {
            Ok(Ok(0)) => return Err(RelayError::ConnectionClosed),
            Ok(Ok(n)) => read_pos += n,
            Ok(Err(e)) => return Err(RelayError::Io(e)),
            Err(_) => return Err(RelayError::TimedOut),
        }
    }
    Ok(())
}

// ─── Frame I/O ──────────────────────────────────────────────────────────────

/// Read exactly one relay frame from an async reader.
async fn read_relay_frame<R: AsyncRead + Unpin>(stream: &mut R) -> Result<RelayFrame, RelayError> {
    // Read 4-byte length prefix with Slowloris protection
    let mut len_buf = [0u8; LENGTH_PREFIX_SIZE];
    read_exact_timeout(stream, &mut len_buf).await?;

    let body_len = u32::from_be_bytes(len_buf) as usize;

    if body_len > MAX_RELAY_BODY_SIZE as usize {
        return Err(RelayError::FrameTooLarge {
            size: body_len as u32,
        });
    }

    if body_len < 1 {
        return Err(RelayError::Protocol("empty relay frame".into()));
    }

    // Read body with Slowloris protection
    let mut body = vec![0u8; body_len];
    read_exact_timeout(stream, &mut body).await?;

    let msg_type = body[0];
    let payload = body[1..].to_vec();

    Ok(RelayFrame {
        msg_type,
        body: payload,
    })
}

/// Write a relay frame to an async writer.
async fn write_relay_frame<W>(stream: &mut W, msg_type: u8, body: &[u8]) -> Result<(), RelayError>
where
    W: AsyncWriteExt + Unpin,
{
    let total_len = 1 + body.len(); // 1 byte for msg_type
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_SIZE + total_len);
    frame.extend_from_slice(&(total_len as u32).to_be_bytes());
    frame.push(msg_type);
    frame.extend_from_slice(body);

    time::timeout(RELAY_FRAME_TIMEOUT, stream.write_all(&frame))
        .await
        .map_err(|_| RelayError::TimedOut)?
        .map_err(RelayError::Io)?;

    time::timeout(RELAY_FRAME_TIMEOUT, stream.flush())
        .await
        .map_err(|_| RelayError::TimedOut)?
        .map_err(RelayError::Io)?;

    Ok(())
}

/// Expect a specific response type from the relay server.
async fn expect_relay_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    expected: RelayResponse,
) -> Result<Vec<u8>, RelayError> {
    let frame = time::timeout(RELAY_FRAME_TIMEOUT, read_relay_frame(stream))
        .await
        .map_err(|_| RelayError::TimedOut)??;

    if frame.msg_type == RelayResponse::Error as u8 {
        let code = frame.body.first().copied().unwrap_or(0);
        let message = if frame.body.len() > 1 {
            String::from_utf8_lossy(&frame.body[1..]).to_string()
        } else {
            "unknown error".to_string()
        };
        return Err(RelayError::ServerError { code, message });
    }

    if frame.msg_type != expected as u8 {
        return Err(RelayError::UnexpectedFrame(frame.msg_type));
    }

    Ok(frame.body)
}

// ─── Registration ───────────────────────────────────────────────────────────

/// Register with a relay server.
///
/// Opens a TCP connection to the relay server, sends REGISTER, and waits for
/// REGISTERED. Returns the TCP stream (still speaking relay protocol) and the
/// allocated relay_id.
///
/// The caller should keep the stream alive (e.g. send KEEPALIVE frames) and
/// watch for incoming CONNECTED frames to accept inbound bridges.
pub async fn register(config: &RelayConfig) -> Result<(TcpStream, String), RelayError> {
    let relay_addr = config.socket_addr().ok_or_else(|| {
        RelayError::Config(format!(
            "invalid relay address: {}:{}",
            config.host, config.port
        ))
    })?;

    tracing::info!(relay = %relay_addr, "connecting to relay server");

    // Connect to relay server
    let mut stream = time::timeout(RELAY_CONNECT_TIMEOUT, TcpStream::connect(relay_addr))
        .await
        .map_err(|_| RelayError::TimedOut)?
        .map_err(RelayError::Io)?;

    let _ = stream.set_nodelay(true);

    // Send REGISTER with optional auth token as body
    let auth_bytes = config.auth_token.as_bytes();
    write_relay_frame(&mut stream, RelayRequest::Register as u8, auth_bytes).await?;

    // Expect REGISTERED response
    let body = expect_relay_response(&mut stream, RelayResponse::Registered).await?;

    if body.is_empty() {
        return Err(RelayError::Protocol(
            "REGISTERED response missing relay_id".into(),
        ));
    }

    let id_len = body[0] as usize;
    if id_len == 0 || id_len > body.len() - 1 {
        return Err(RelayError::Protocol("invalid relay_id length".into()));
    }

    let relay_id = String::from_utf8_lossy(&body[1..=id_len]).to_string();

    tracing::info!(relay_id = %relay_id, relay = %relay_addr, "relay registration successful");

    Ok((stream, relay_id))
}

// ─── Bridge via Relay ───────────────────────────────────────────────────────

/// Connect to a peer through the relay server.
///
/// Connects to the relay at `relay_addr`, sends CONNECT with `peer_relay_id`,
/// waits for CONNECTED, and returns the TcpStream now in raw proxy mode.
pub async fn connect_via_relay(
    relay_addr: SocketAddr,
    peer_relay_id: &str,
    auth_token: &str,
) -> Result<TcpStream, RelayError> {
    tracing::info!(relay = %relay_addr, peer_relay = %peer_relay_id, "connecting via relay");

    // Connect to relay server
    let mut stream = time::timeout(RELAY_CONNECT_TIMEOUT, TcpStream::connect(relay_addr))
        .await
        .map_err(|_| RelayError::TimedOut)?
        .map_err(RelayError::Io)?;

    let _ = stream.set_nodelay(true);

    // Build CONNECT body v2: [1B id_len][relay_id bytes][1B tok_len][token bytes]
    // Servers without auth configured ignore the trailing token section;
    // servers WITH auth require it (older clients are rejected).
    let id_bytes = peer_relay_id.as_bytes();
    let id_len = id_bytes.len().min(255) as u8;
    let mut body = vec![id_len];
    body.extend_from_slice(&id_bytes[..id_len as usize]);

    let token_bytes = auth_token.as_bytes();
    let tok_len = token_bytes.len().min(255) as u8;
    body.push(tok_len);
    body.extend_from_slice(&token_bytes[..tok_len as usize]);

    write_relay_frame(&mut stream, RelayRequest::Connect as u8, &body).await?;

    // Expect CONNECTED response
    expect_relay_response(&mut stream, RelayResponse::Connected).await?;

    tracing::info!(relay = %relay_addr, "relay bridge established");

    Ok(stream)
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_relay_config_addr() {
        let cfg = RelayConfig {
            host: "127.0.0.1".into(),
            port: 3478,
            auth_token: String::new(),
        };
        assert_eq!(cfg.addr_str(), "127.0.0.1:3478");
        assert_eq!(
            cfg.socket_addr(),
            Some("127.0.0.1:3478".parse::<SocketAddr>().unwrap())
        );
    }

    #[tokio::test]
    async fn test_frame_roundtrip() {
        // In-memory duplex streams to exercise frame encode/decode.
        let (client, mut server) = tokio::io::duplex(1024);

        let write_task = tokio::spawn(async move {
            let mut c = client;
            write_relay_frame(&mut c, RelayRequest::Connect as u8, b"hello").await
        });

        // Server side: read raw and parse back through read_relay_frame.
        let parsed = read_relay_frame(&mut server).await.unwrap();
        assert_eq!(parsed.msg_type, RelayRequest::Connect as u8);
        assert_eq!(parsed.body, b"hello");

        write_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_oversized_frame_rejected() {
        let (mut client, mut server) = tokio::io::duplex(1024);

        // Craft a frame claiming a huge body length.
        let huge = (MAX_RELAY_BODY_SIZE + 1).to_be_bytes();
        use tokio::io::AsyncWriteExt;
        client.write_all(&huge).await.unwrap();
        client.write_all(&[0u8]).await.unwrap();

        let result = read_relay_frame(&mut server).await;
        assert!(matches!(result, Err(RelayError::FrameTooLarge { .. })));
    }
}
