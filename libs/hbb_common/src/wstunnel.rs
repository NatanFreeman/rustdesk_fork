//! Built-in Cloudflare tunnel transport for the viewer.
//!
//! `host:443` is reached as `wss://host/`: TLS (system roots), an HTTP/1.1 WebSocket upgrade, then
//! binary frames. Cloudflare's tunnel (`service: tcp://localhost:21118`) unwraps the frames into the
//! host's plain TCP listener, so the host needs no changes. The RustDesk handshake (key auth or CPace)
//! runs end to end inside, so Cloudflare only ever sees ciphertext.

use crate::{tcp::FramedStream, ResultType};
use anyhow::{anyhow, bail};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TUNNEL_PORT: u16 = 443;
const MAX_FRAME: u64 = 64 * 1024 * 1024;

/// True for `<domain>:443`, the address form routed through the Cloudflare tunnel.
pub fn is_tunnel_addr(peer: &str) -> bool {
    crate::is_domain_port_str(peer)
        && peer
            .rsplit_once(':')
            .map_or(false, |(_, p)| p == TUNNEL_PORT.to_string())
}

pub async fn connect(peer: &str, ms_timeout: u64) -> ResultType<FramedStream> {
    match crate::timeout(ms_timeout, connect_inner(peer)).await {
        Ok(r) => r,
        Err(_) => bail!("Timed out connecting to {peer} through the Cloudflare tunnel"),
    }
}

async fn connect_inner(peer: &str) -> ResultType<FramedStream> {
    let (host, _) = peer
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("bad tunnel address {peer}"))?;
    let tcp = tokio::net::TcpStream::connect((host, TUNNEL_PORT)).await?;
    tcp.set_nodelay(true).ok();
    let addr: SocketAddr = tcp.peer_addr()?;

    let config = crate::verifier::client_config_safe()?;
    let name = <rustls_pki_types::ServerName as std::convert::TryFrom<String>>::try_from(host.to_string())
        .map_err(|e| anyhow!("bad host name {host}: {e}"))?;
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(name, tcp)
        .await?;
    let (mut rd, mut wr) = tokio::io::split(tls);

    let mut key = [0u8; 16];
    sodiumoxide::randombytes::randombytes_into(&mut key);
    let key = base64_encode(&key);
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    wr.write_all(req.as_bytes()).await?;
    wr.flush().await?;

    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            bail!("tunnel upgrade response too large");
        }
        if rd.read(&mut byte).await? == 0 {
            bail!("tunnel closed during upgrade");
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let status = head.lines().next().unwrap_or_default();
    if !status.contains(" 101 ") {
        bail!("Cloudflare tunnel refused the connection to {host}: {status}");
    }
    let expect = accept_key(&key);
    if !head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("sec-websocket-accept:") && l[21..].trim() == expect)
    {
        bail!("tunnel upgrade returned a bad Sec-WebSocket-Accept");
    }

    // Pump bytes between an in-memory pipe (what RustDesk reads/writes) and WebSocket frames.
    let (local, remote) = tokio::io::duplex(256 * 1024);
    let (mut from_app, mut to_app) = tokio::io::split(remote);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = match from_app.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if wr.write_all(&encode_frame(0x2, &buf[..n])).await.is_err() {
                return;
            }
            if wr.flush().await.is_err() {
                return;
            }
        }
        let _ = wr.write_all(&encode_frame(0x8, &[])).await;
        let _ = wr.shutdown().await;
    });

    tokio::spawn(async move {
        loop {
            let (opcode, payload) = match read_frame(&mut rd).await {
                Ok(f) => f,
                Err(_) => break,
            };
            match opcode {
                0x0 | 0x1 | 0x2 => {
                    if to_app.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                0x8 => break,
                _ => {} // ping/pong: Cloudflare keeps the stream alive itself
            }
        }
        let _ = to_app.shutdown().await;
    });

    Ok(FramedStream::from(local, addr))
}

fn base64_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn accept_key(key: &str) -> String {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&h.finalize())
}

/// A masked client frame (RFC 6455 §5.2): FIN set, given opcode.
pub(crate) fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mut mask = [0u8; 4];
    sodiumoxide::randombytes::randombytes_into(&mut mask);
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

pub(crate) async fn read_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> ResultType<(u8, Vec<u8>)> {
    let mut h = [0u8; 2];
    r.read_exact(&mut h).await?;
    let opcode = h[0] & 0x0f;
    let masked = h[1] & 0x80 != 0;
    let mut len = (h[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        r.read_exact(&mut b).await?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        r.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    if len > MAX_FRAME {
        bail!("tunnel frame too large");
    }
    let mut mask = [0u8; 4];
    if masked {
        r.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    if masked {
        payload.iter_mut().enumerate().for_each(|(i, b)| *b ^= mask[i % 4]);
    }
    Ok((opcode, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key() {
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn tunnel_addr_detection() {
        assert!(is_tunnel_addr("hp-rd.natansessays.com:443"));
        assert!(!is_tunnel_addr("hp-rd.natansessays.com:21118"));
        assert!(!is_tunnel_addr("1.2.3.4:443"));
    }

    #[tokio::test]
    async fn frame_round_trip_all_length_forms() {
        for n in [0usize, 5, 125, 126, 300, 65535, 65536, 200_000] {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let f = encode_frame(0x2, &data);
            let (op, got) = read_frame(&mut &f[..]).await.unwrap();
            assert_eq!(op, 0x2);
            assert_eq!(got, data);
        }
    }
}
