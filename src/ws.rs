use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxedStream = Box<dyn AsyncStream>;

const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;
const MAX_HEADER_LEN: usize = 16 * 1024;

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xa;

#[derive(Debug, Clone)]
pub struct WsHandshakeError {
    pub status: u16,
    #[allow(dead_code)]
    pub headers: HashMap<String, String>,
}

impl fmt::Display for WsHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WebSocket handshake failed with HTTP {}", self.status)
    }
}

impl std::error::Error for WsHandshakeError {}

#[allow(deprecated)]
fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("default TLS protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

pub struct WsConn {
    stream: BoxedStream,
}

impl WsConn {
    pub async fn connect(
        connect_addr: &str,
        host: &str,
        path: &str,
        sni: Option<&str>,
        secure: bool,
    ) -> Result<Self> {
        let port = if secure { 443 } else { 80 };
        let tcp = TcpStream::connect((connect_addr, port))
            .await
            .with_context(|| format!("connect {connect_addr}:{port}"))?;
        tcp.set_nodelay(true).ok();

        let stream: BoxedStream = if secure {
            let sni_name = sni.unwrap_or(host).to_string();
            let server_name = rustls::pki_types::ServerName::try_from(sni_name.clone())
                .map_err(|_| anyhow!("invalid SNI name {sni_name:?}"))?;
            let connector = TlsConnector::from(tls_config());
            let tls = connector
                .connect(server_name, tcp)
                .await
                .with_context(|| format!("TLS handshake with {sni_name:?}"))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let mut ws = Self { stream };
        ws.handshake(host, path).await?;
        Ok(ws)
    }

    async fn handshake(&mut self, host: &str, path: &str) -> Result<()> {
        let key =
            base64::engine::general_purpose::STANDARD.encode(rand::thread_rng().gen::<[u8; 16]>());
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
        );
        self.stream
            .write_all(request.as_bytes())
            .await
            .context("send WebSocket upgrade")?;
        self.stream.flush().await.ok();

        let mut buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        loop {
            let n = self.stream.read(&mut byte).await?;
            if n == 0 {
                bail!("empty response to WebSocket upgrade");
            }
            buf.push(byte[0]);
            if buf.len() > MAX_HEADER_LEN {
                bail!("WebSocket upgrade response too large");
            }
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }

        let text = String::from_utf8_lossy(&buf);
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(0);
        if status == 101 {
            return Ok(());
        }

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        Err(anyhow!(WsHandshakeError { status, headers }))
    }

    pub async fn send_init(&mut self, data: &[u8]) -> Result<()> {
        Ok(timeout(Duration::from_secs(10), self.send_binary(data))
            .await
            .context("WS init send timed out")??)
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        write_frame(&mut self.stream, OP_BINARY, data).await?;
        self.stream.flush().await
    }

    pub fn into_split(self) -> (WsReader, Arc<Mutex<WsWriter>>) {
        let (read, write) = tokio::io::split(self.stream);
        let writer = Arc::new(Mutex::new(WsWriter { stream: write }));
        (
            WsReader {
                stream: read,
                frag: Vec::new(),
                writer: writer.clone(),
            },
            writer,
        )
    }
}

pub struct WsWriter {
    stream: WriteHalf<BoxedStream>,
}

impl WsWriter {
    pub async fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        write_frame(&mut self.stream, OP_BINARY, data).await?;
        self.stream.flush().await
    }

    pub async fn send_batch(&mut self, parts: &[Vec<u8>]) -> io::Result<()> {
        write_frames(&mut self.stream, OP_BINARY, parts).await?;
        self.stream.flush().await
    }

    pub async fn send_pong(&mut self, payload: &[u8]) -> io::Result<()> {
        write_frame(&mut self.stream, OP_PONG, payload).await?;
        self.stream.flush().await
    }

    pub async fn close(&mut self) {
        let _ = timeout(Duration::from_secs(2), async {
            let _ = write_frame(&mut self.stream, OP_CLOSE, &[]).await;
            let _ = self.stream.flush().await;
            let _ = self.stream.shutdown().await;
        })
        .await;
    }
}

pub struct WsReader {
    stream: ReadHalf<BoxedStream>,
    frag: Vec<u8>,
    writer: Arc<Mutex<WsWriter>>,
}

impl WsReader {
    pub async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let (opcode, fin, payload) = read_frame(&mut self.stream).await?;
            match opcode {
                OP_CLOSE => {
                    let _ = self.writer.lock().await.close().await;
                    return Ok(None);
                }
                OP_PING => {
                    let mut writer = self.writer.lock().await;
                    let _ = writer.send_pong(&payload).await;
                    continue;
                }
                OP_PONG => continue,
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if fin && self.frag.is_empty() {
                        return Ok(Some(payload));
                    }
                    self.frag.extend_from_slice(&payload);
                    if self.frag.len() > MAX_MESSAGE_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WS message too large",
                        ));
                    }
                    if fin {
                        return Ok(Some(std::mem::take(&mut self.frag)));
                    }
                }
                _ => continue,
            }
        }
    }
}

fn xor_mask(data: &mut [u8], mask: [u8; 4]) {
    for (index, byte) in data.iter_mut().enumerate() {
        *byte ^= mask[index & 3];
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    data: &[u8],
) -> io::Result<()> {
    const MASK_CHUNK: usize = 8 * 1024;

    let length = data.len();
    let mask: [u8; 4] = rand::thread_rng().gen();

    // Fixed-size header: 2..10 bytes of length plus the 4-byte mask.
    let mut header = [0u8; 14];
    header[0] = 0x80 | opcode;
    let mut header_len = 2;
    if length < 126 {
        header[1] = 0x80 | length as u8;
    } else if length < 65536 {
        header[1] = 0x80 | 126;
        header[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        header_len = 4;
    } else {
        header[1] = 0x80 | 127;
        header[2..10].copy_from_slice(&(length as u64).to_be_bytes());
        header_len = 10;
    }
    header[header_len..header_len + 4].copy_from_slice(&mask);
    header_len += 4;
    writer.write_all(&header[..header_len]).await?;

    if data.is_empty() {
        return Ok(());
    }
    // Mask in bounded stack chunks: no per-frame heap allocation and no
    // temporary copy of the whole payload.
    let mut masked = [0u8; MASK_CHUNK];
    for (index, chunk) in data.chunks(MASK_CHUNK).enumerate() {
        let base = index * MASK_CHUNK;
        for (offset, byte) in chunk.iter().enumerate() {
            masked[offset] = byte ^ mask[(base + offset) & 3];
        }
        writer.write_all(&masked[..chunk.len()]).await?;
    }
    Ok(())
}

async fn write_frames<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    parts: &[Vec<u8>],
) -> io::Result<()> {
    for part in parts {
        write_frame(writer, opcode, part).await?;
    }
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u8, bool, Vec<u8>)> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header).await?;
    let fin = header[0] & 0x80 != 0;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut length = (header[1] & 0x7f) as u64;

    if length == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await?;
        length = u16::from_be_bytes(ext) as u64;
    } else if length == 127 {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext).await?;
        length = u64::from_be_bytes(ext);
    }
    if length > MAX_MESSAGE_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WS frame too large",
        ));
    }

    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; length as usize];
    reader.read_exact(&mut payload).await?;
    if masked {
        xor_mask(&mut payload, mask);
    }
    Ok((opcode, fin, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn frame_roundtrip() {
        let (mut a, mut b) = duplex(64 * 1024);
        let payload = b"hello websocket".to_vec();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            write_frame(&mut a, OP_BINARY, &payload).await.unwrap();
        });
        let (opcode, fin, received) = read_frame(&mut b).await.unwrap();
        writer.await.unwrap();
        assert_eq!(opcode, OP_BINARY);
        assert!(fin);
        assert_eq!(received, expected);
    }

    #[tokio::test]
    #[ignore = "requires internet access"]
    async fn public_echo_roundtrip() {
        let mut conn = WsConn::connect(
            "ws.postman-echo.com",
            "ws.postman-echo.com",
            "/raw",
            None,
            true,
        )
        .await
        .unwrap();
        conn.send_binary(b"tg-ws-proxy").await.unwrap();
        let (mut reader, _writer) = conn.into_split();
        let reply = timeout(Duration::from_secs(10), reader.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"tg-ws-proxy");
    }
}
