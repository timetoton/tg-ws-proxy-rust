use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::timeout;

use crate::config::HANDSHAKE_LEN;
use crate::fake_tls::{
    build_server_hello, parse_client_hello, read_fake_tls_exact, server_hello_delay,
    verify_client_hello, wrap_tls_records, ReplayCache, TLS_RECORD_APPDATA, TLS_RECORD_CCS,
    TLS_RECORD_HANDSHAKE,
};
use crate::ws::BoxedStream;

const INIT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROXY_HEADER: usize = 8192;

pub enum Initial {
    Handshake {
        handshake: [u8; HANDSHAKE_LEN],
        leftover: Vec<u8>,
        fake_tls: bool,
    },
    Mask {
        initial_data: Vec<u8>,
    },
    Redirect,
    EarlyEof,
}

async fn read_proxy_header(stream: &mut BoxedStream) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Ok(None);
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if line.len() > MAX_PROXY_HEADER {
            return Ok(None);
        }
    }
    Ok(Some(String::from_utf8_lossy(&line).trim().to_string()))
}

pub async fn read_initial(
    stream: &mut BoxedStream,
    secret: &[u8],
    masking_domain: Option<&str>,
    proxy_protocol: bool,
    replay: &ReplayCache,
) -> io::Result<Initial> {
    if proxy_protocol {
        match timeout(INIT_TIMEOUT, read_proxy_header(stream)).await {
            Ok(Ok(Some(line))) => {
                if !line.starts_with("PROXY ") {
                    log::debug!("expected PROXY header, got: {line:?}");
                }
            }
            _ => return Ok(Initial::EarlyEof),
        }
    }

    let mut first = [0u8; 1];
    let read = timeout(INIT_TIMEOUT, stream.read_exact(&mut first)).await;
    match read {
        Ok(Ok(_)) => {}
        _ => return Ok(Initial::EarlyEof),
    }

    if first[0] == TLS_RECORD_HANDSHAKE && masking_domain.is_some() {
        let mut rest = [0u8; 4];
        if timeout(INIT_TIMEOUT, stream.read_exact(&mut rest))
            .await
            .is_err()
        {
            return Ok(Initial::EarlyEof);
        }
        let record_len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let mut body = vec![0u8; record_len];
        if timeout(INIT_TIMEOUT, stream.read_exact(&mut body))
            .await
            .is_err()
        {
            return Ok(Initial::EarlyEof);
        }

        let mut client_hello = Vec::with_capacity(5 + body.len());
        client_hello.push(first[0]);
        client_hello.extend_from_slice(&rest);
        client_hello.extend_from_slice(&body);

        let verified = verify_client_hello(&client_hello, secret);
        let replayed = verified
            .as_ref()
            .map(|(random, _, _)| !replay.first_seen(*random))
            .unwrap_or(false);

        if verified.is_none() || replayed {
            log::debug!(
                "Fake TLS {} (size={} rec={}) -> masking",
                if replayed {
                    "hello replayed"
                } else {
                    "verify failed"
                },
                client_hello.len(),
                record_len
            );
            return Ok(Initial::Mask {
                initial_data: client_hello,
            });
        }

        let (client_random, session_id, ts) = verified.unwrap();
        log::debug!("Fake TLS handshake ok (ts={ts})");
        let info = parse_client_hello(&client_hello);
        let server_hello = build_server_hello(secret, &client_random, &session_id, &info);
        tokio::time::sleep(server_hello_delay()).await;
        stream.write_all(&server_hello).await?;
        stream.flush().await?;

        let result = timeout(INIT_TIMEOUT, read_fake_tls_exact(stream, HANDSHAKE_LEN)).await;
        let (handshake_bytes, leftover) = match result {
            Ok(Ok(value)) => value,
            _ => return Ok(Initial::EarlyEof),
        };
        let handshake: [u8; HANDSHAKE_LEN] = handshake_bytes.try_into().unwrap();
        return Ok(Initial::Handshake {
            handshake,
            leftover,
            fake_tls: true,
        });
    }

    if masking_domain.is_some() {
        log::debug!("non-TLS byte 0x{:02X} -> HTTP redirect", first[0]);
        return Ok(Initial::Redirect);
    }

    let mut rest = vec![0u8; HANDSHAKE_LEN - 1];
    if timeout(INIT_TIMEOUT, stream.read_exact(&mut rest))
        .await
        .is_err()
    {
        return Ok(Initial::EarlyEof);
    }
    let mut handshake = [0u8; HANDSHAKE_LEN];
    handshake[0] = first[0];
    handshake[1..].copy_from_slice(&rest);
    Ok(Initial::Handshake {
        handshake,
        leftover: Vec::new(),
        fake_tls: false,
    })
}

pub struct ClientReader {
    inner: ReadHalf<BoxedStream>,
    fake_tls: bool,
    pending: Vec<u8>,
    record_left: usize,
}

impl ClientReader {
    pub fn new(inner: ReadHalf<BoxedStream>, fake_tls: bool, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            fake_tls,
            pending: leftover,
            record_left: 0,
        }
    }

    pub async fn read_chunk(&mut self) -> io::Result<Vec<u8>> {
        if !self.pending.is_empty() {
            return Ok(std::mem::take(&mut self.pending));
        }
        if !self.fake_tls {
            let mut buf = vec![0u8; 65536];
            let n = self.inner.read(&mut buf).await?;
            buf.truncate(n);
            return Ok(buf);
        }

        loop {
            if self.record_left > 0 {
                let want = self.record_left.min(65536);
                let mut buf = vec![0u8; want];
                let n = self.inner.read(&mut buf).await?;
                if n == 0 {
                    return Ok(Vec::new());
                }
                self.record_left -= n;
                buf.truncate(n);
                return Ok(buf);
            }

            let mut header = [0u8; 5];
            match self.inner.read_exact(&mut header).await {
                Ok(_) => {}
                Err(exc) if exc.kind() == io::ErrorKind::UnexpectedEof => return Ok(Vec::new()),
                Err(exc) => return Err(exc),
            }
            let record_type = header[0];
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if record_type == TLS_RECORD_CCS {
                if len > 0 {
                    let mut discard = vec![0u8; len];
                    self.inner.read_exact(&mut discard).await?;
                }
                continue;
            }
            if record_type != TLS_RECORD_APPDATA {
                return Ok(Vec::new());
            }
            if len == 0 {
                continue;
            }
            let want = len.min(65536);
            let mut body = vec![0u8; want];
            let n = self.inner.read(&mut body).await?;
            if n == 0 {
                return Ok(Vec::new());
            }
            self.record_left = len.saturating_sub(n);
            body.truncate(n);
            return Ok(body);
        }
    }

    pub async fn read_exact_raw(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let chunk = self.read_chunk().await?;
            if chunk.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client disconnected",
                ));
            }
            let need = n - out.len();
            if chunk.len() > need {
                out.extend_from_slice(&chunk[..need]);
                self.pending.extend_from_slice(&chunk[need..]);
            } else {
                out.extend_from_slice(&chunk);
            }
        }
        Ok(out)
    }
}

pub struct ClientWriter {
    inner: WriteHalf<BoxedStream>,
    fake_tls: bool,
}

impl ClientWriter {
    pub fn new(inner: WriteHalf<BoxedStream>, fake_tls: bool) -> Self {
        Self { inner, fake_tls }
    }

    pub async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        if self.fake_tls {
            let wrapped = wrap_tls_records(data);
            self.inner.write_all(&wrapped).await?;
            self.inner.flush().await
        } else {
            self.inner.write_all(data).await?;
            self.inner.flush().await
        }
    }

    pub async fn shutdown(&mut self) {
        let _ = self.inner.shutdown().await;
    }
}
