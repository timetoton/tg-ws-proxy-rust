use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes::cipher::StreamCipher;
use anyhow::{anyhow, bail, Result};
use reqwest::{header, Client, StatusCode, Version};
use tokio::sync::{mpsc, Semaphore};

use crate::client::{ClientReader, ClientWriter};
use crate::config::*;
use crate::crypto::{encode_reply, AesCtr};
use crate::stats::Stats;

const MAX_PACKET: usize = 4 * 1024 * 1024;
const MAX_PLAIN_PADDING: usize = 256;
const DOMAIN_COOLDOWN: Duration = Duration::from_secs(30);
const SETUP_TIMEOUT: Duration = Duration::from_secs(8);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(65);
const MAX_INFLIGHT: usize = 16;

pub struct H2Pool {
    enabled: bool,
    client: Client,
    failed_until: Mutex<HashMap<String, Instant>>,
}

impl H2Pool {
    pub fn new(enabled: bool) -> Result<Self> {
        let client = Client::builder()
            .use_rustls_tls()
            .http2_adaptive_window(true)
            .pool_max_idle_per_host(8)
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .build()?;
        Ok(Self {
            enabled,
            client,
            failed_until: Mutex::new(HashMap::new()),
        })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub async fn open(
        &self,
        domains: Vec<String>,
        dc: i32,
        label: &str,
    ) -> Option<(H2Channel, String)> {
        if !self.enabled {
            return None;
        }
        match tokio::time::timeout(SETUP_TIMEOUT, self.open_inner(domains, dc, label)).await {
            Ok(result) => result,
            Err(_) => {
                log::warn!("[{label}] H2 DC{dc} setup timed out");
                None
            }
        }
    }

    async fn open_inner(
        &self,
        domains: Vec<String>,
        dc: i32,
        label: &str,
    ) -> Option<(H2Channel, String)> {
        for base in domains {
            let host = format!("kws{dc}.{base}");
            {
                let failed = self.failed_until.lock().unwrap();
                if failed
                    .get(&host)
                    .is_some_and(|until| Instant::now() < *until)
                {
                    continue;
                }
            }

            let url = format!("https://{host}/api");
            match self
                .client
                .head(&url)
                .timeout(Duration::from_secs(8))
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status();
                    let version = response.version();
                    if version != Version::HTTP_2
                        || !(status.is_success()
                            || status == StatusCode::METHOD_NOT_ALLOWED
                            || status == StatusCode::NOT_IMPLEMENTED)
                    {
                        log::warn!(
                            "[{label}] H2 preflight failed host={host}: HTTP {} {:?}",
                            status.as_u16(),
                            version
                        );
                        self.failed_until
                            .lock()
                            .unwrap()
                            .insert(host, Instant::now() + DOMAIN_COOLDOWN);
                        continue;
                    }
                }
                Err(exc) => {
                    log::warn!("[{label}] H2 preflight failed host={host}: {exc}");
                    self.failed_until
                        .lock()
                        .unwrap()
                        .insert(host, Instant::now() + DOMAIN_COOLDOWN);
                    continue;
                }
            }

            log::info!("[{label}] ROUTE DC{dc} media -> H2 host={host}");
            return Some((
                H2Channel {
                    client: self.client.clone(),
                    url: format!("https://{host}/api"),
                    label: label.to_string(),
                },
                base,
            ));
        }
        log::debug!("[{label}] H2 DC{dc} unavailable; using WS");
        None
    }
}

#[derive(Clone)]
pub struct H2Channel {
    client: Client,
    url: String,
    label: String,
}

impl H2Channel {
    pub async fn send(&self, body: Vec<u8>) -> Reply {
        match self
            .client
            .post(&self.url)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::ACCEPT_ENCODING, "identity")
            .body(body)
            .send()
            .await
        {
            Ok(response) => {
                let status = response.status();
                let version = response.version();
                if status == StatusCode::FORBIDDEN
                    || status == StatusCode::NOT_FOUND
                    || status == StatusCode::TOO_MANY_REQUESTS
                {
                    return Reply::ErrorCode(-(status.as_u16() as i32));
                }
                if status.as_u16() == 444 {
                    return Reply::ErrorCode(-444);
                }
                if !status.is_success() {
                    return Reply::Fatal(format!(
                        "CF /api HTTP {} cf_ray={}",
                        status.as_u16(),
                        response
                            .headers()
                            .get("cf-ray")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("-")
                    ));
                }
                if version != Version::HTTP_2 {
                    return Reply::Fatal(format!("CF /api downgraded to {version:?}"));
                }
                if let Some(content_type) = response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                {
                    if content_type.to_ascii_lowercase().contains("text/html") {
                        return Reply::Fatal(
                            "CF /api returned HTML instead of MTProto".to_string(),
                        );
                    }
                }
                match response.bytes().await {
                    Ok(bytes) => {
                        if bytes.len() > MAX_PACKET || bytes.len() % 4 != 0 {
                            return Reply::Fatal(
                                "CF /api response is not an aligned MTProto packet".to_string(),
                            );
                        }
                        if bytes.len() == 4 {
                            let code = i32::from_le_bytes(bytes[..4].try_into().unwrap());
                            if code < 0 {
                                return Reply::ErrorCode(code);
                            }
                        }
                        Reply::Data(bytes.to_vec())
                    }
                    Err(exc) => Reply::Fatal(format!("read CF /api response: {exc}")),
                }
            }
            Err(exc) => Reply::Fatal(format!("CF /api request failed: {exc}")),
        }
    }
}

pub enum Reply {
    Data(Vec<u8>),
    ErrorCode(i32),
    Fatal(String),
}

async fn plain(
    reader: &mut ClientReader,
    decryptor: &mut AesCtr,
    count: usize,
) -> std::io::Result<Vec<u8>> {
    let mut data = reader.read_exact_raw(count).await?;
    decryptor.apply_keystream(&mut data);
    Ok(data)
}

pub async fn read_packet(
    reader: &mut ClientReader,
    decryptor: &mut AesCtr,
    tag: [u8; 4],
) -> Result<(Vec<u8>, bool)> {
    let (quick, length) = if tag == PROTO_TAG_ABRIDGED {
        let first = plain(reader, decryptor, 1).await?[0];
        let quick = first & 0x80 != 0;
        let mut words = (first & 0x7f) as usize;
        if words == 0x7f {
            let ext = plain(reader, decryptor, 3).await?;
            words = u32::from_le_bytes([ext[0], ext[1], ext[2], 0]) as usize;
        }
        (quick, words * 4)
    } else {
        let raw = plain(reader, decryptor, 4).await?;
        let value = u32::from_le_bytes(raw.try_into().unwrap());
        (value & 0x8000_0000 != 0, (value & 0x7fff_ffff) as usize)
    };

    let padding_limit = if tag == PROTO_TAG_SECURE {
        MAX_PLAIN_PADDING
    } else {
        0
    };
    if length < 24 || length > MAX_PACKET + padding_limit {
        bail!("native packet length outside supported range: {length}");
    }

    let mut body = plain(reader, decryptor, length).await?;
    if tag == PROTO_TAG_SECURE {
        let (packet_length, max_padding) = if body[..8] == [0u8; 8] {
            (
                20 + u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize,
                MAX_PLAIN_PADDING,
            )
        } else {
            (24 + ((length - 24) / 16) * 16, 15)
        };
        let padding = length - packet_length;
        if packet_length < 24 || packet_length > length || padding > max_padding {
            bail!(
                "invalid padded native packet: frame={length} packet={packet_length} padding={padding} limit={max_padding}"
            );
        }
        body.truncate(packet_length);
    }

    if body.len() % 4 != 0 || body.len() > MAX_PACKET {
        bail!("invalid native packet alignment or size");
    }
    Ok((body, quick))
}

pub async fn bridge_h2(
    reader: &mut ClientReader,
    writer: &mut ClientWriter,
    channel: H2Channel,
    mut decryptor: AesCtr,
    mut encryptor: AesCtr,
    tag: [u8; 4],
    stats: Arc<Stats>,
) -> Result<()> {
    let (reply_tx, mut reply_rx) = mpsc::channel::<Reply>(64);
    let semaphore = Arc::new(Semaphore::new(MAX_INFLIGHT));

    let upload = async {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let (body, _quick) = match read_packet(reader, &mut decryptor, tag).await {
                Ok(packet) => packet,
                Err(exc) if exc.downcast_ref::<std::io::Error>().is_some() => break,
                Err(exc) => {
                    let message = exc.to_string();
                    if message.contains("client disconnected") {
                        break;
                    }
                    return Err(exc);
                }
            };
            stats.add(&stats.bytes_up, body.len() as u64);
            stats.inc(&stats.h2_requests);

            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("H2 bridge stopped"))?;
            let channel = channel.clone();
            let reply_tx = reply_tx.clone();
            let body_len = body.len();
            tasks.spawn(async move {
                let _permit = permit;
                let reply = channel.send(body).await;
                let _ = (body_len, reply_tx.send(reply).await);
            });
            while tasks.try_join_next().is_some() {}
        }
        drop(reply_tx);
        while tasks.join_next().await.is_some() {}
        Ok::<(), anyhow::Error>(())
    };

    let download = async {
        while let Some(reply) = reply_rx.recv().await {
            match reply {
                Reply::Data(body) => {
                    let mut encoded = encode_reply(&body, tag);
                    if encoded.is_empty() {
                        continue;
                    }
                    encryptor.apply_keystream(&mut encoded);
                    writer.write_chunk(&encoded).await?;
                    stats.add(&stats.bytes_down, body.len() as u64);
                }
                Reply::ErrorCode(code) => {
                    let mut encoded = encode_reply(&code.to_le_bytes(), tag);
                    encryptor.apply_keystream(&mut encoded);
                    writer.write_chunk(&encoded).await?;
                    stats.add(&stats.bytes_down, 4);
                    break;
                }
                Reply::Fatal(message) => {
                    stats.inc(&stats.h2_errors);
                    return Err(anyhow!("[{label}] {message}", label = channel.label));
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    tokio::select! {
        result = upload => result?,
        result = download => result?,
    }

    writer.shutdown().await;
    Ok(())
}
