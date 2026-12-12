use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::Rng;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_CCS: u8 = 0x14;
pub const TLS_RECORD_APPDATA: u8 = 0x17;

const CLIENT_RANDOM_OFFSET: usize = 11;
const CLIENT_RANDOM_LEN: usize = 32;
const SESSION_ID_OFFSET: usize = 44;
const SESSION_ID_LEN: usize = 32;
const TIMESTAMP_TOLERANCE: i64 = 120;

const EXT_KEY_SHARE: u16 = 0x0033;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519MLKEM768: u16 = 0x11ec;
const X25519_KEY_LEN: usize = 32;
const X25519MLKEM768_CLIENT_SHARE_LEN: usize = 1216;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const CIPHER_PREFERENCE: [u16; 3] = [0x1301, 0x1303, 0x1302];
const TLS_APPDATA_MAX: usize = 16384;
const FALLBACK_APPDATA_RANGE: (usize, usize) = (64, 160);
const SERVER_HELLO_DELAY_MS: (u64, u64) = (8, 24);

const REPLAY_WINDOW: Duration = Duration::from_secs(2 * 120 + 1);
const REPLAY_CACHE_SIZE: usize = 65536;

#[derive(Debug, Clone, Default)]
pub struct ClientHelloInfo {
    pub cipher_suites: HashSet<u16>,
    pub key_shares: HashMap<u16, usize>,
}

type ReplayEntries = (HashMap<[u8; 32], Instant>, VecDeque<([u8; 32], Instant)>);

pub struct ReplayCache {
    window: Duration,
    size: usize,
    entries: Mutex<ReplayEntries>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            window: REPLAY_WINDOW,
            size: REPLAY_CACHE_SIZE,
            entries: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    pub fn first_seen(&self, client_random: [u8; 32]) -> bool {
        let now = Instant::now();
        let mut guard = crate::util::lock(&self.entries);
        let (map, order) = &mut *guard;
        while let Some((key, expiry)) = order.front().copied() {
            if expiry <= now {
                order.pop_front();
                if map.get(&key).copied() == Some(expiry) {
                    map.remove(&key);
                }
            } else {
                break;
            }
        }
        if map.contains_key(&client_random) {
            return false;
        }
        if map.len() >= self.size {
            if let Some((key, _)) = order.pop_front() {
                map.remove(&key);
            }
        }
        let expiry = now + self.window;
        map.insert(client_random, expiry);
        order.push_back((client_random, expiry));
        true
    }
}

pub fn verify_client_hello(data: &[u8], secret: &[u8]) -> Option<([u8; 32], [u8; 32], u32)> {
    if data.len() < 43 || data[0] != TLS_RECORD_HANDSHAKE || data[5] != 0x01 {
        return None;
    }

    let mut client_random = [0u8; 32];
    client_random
        .copy_from_slice(&data[CLIENT_RANDOM_OFFSET..CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN]);

    let random_end = CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN;
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(&data[..CLIENT_RANDOM_OFFSET]);
    mac.update(&[0u8; CLIENT_RANDOM_LEN]);
    mac.update(&data[random_end..]);
    let expected = mac.finalize().into_bytes();

    let mut diff = 0u8;
    for index in 0..28 {
        diff |= expected[index] ^ client_random[index];
    }
    if diff != 0 {
        return None;
    }

    let mut ts_bytes = [0u8; 4];
    for index in 0..4 {
        ts_bytes[index] = client_random[28 + index] ^ expected[28 + index];
    }
    let timestamp = u32::from_le_bytes(ts_bytes);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if (now - timestamp as i64).abs() > TIMESTAMP_TOLERANCE {
        return None;
    }

    let mut session_id = [0u8; 32];
    if data.len() >= SESSION_ID_OFFSET + SESSION_ID_LEN && data[43] == 0x20 {
        session_id.copy_from_slice(&data[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN]);
    }

    Some((client_random, session_id, timestamp))
}

pub fn parse_client_hello(data: &[u8]) -> ClientHelloInfo {
    let mut info = ClientHelloInfo::default();
    let mut pos = 5 + 4 + 2 + CLIENT_RANDOM_LEN;
    if pos >= data.len() {
        return info;
    }
    pos += 1 + data[pos] as usize;
    if pos + 2 > data.len() {
        return info;
    }

    let suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let suites_end = pos.saturating_add(suites_len);
    if suites_end > data.len() {
        return info;
    }
    while pos + 2 <= suites_end {
        info.cipher_suites
            .insert(u16::from_be_bytes([data[pos], data[pos + 1]]));
        pos += 2;
    }

    if pos >= data.len() {
        return info;
    }
    pos += 1 + data[pos] as usize;
    if pos + 2 > data.len() {
        return info;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if ext_type == EXT_KEY_SHARE && pos + 2 <= ext_end {
            let shares_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            let shares_end = (pos + 2 + shares_len).min(ext_end);
            let mut off = pos + 2;
            while off + 4 <= shares_end {
                let group = u16::from_be_bytes([data[off], data[off + 1]]);
                let key_len = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
                off += 4 + key_len;
                if off <= shares_end {
                    info.key_shares.entry(group).or_insert(key_len);
                }
            }
        }
        pos = pos.saturating_add(ext_len);
    }

    info
}

fn select_cipher_suite(info: &ClientHelloInfo) -> u16 {
    for suite in CIPHER_PREFERENCE {
        if info.cipher_suites.contains(&suite) {
            return suite;
        }
    }
    CIPHER_PREFERENCE[0]
}

fn x25519_public_key() -> [u8; X25519_KEY_LEN] {
    let secret = StaticSecret::random_from_rng(OsRng);
    PublicKey::from(&secret).to_bytes()
}

fn server_key_share(info: &ClientHelloInfo) -> (u16, Vec<u8>) {
    if info.key_shares.get(&GROUP_X25519MLKEM768).copied() == Some(X25519MLKEM768_CLIENT_SHARE_LEN)
    {
        let mut exchange = vec![0u8; MLKEM768_CIPHERTEXT_LEN];
        rand::thread_rng().fill(&mut exchange[..]);
        exchange.extend_from_slice(&x25519_public_key());
        (GROUP_X25519MLKEM768, exchange)
    } else {
        (GROUP_X25519, x25519_public_key().to_vec())
    }
}

fn random_appdata_len() -> usize {
    rand::thread_rng().gen_range(FALLBACK_APPDATA_RANGE.0..=FALLBACK_APPDATA_RANGE.1)
}

pub fn build_server_hello(
    secret: &[u8],
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    info: &ClientHelloInfo,
) -> Vec<u8> {
    let (group, key_exchange) = server_key_share(info);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());

    extensions.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    extensions.extend_from_slice(&((4 + key_exchange.len()) as u16).to_be_bytes());
    extensions.extend_from_slice(&group.to_be_bytes());
    extensions.extend_from_slice(&(key_exchange.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&key_exchange);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&select_cipher_suite(info).to_be_bytes());
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = Vec::with_capacity(4 + body.len());
    message.push(0x02);
    let body_len = body.len() as u32;
    message.extend_from_slice(&body_len.to_be_bytes()[1..]);
    message.extend_from_slice(&body);

    let mut server_hello = Vec::with_capacity(5 + message.len());
    server_hello.push(TLS_RECORD_HANDSHAKE);
    server_hello.extend_from_slice(&[0x03, 0x03]);
    server_hello.extend_from_slice(&(message.len() as u16).to_be_bytes());
    server_hello.extend_from_slice(&message);

    let appdata_len = random_appdata_len();
    let mut appdata = vec![0u8; appdata_len];
    rand::thread_rng().fill(&mut appdata[..]);
    let mut app_record = Vec::with_capacity(5 + appdata.len());
    app_record.push(TLS_RECORD_APPDATA);
    app_record.extend_from_slice(&[0x03, 0x03]);
    app_record.extend_from_slice(&(appdata.len() as u16).to_be_bytes());
    app_record.extend_from_slice(&appdata);

    let ccs = [TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01];

    let mut response = Vec::new();
    response.extend_from_slice(&server_hello);
    response.extend_from_slice(&ccs);
    response.extend_from_slice(&app_record);

    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(client_random);
    mac.update(&response);
    let server_random = mac.finalize().into_bytes();

    response[11..43].copy_from_slice(&server_random);
    response
}

pub fn server_hello_delay() -> Duration {
    Duration::from_millis(
        rand::thread_rng().gen_range(SERVER_HELLO_DELAY_MS.0..=SERVER_HELLO_DELAY_MS.1),
    )
}

pub fn wrap_tls_records(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + (data.len() / TLS_APPDATA_MAX + 1) * 5);
    for chunk in data.chunks(TLS_APPDATA_MAX) {
        out.push(TLS_RECORD_APPDATA);
        out.extend_from_slice(&[0x03, 0x03]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

pub async fn read_fake_tls_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    want: usize,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::with_capacity(want);
    while out.len() < want {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        let record_type = header[0];
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if record_type == TLS_RECORD_CCS {
            if len > 0 {
                let mut discard = vec![0u8; len];
                stream.read_exact(&mut discard).await?;
            }
            continue;
        }
        if record_type != TLS_RECORD_APPDATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected TLS record type",
            ));
        }
        // Read straight into the output buffer to avoid a temporary per record.
        let start = out.len();
        out.resize(start + len, 0);
        stream.read_exact(&mut out[start..]).await?;
    }
    let extra = out.split_off(want);
    Ok((out, extra))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_hello(secret: &[u8]) -> ([u8; 32], Vec<u8>) {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]); // random placeholder
        body.push(32);
        let session_id = [7u8; 32];
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&0u16.to_be_bytes());

        let mut record = Vec::new();
        record.push(TLS_RECORD_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        record.push(0x01);
        record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        record.extend_from_slice(&body);

        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(&record);
        let expected = mac.finalize().into_bytes();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        record[11..39].copy_from_slice(&expected[..28]);
        let ts = timestamp.to_le_bytes();
        for index in 0..4 {
            record[39 + index] = ts[index] ^ expected[28 + index];
        }
        let mut random = [0u8; 32];
        random.copy_from_slice(&record[11..43]);
        (random, record)
    }

    #[test]
    fn client_hello_verification_and_server_hello() {
        let secret = b"0123456789abcdef";
        let (client_random, hello) = make_client_hello(secret);
        let verified = verify_client_hello(&hello, secret).unwrap();
        assert_eq!(verified.0, client_random);
        assert_eq!(verified.1, [7u8; 32]);
        assert!(verify_client_hello(&hello, b"wrong-secret").is_none());

        let info = parse_client_hello(&hello);
        assert!(info.cipher_suites.contains(&0x1301));
        let response = build_server_hello(secret, &client_random, &[7u8; 32], &info);
        assert_eq!(response[0], TLS_RECORD_HANDSHAKE);
        assert!(response
            .windows(6)
            .any(|window| window == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]));
        assert!(response.contains(&TLS_RECORD_APPDATA));

        let mut zeroed = response.clone();
        zeroed[11..43].fill(0);
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(&client_random);
        mac.update(&zeroed);
        let expected = mac.finalize().into_bytes();
        assert_eq!(&response[11..43], &expected[..]);
    }

    #[test]
    fn replay_cache_rejects_duplicates() {
        let cache = ReplayCache::new();
        assert!(cache.first_seen([1u8; 32]));
        assert!(!cache.first_seen([1u8; 32]));
        assert!(cache.first_seen([2u8; 32]));
    }
}
