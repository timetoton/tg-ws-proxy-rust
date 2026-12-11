use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use log::{info, warn};
use rand::seq::SliceRandom;
use rand::Rng;
use reqwest::Client;

pub const HANDSHAKE_LEN: usize = 64;
pub const SKIP_LEN: usize = 8;
pub const PREKEY_LEN: usize = 32;
pub const IV_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const PROTO_TAG_POS: usize = 56;
pub const DC_IDX_POS: usize = 60;
pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];

pub const PROTO_ABRIDGED_INT: u32 = 0xefef_efef;
pub const PROTO_INTERMEDIATE_INT: u32 = 0xeeee_eeee;
pub const PROTO_PADDED_INTERMEDIATE_INT: u32 = 0xdddd_dddd;

pub const RESERVED_STARTS: [[u8; 4]; 7] = [
    *b"HEAD",
    *b"POST",
    *b"GET ",
    [0xee, 0xee, 0xee, 0xee],
    [0xdd, 0xdd, 0xdd, 0xdd],
    [0x16, 0x03, 0x01, 0x02],
    *b"OPTI",
];

pub const DC_DEFAULT_IPS: &[(i32, &str)] = &[
    (1, "149.154.175.50"),
    (2, "149.154.167.51"),
    (3, "149.154.175.100"),
    (4, "149.154.167.91"),
    (5, "149.154.171.5"),
    (203, "91.105.192.100"),
];

pub const DC_TEST_IPS: &[(i32, &str)] = &[
    (1, "149.154.175.10"),
    (2, "149.154.167.40"),
    (3, "149.154.175.117"),
];

pub const WS_PATH: &str = "/apiws";
pub const WS_PATH_TEST: &str = "/apiws_test";

pub fn dc_default_ip(dc: i32) -> Option<&'static str> {
    DC_DEFAULT_IPS
        .iter()
        .find(|(id, _)| *id == dc)
        .map(|(_, ip)| *ip)
}

pub fn dc_test_ip(dc: i32) -> Option<&'static str> {
    DC_TEST_IPS
        .iter()
        .find(|(id, _)| *id == dc)
        .map(|(_, ip)| *ip)
}

pub fn ws_domains(dc: i32, is_media: bool) -> Vec<String> {
    let dc = if dc == 203 { 2 } else { dc };
    if is_media {
        vec![
            format!("kws{dc}-1.web.telegram.org"),
            format!("kws{dc}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{dc}.web.telegram.org")]
    }
}

const CFPROXY_DOMAINS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";

const CFPROXY_ENC: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

fn decode_cf_domain(s: &str) -> String {
    if !s.ends_with(".com") {
        return s.to_string();
    }
    let prefix = &s[..s.len() - 4];
    let shift = prefix.chars().filter(|c| c.is_ascii_alphabetic()).count() as u8;
    let mut out = String::with_capacity(prefix.len() + 6);
    for c in prefix.chars() {
        if c.is_ascii_alphabetic() {
            let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
            let value = ((c as u8 - base) as i32 - shift as i32).rem_euclid(26) as u8;
            out.push((value + base) as char);
        } else {
            out.push(c);
        }
    }
    out.push_str(".co.uk");
    out
}

pub fn default_cfproxy_domains() -> Vec<String> {
    CFPROXY_ENC
        .iter()
        .map(|domain| decode_cf_domain(domain))
        .collect()
}

pub fn coerce_domain_list(value: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for entry in value {
        for item in entry.split([' ', ',', ';', '\t', '\r', '\n']) {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let key = item.to_ascii_lowercase();
            if seen.insert(key) {
                result.push(item.to_string());
            }
        }
    }
    result
}

pub fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    let tld = labels.last().unwrap();
    tld.len() >= 2 && tld.chars().any(|c| c.is_ascii_alphabetic())
}

pub fn normalize_domain_pool(domains: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for domain in domains {
        let item = domain.trim().to_ascii_lowercase();
        if !is_valid_domain(&item) {
            continue;
        }
        if seen.insert(item.clone()) {
            result.push(item);
        }
    }
    result
}

pub async fn fetch_cfproxy_domains(client: &Client) -> Option<Vec<String>> {
    let url = format!(
        "{CFPROXY_DOMAINS_URL}?{}",
        (0..7)
            .map(|_| {
                let c = rand::thread_rng().gen_range(b'a'..=b'z');
                c as char
            })
            .collect::<String>()
    );

    let text = match client
        .get(url)
        .header(reqwest::header::USER_AGENT, "tg-ws-proxy")
        .timeout(Duration::from_secs(10))
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => match response.text().await {
            Ok(text) => text,
            Err(exc) => {
                warn!("Failed to fetch CF proxy domain list: {exc}");
                return None;
            }
        },
        Ok(response) => {
            warn!(
                "Failed to fetch CF proxy domain list: HTTP {}",
                response.status()
            );
            return None;
        }
        Err(exc) => {
            warn!("Failed to fetch CF proxy domain list: {exc}");
            return None;
        }
    };

    let fetched: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(decode_cf_domain)
        .collect();
    let pool = normalize_domain_pool(&fetched);
    if pool.len() >= 3 {
        info!(
            "CF proxy domain pool updated from GitHub ({} domains)",
            pool.len()
        );
        Some(pool)
    } else if fetched.is_empty() {
        warn!("CF proxy domain refresh failed or empty response; keeping current domain pool");
        None
    } else {
        warn!(
            "Ignoring fetched CF proxy domains due to low-quality payload (total={}, valid={}, required>=3); keeping current domain pool",
            fetched.len(),
            pool.len()
        );
        None
    }
}

#[derive(Debug, Clone)]
pub struct Balancer {
    pub domains: Vec<String>,
    dc_to_domain: HashMap<i32, String>,
}

impl Balancer {
    pub fn new(domains: Vec<String>) -> Self {
        let mut balancer = Self {
            domains: Vec::new(),
            dc_to_domain: HashMap::new(),
        };
        balancer.update_domains_list(domains);
        balancer
    }

    pub fn update_domains_list(&mut self, domains: Vec<String>) {
        self.domains = domains;
        self.dc_to_domain.clear();
        if self.domains.is_empty() {
            return;
        }
        for dc in [1, 2, 3, 4, 5, 203] {
            self.dc_to_domain.insert(
                dc,
                self.domains
                    .choose(&mut rand::thread_rng())
                    .unwrap()
                    .clone(),
            );
        }
    }

    pub fn update_domain_for_dc(&mut self, dc: i32, domain: &str) -> bool {
        if self.dc_to_domain.get(&dc).map(String::as_str) == Some(domain) {
            return false;
        }
        self.dc_to_domain.insert(dc, domain.to_string());
        true
    }

    pub fn get_domains_for_dc(&self, dc: i32) -> Vec<String> {
        let mut result = Vec::with_capacity(self.domains.len() + 1);
        let current = self.dc_to_domain.get(&dc).cloned();
        if let Some(current) = current {
            result.push(current);
        }
        let mut shuffled = self.domains.clone();
        shuffled.shuffle(&mut rand::thread_rng());
        for domain in shuffled {
            if Some(domain.as_str()) != result.first().map(String::as_str) {
                result.push(domain);
            }
        }
        result
    }
}

#[derive(Parser, Debug)]
#[command(about = "Telegram MTProto WebSocket Bridge Proxy", version)]
pub struct Args {
    #[arg(long, default_value_t = 1443, help = "Listen port (default 1443)")]
    pub port: u16,

    #[arg(
        long,
        default_value = "127.0.0.1",
        help = "Listen host (default 127.0.0.1)"
    )]
    pub host: String,

    #[arg(
        long,
        help = "MTProto proxy secret (32 hex chars). Auto-generated if not provided."
    )]
    pub secret: Option<String>,

    #[arg(
        long = "dc-ip",
        value_name = "DC:IP",
        action = clap::ArgAction::Append,
        num_args = 0..=1,
        default_missing_value = "",
        help = "Target IP for a DC, e.g. --dc-ip 2:149.154.167.220 (bare --dc-ip clears direct WS)"
    )]
    pub dc_ip: Vec<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Config file (default: $XDG_CONFIG_HOME/tg-ws-proxy/config.toml)"
    )]
    pub config: Option<String>,

    #[arg(
        long = "no-auto-dc",
        help = "Do not auto-discover DC WebSocket IPs via DNS for DCs without --dc-ip"
    )]
    pub no_auto_dc: bool,

    #[arg(short, long, help = "Debug logging")]
    pub verbose: bool,

    #[arg(
        long,
        value_name = "PATH",
        help = "Log to file with rotation (default: stderr only)"
    )]
    pub log_file: Option<String>,

    #[arg(
        long,
        default_value_t = 5.0,
        value_name = "MB",
        help = "Max log file size in MB before rotation (default 5)"
    )]
    pub log_max_mb: f64,

    #[arg(
        long,
        default_value_t = 1,
        value_name = "N",
        help = "Number of rotated log files to keep (min 1)"
    )]
    pub log_backups: usize,

    #[arg(
        long,
        default_value_t = 256,
        value_name = "KB",
        help = "Socket send/recv buffer size in KB (default 256)"
    )]
    pub buf_kb: usize,

    #[arg(
        long,
        default_value_t = 4,
        value_name = "N",
        help = "WS connection pool size per DC (default 4, 0 disables direct WS)"
    )]
    pub pool_size: usize,

    #[arg(
        long = "cfproxy-domain",
        value_name = "DOMAIN",
        action = clap::ArgAction::Append,
        help = "User defined Cloudflare-proxied domain for H2 media and WS fallback"
    )]
    pub cfproxy_domain: Vec<String>,

    #[arg(
        long = "cfproxy-worker-domain",
        value_name = "DOMAIN",
        action = clap::ArgAction::Append,
        help = "Cloudflare Worker domain for WS fallback"
    )]
    pub cfproxy_worker_domain: Vec<String>,

    #[arg(
        long = "no-h2",
        help = "Disable HTTP/2 multiplexing for CF media (enabled by default)"
    )]
    pub no_h2: bool,

    #[arg(long = "cfproxy-h2-media", hide = true)]
    pub cfproxy_h2_media: bool,

    #[arg(long = "no-cfproxy", help = "Disable Cloudflare proxy fallback")]
    pub no_cfproxy: bool,

    #[arg(
        long = "no-secure",
        help = "Use 80 port for CF-proxy and CF-worker connections"
    )]
    pub no_secure: bool,

    #[arg(
        long = "fake-tls-domain",
        default_value = "",
        value_name = "DOMAIN",
        help = "Enable Fake TLS (ee-secret) masking with the given SNI domain"
    )]
    pub fake_tls_domain: String,

    #[arg(
        long = "force-test-dc",
        help = "Force ALL traffic to Telegram TEST datacenters"
    )]
    pub force_test_dc: bool,

    #[arg(long = "proxy-protocol", help = "Accept PROXY protocol v1 header")]
    pub proxy_protocol: bool,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub host: String,
    pub secret: Vec<u8>,
    pub secret_hex: String,
    pub config_path: PathBuf,
    pub auto_dc: bool,
    pub dc_redirects: HashMap<i32, String>,
    #[allow(dead_code)]
    pub buffer_size: usize,
    pub pool_size: usize,
    pub fallback_cfproxy: bool,
    pub cfproxy_user_domains: Vec<String>,
    pub cfproxy_worker_domains: Vec<String>,
    pub cfproxy_h2_media: bool,
    pub disable_secure: bool,
    pub fake_tls_domain: String,
    pub proxy_protocol: bool,
    pub force_test_dc: bool,
    pub verbose: bool,
    pub log_file: Option<String>,
    pub log_max_mb: f64,
    pub log_backups: usize,
}

impl Config {
    pub fn from_args() -> Result<Self> {
        let args = Args::parse();

        let dc_redirects = parse_dc_ip_list(&args.dc_ip)?;
        let config_path = args
            .config
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(default_config_path);

        let stored_secret = read_secret(&config_path);
        let secret_hex = match args.secret {
            Some(secret) => {
                let secret = validate_secret(&secret)?;
                if stored_secret.as_deref() != Some(secret.as_str()) {
                    write_secret(&config_path, &secret).with_context(|| {
                        format!("cannot save secret to {}", config_path.display())
                    })?;
                    info!("Secret saved to {}", config_path.display());
                }
                secret
            }
            None => match stored_secret.filter(|secret| is_valid_secret(secret)) {
                Some(secret) => secret.to_ascii_lowercase(),
                None => {
                    let secret = hex::encode(rand::thread_rng().gen::<[u8; 16]>());
                    write_secret(&config_path, &secret).with_context(|| {
                        format!("cannot save generated secret to {}", config_path.display())
                    })?;
                    info!("Generated secret saved to {}", config_path.display());
                    secret
                }
            },
        };
        let secret = hex::decode(&secret_hex).context("invalid secret")?;

        Ok(Self {
            port: args.port,
            host: args.host,
            secret,
            secret_hex,
            config_path,
            auto_dc: !args.no_auto_dc && !args.dc_ip.iter().any(String::is_empty),
            dc_redirects,
            buffer_size: args.buf_kb.max(4) * 1024,
            pool_size: args.pool_size,
            fallback_cfproxy: !args.no_cfproxy,
            cfproxy_user_domains: coerce_domain_list(&args.cfproxy_domain),
            cfproxy_worker_domains: coerce_domain_list(&args.cfproxy_worker_domain),
            cfproxy_h2_media: !args.no_h2,
            disable_secure: args.no_secure,
            fake_tls_domain: args.fake_tls_domain.trim().to_string(),
            proxy_protocol: args.proxy_protocol,
            force_test_dc: args.force_test_dc,
            verbose: args.verbose,
            log_file: args.log_file,
            log_max_mb: args.log_max_mb,
            log_backups: args.log_backups.max(1),
        })
    }

    pub fn h2_enabled(&self) -> bool {
        self.cfproxy_h2_media
            && self.fallback_cfproxy
            && !self.disable_secure
            && !self.force_test_dc
    }
}

pub fn parse_dc_ip_list(entries: &[String]) -> Result<HashMap<i32, String>> {
    let defaults = || {
        let mut result = HashMap::new();
        result.insert(2, "149.154.167.220".to_string());
        result.insert(4, "149.154.167.220".to_string());
        result
    };

    if entries.is_empty() {
        return Ok(defaults());
    }
    if entries.iter().any(String::is_empty) {
        return Ok(HashMap::new());
    }

    let mut result = HashMap::new();
    for entry in entries {
        let Some((dc, ip)) = entry.split_once(':') else {
            bail!("Invalid --dc-ip format {entry:?}, expected DC:IP");
        };
        let dc: i32 = dc
            .parse()
            .with_context(|| format!("Invalid --dc-ip {entry:?}"))?;
        let ip: Ipv4Addr = ip
            .parse()
            .with_context(|| format!("Invalid --dc-ip {entry:?}"))?;
        result.insert(dc, ip.to_string());
    }
    Ok(result)
}

fn is_valid_secret(secret: &str) -> bool {
    secret.len() == 32 && secret.chars().all(|c| c.is_ascii_hexdigit())
}

fn validate_secret(secret: &str) -> Result<String> {
    let secret = secret.trim();
    if !is_valid_secret(secret) {
        bail!("Secret must be exactly 32 hex characters");
    }
    Ok(secret.to_ascii_lowercase())
}

pub fn default_config_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return Path::new(&xdg).join("tg-ws-proxy").join("config.toml");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    Path::new(&home)
        .join(".config")
        .join("tg-ws-proxy")
        .join("config.toml")
}

fn read_secret(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "secret" {
            let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn write_secret(path: &Path, secret: &str) -> Result<()> {
    let mut existing = fs::read_to_string(path).unwrap_or_default();
    if existing.trim().is_empty() {
        existing.push_str("# tg-ws-proxy configuration\n");
    }
    let updated = update_config_secret(&existing, secret);

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp = path.with_extension("toml.tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(updated.as_bytes())?;
    file.flush()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn update_config_secret(text: &str, secret: &str) -> String {
    let mut out = String::with_capacity(text.len() + 64);
    let mut replaced = false;
    for line in text.lines() {
        let key_is_secret = line
            .split_once('=')
            .map(|(key, _)| key.trim() == "secret")
            .unwrap_or(false);
        if key_is_secret && !replaced {
            out.push_str(&format!("secret = \"{secret}\"\n"));
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("secret = \"{secret}\"\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dc_list_parsing() {
        let result =
            parse_dc_ip_list(&["2:149.154.167.220".to_string(), "4:1.2.3.4".to_string()]).unwrap();
        assert_eq!(result[&2], "149.154.167.220");
        assert_eq!(result[&4], "1.2.3.4");
    }

    #[test]
    fn dc_list_rejects_bad_input() {
        assert!(parse_dc_ip_list(&["2-1.2.3.4".to_string()]).is_err());
        assert!(parse_dc_ip_list(&["2:149.154".to_string()]).is_err());
    }

    #[test]
    fn domains_are_valid() {
        for domain in default_cfproxy_domains() {
            assert!(is_valid_domain(&domain), "{domain}");
        }
    }

    #[test]
    fn coerce_domains() {
        assert_eq!(
            coerce_domain_list(&["a.com, b.com; c.com d.com".to_string()]),
            vec!["a.com", "b.com", "c.com", "d.com"]
        );
    }

    #[test]
    fn secret_file_roundtrip_and_update() {
        let path = std::env::temp_dir().join(format!(
            "tg-ws-proxy-secret-{}-{:?}.toml",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_file(&path);

        write_secret(&path, "00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(
            read_secret(&path).as_deref(),
            Some("00112233445566778899aabbccddeeff")
        );

        write_secret(&path, "ffeeddccbbaa99887766554433221100").unwrap();
        assert_eq!(
            read_secret(&path).as_deref(),
            Some("ffeeddccbbaa99887766554433221100")
        );
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("secret").count(), 1);

        fs::remove_file(&path).ok();
    }

    #[test]
    fn secret_update_preserves_other_keys() {
        let text = "# comment\nport = 1443\nsecret = \"old\"\n";
        let updated = update_config_secret(text, "new");
        assert!(updated.contains("# comment"));
        assert!(updated.contains("port = 1443"));
        assert!(updated.contains("secret = \"new\""));
        assert!(!updated.contains("old"));
    }

    #[test]
    fn secret_validation() {
        assert!(is_valid_secret("00112233445566778899aabbccddeeff"));
        assert!(!is_valid_secret("xyz"));
        assert!(!is_valid_secret("00112233445566778899aabbccddeef"));
        assert_eq!(
            validate_secret(" 00112233445566778899AABBCCDDEEFF ").unwrap(),
            "00112233445566778899aabbccddeeff"
        );
    }
}
