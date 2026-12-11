use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes::cipher::StreamCipher;
use anyhow::{anyhow, Context, Result};
use log::{debug, info, warn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::client::{read_initial, ClientReader, ClientWriter, Initial};
use crate::config::*;
use crate::crypto::{
    build_crypto, generate_relay_init, proto_int_for_tag, try_handshake, Crypto, MsgSplitter,
};
use crate::fake_tls::ReplayCache;
use crate::h2::{bridge_h2, H2Pool};
use crate::stats::{human_bytes, Stats};
use crate::ws::{WsConn, WsHandshakeError};

const WS_POOL_MAX_AGE: Duration = Duration::from_secs(120);
const LISTENER_RESTART_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct PoolKey {
    pub dc: i32,
    pub is_media: bool,
    pub is_test_dc: bool,
}

struct IdleWs {
    conn: WsConn,
    created: Instant,
}

#[derive(Default)]
struct PoolState {
    idle: HashMap<PoolKey, VecDeque<IdleWs>>,
    refilling: HashSet<PoolKey>,
    failures: HashMap<PoolKey, (u32, Instant)>,
}

/// Remembers which transport (TLS or plain HTTP) works for CF proxy
/// domains, so a dead TLS path is not retried for every client.
#[derive(Default)]
struct CfState {
    tls_ok: u64,
    plain_ok: u64,
    cooldown: HashMap<(String, bool), Instant>,
}

struct AutoIp {
    ip: String,
    resolved: Instant,
}

const AUTO_DC_TTL: Duration = Duration::from_secs(30 * 60);
const AUTO_DC_REFRESH: Duration = Duration::from_secs(10 * 60);

const CF_COOLDOWN: Duration = Duration::from_secs(30);
const CF_TLS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const CF_PLAIN_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);
const CF_MAX_ATTEMPTS: usize = 6;
const CF_TOTAL_BUDGET: Duration = Duration::from_secs(18);

pub struct App {
    pub config: Config,
    pub stats: Arc<Stats>,
    pub balancer: Mutex<Balancer>,
    pool: Mutex<PoolState>,
    cf: Mutex<CfState>,
    auto_ips: Mutex<HashMap<i32, AutoIp>>,
    pub h2: H2Pool,
    replay: ReplayCache,
    try_fronting_first: AtomicBool,
}

impl App {
    pub fn new(config: Config) -> Result<Arc<Self>> {
        let domains = if config.cfproxy_user_domains.is_empty() {
            default_cfproxy_domains()
        } else {
            normalize_domain_pool(&config.cfproxy_user_domains)
        };
        let h2 = H2Pool::new(config.h2_enabled())?;
        Ok(Arc::new(Self {
            stats: Arc::new(Stats::default()),
            balancer: Mutex::new(Balancer::new(domains)),
            pool: Mutex::new(PoolState::default()),
            cf: Mutex::new(CfState::default()),
            auto_ips: Mutex::new(HashMap::new()),
            h2,
            replay: ReplayCache::new(),
            try_fronting_first: AtomicBool::new(false),
            config,
        }))
    }

    fn link_host(&self) -> String {
        if self.config.host != "0.0.0.0" {
            return self.config.host.clone();
        }
        let socket = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            Ok(socket) => socket,
            Err(_) => return "127.0.0.1".to_string(),
        };
        if socket.connect((Ipv4Addr::new(8, 8, 8, 8), 80)).is_err() {
            return "127.0.0.1".to_string();
        }
        socket
            .local_addr()
            .map(|addr| addr.ip().to_string())
            .unwrap_or_else(|_| "127.0.0.1".to_string())
    }

    pub async fn run(
        self: Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        let listener = TcpListener::bind((self.config.host.as_str(), self.config.port))
            .await
            .with_context(|| {
                format!("cannot listen on {}:{}", self.config.host, self.config.port)
            })?;

        self.log_banner();
        self.refresh_auto_dns().await;
        self.warmup();
        self.spawn_auto_dns();
        self.spawn_domain_refresh();
        self.spawn_stats();

        let mut clients: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let app = self.clone();
                            clients.spawn(async move {
                                app.handle_client(stream, peer).await;
                            });
                        }
                        Err(exc) => {
                            warn!("accept failed: {exc}");
                            tokio::time::sleep(LISTENER_RESTART_DELAY).await;
                        }
                    }
                }
            }
            while clients.try_join_next().is_some() {}
        }

        info!("Shutting down. Final stats: {}", self.stats.summary());
        clients.abort_all();
        while clients.join_next().await.is_some() {}
        self.close_pool();
        Ok(())
    }

    fn log_banner(&self) {
        let link_host = self.link_host();
        let dd_link = format!(
            "tg://proxy?server={link_host}&port={}&secret=dd{}",
            self.config.port, self.config.secret_hex
        );
        let ee_link = if !self.config.fake_tls_domain.is_empty() {
            let domain_hex = hex::encode(self.config.fake_tls_domain.as_bytes());
            Some(format!(
                "tg://proxy?server={link_host}&port={}&secret=ee{}{}",
                self.config.port, self.config.secret_hex, domain_hex
            ))
        } else {
            None
        };

        info!("============================================================");
        info!("  Telegram MTProto WS Bridge Proxy (Rust)");
        info!("  Listening on   {}:{}", self.config.host, self.config.port);
        info!("  Secret:        {}", self.config.secret_hex);
        info!("  Config:        {}", self.config.config_path.display());
        if !self.config.fake_tls_domain.is_empty() {
            info!("  Fake TLS:      {}", self.config.fake_tls_domain);
        }
        info!("  Target DC IPs:");
        let mut dc_ids: Vec<_> = self.config.dc_redirects.keys().copied().collect();
        dc_ids.sort_unstable();
        for dc in dc_ids {
            info!("    DC{}: {}", dc, self.config.dc_redirects[&dc]);
        }
        if self.config.auto_dc {
            info!("  Auto DC IPs:   enabled for DCs without --dc-ip");
        }
        if self.config.fallback_cfproxy {
            let user = if self.config.cfproxy_user_domains.is_empty() {
                "auto".to_string()
            } else {
                self.config.cfproxy_user_domains.join(", ")
            };
            info!("  CF proxy:      enabled ({user})");
        }
        if !self.config.cfproxy_worker_domains.is_empty() {
            info!(
                "  CF worker:     enabled ({})",
                self.config.cfproxy_worker_domains.join(", ")
            );
        }
        if self.config.h2_enabled() {
            info!("  CF H2 media:   enabled");
        }
        if self.config.disable_secure {
            info!("  No secure:     enabled (port 80 for CF proxy/worker)");
        }
        info!("============================================================");
        if let Some(link) = ee_link {
            info!("  Connect:       {link}");
        } else {
            info!("  Connect:       {dd_link}");
        }
        info!("============================================================");
    }

    fn warmup(self: &Arc<Self>) {
        if self.config.pool_size == 0 {
            return;
        }
        let mut started = 0usize;
        for dc in self.config.dc_redirects.keys().copied() {
            if self.config.dc_redirects.get(&dc).is_none() {
                continue;
            }
            for is_media in [false, true] {
                let key = PoolKey {
                    dc,
                    is_media,
                    is_test_dc: self.config.force_test_dc,
                };
                self.ensure_refill(key);
                started += 1;
            }
        }
        info!("WS pool warmup started for {started} route(s)");
    }

    fn spawn_stats(self: &Arc<Self>) {
        let app = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await;
            loop {
                interval.tick().await;
                info!("stats: {}", app.stats.summary());
            }
        });
    }

    async fn refresh_auto_dns(&self) {
        if !self.config.auto_dc {
            return;
        }
        let mut missing = Vec::new();
        for dc in [1, 2, 3, 4, 5, 203] {
            if !self.config.dc_redirects.contains_key(&dc) {
                missing.push(dc);
            }
        }
        for dc in missing {
            match resolve_ws_ip(dc).await {
                Some(ip) => {
                    let changed = {
                        let mut map = self.auto_ips.lock().unwrap();
                        let changed = map.get(&dc).map(|entry| entry.ip != ip).unwrap_or(true);
                        map.insert(
                            dc,
                            AutoIp {
                                ip: ip.clone(),
                                resolved: Instant::now(),
                            },
                        );
                        changed
                    };
                    if changed {
                        info!("Auto DC{dc} WS IP: {ip}");
                    }
                }
                None => debug!("Auto DC{dc} WS IP resolve failed"),
            }
        }
    }

    fn spawn_auto_dns(self: &Arc<Self>) {
        if !self.config.auto_dc {
            return;
        }
        let app = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(AUTO_DC_REFRESH).await;
                app.refresh_auto_dns().await;
            }
        });
    }

    fn direct_target(&self, dc: i32, is_test_dc: bool) -> Option<String> {
        if let Some(ip) = self.config.dc_redirects.get(&dc) {
            return Some(ip.clone());
        }
        if !self.config.auto_dc || is_test_dc {
            return None;
        }
        let map = self.auto_ips.lock().unwrap();
        map.get(&dc)
            .filter(|entry| entry.resolved.elapsed() < AUTO_DC_TTL)
            .map(|entry| entry.ip.clone())
    }

    fn spawn_domain_refresh(self: &Arc<Self>) {
        if !self.config.cfproxy_user_domains.is_empty() {
            return;
        }
        let app = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3600));
            interval.tick().await;
            loop {
                let client = app.h2.client().clone();
                let domains = fetch_cfproxy_domains(&client).await;
                if let Some(domains) = domains {
                    let mut balancer = app.balancer.lock().unwrap();
                    balancer.update_domains_list(domains);
                }
                interval.tick().await;
            }
        });
    }

    fn close_pool(&self) {
        let mut state = self.pool.lock().unwrap();
        state.idle.clear();
        state.refilling.clear();
        state.failures.clear();
    }

    fn pool_get(self: &Arc<Self>, key: PoolKey) -> Option<WsConn> {
        // Match the Python version: direct WS is only used for DCs that
        // have an explicitly configured target IP. Other DCs go straight
        // to the fallback chain (CF proxy / TCP).
        if self.config.pool_size == 0 || self.direct_target(key.dc, key.is_test_dc).is_none() {
            return None;
        }
        let mut candidate = None;
        {
            let mut state = self.pool.lock().unwrap();
            let bucket = state.idle.entry(key).or_default();
            while let Some(idle) = bucket.pop_front() {
                if idle.created.elapsed() < WS_POOL_MAX_AGE {
                    candidate = Some(idle.conn);
                    break;
                }
            }
        }
        if let Some(conn) = candidate {
            self.stats.inc(&self.stats.pool_hits);
            debug!("WS pool hit DC{} media={}", key.dc, key.is_media);
            self.ensure_refill(key);
            Some(conn)
        } else {
            self.stats.inc(&self.stats.pool_misses);
            self.ensure_refill(key);
            None
        }
    }

    fn ensure_refill(self: &Arc<Self>, key: PoolKey) {
        let target = self.config.pool_size;
        if target == 0 {
            return;
        }
        let now = Instant::now();
        {
            let mut state = self.pool.lock().unwrap();
            let len = state.idle.get(&key).map(|bucket| bucket.len()).unwrap_or(0);
            if len >= target || state.refilling.contains(&key) {
                return;
            }
            if let Some((_, until)) = state.failures.get(&key) {
                if now < *until {
                    return;
                }
            }
            state.refilling.insert(key);
        }

        let app = self.clone();
        tokio::spawn(async move {
            let mut connected = 0usize;
            for _ in 0..target {
                {
                    let state = app.pool.lock().unwrap();
                    let len = state.idle.get(&key).map(|bucket| bucket.len()).unwrap_or(0);
                    if len >= target {
                        break;
                    }
                }
                match app.connect_direct(key).await {
                    Ok(conn) => {
                        connected += 1;
                        let mut state = app.pool.lock().unwrap();
                        let len = state.idle.get(&key).map(|bucket| bucket.len()).unwrap_or(0);
                        if len >= target {
                            drop(conn);
                        } else {
                            state.idle.entry(key).or_default().push_back(IdleWs {
                                conn,
                                created: Instant::now(),
                            });
                        }
                    }
                    Err(exc) => {
                        debug!(
                            "WS pool connect failed DC{} media={}: {exc}",
                            key.dc, key.is_media
                        );
                        break;
                    }
                }
            }

            let mut state = app.pool.lock().unwrap();
            state.refilling.remove(&key);
            if connected > 0 {
                state.failures.remove(&key);
            } else {
                let failures = state
                    .failures
                    .get(&key)
                    .map(|(count, _)| count + 1)
                    .unwrap_or(1);
                let delay = Duration::from_secs(
                    (1u64.saturating_mul(1u64 << failures.min(12).saturating_sub(1))).min(3600),
                );
                state
                    .failures
                    .insert(key, (failures, Instant::now() + delay));
                info!(
                    "WS pool refill failed for DC{} media={}, retry in {}s",
                    key.dc,
                    key.is_media,
                    delay.as_secs()
                );
            }
        });
    }

    async fn connect_direct(&self, key: PoolKey) -> Result<WsConn> {
        let target_ip = self
            .direct_target(key.dc, key.is_test_dc)
            .ok_or_else(|| anyhow!("no target IP for DC{}", key.dc))?;
        let domains = ws_domains(key.dc, key.is_media);
        let path = if key.is_test_dc {
            WS_PATH_TEST
        } else {
            WS_PATH
        };
        let first_fronting = self.try_fronting_first.load(Ordering::Relaxed);
        let mut last_error = None;

        for domain in domains {
            for attempt in 0..2 {
                let fronted = if attempt == 0 {
                    first_fronting
                } else {
                    !first_fronting
                };
                let sni = if fronted { Some("sprinthost.ru") } else { None };
                let result = timeout(
                    Duration::from_secs(if fronted { 7 } else { 8 }),
                    WsConn::connect(&target_ip, &domain, path, sni, true),
                )
                .await;
                match result {
                    Ok(Ok(conn)) => {
                        self.try_fronting_first.store(fronted, Ordering::Relaxed);
                        if fronted {
                            self.stats.inc(&self.stats.connections_fronting);
                        }
                        return Ok(conn);
                    }
                    Ok(Err(exc)) => {
                        self.stats.inc(&self.stats.ws_errors);
                        debug!(
                            "WS pool connect {domain}{path} via {target_ip} (fronting={fronted}): {exc}"
                        );
                        last_error = Some(exc);
                    }
                    Err(_) => {
                        self.stats.inc(&self.stats.ws_errors);
                        last_error = Some(anyhow!("connect timeout"));
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("no WS domain")))
    }

    async fn handle_client(self: Arc<Self>, stream: TcpStream, peer: SocketAddr) {
        self.stats.inc(&self.stats.connections_total);
        self.stats.inc(&self.stats.connections_active);
        let label = format!("{}:{}", peer.ip(), peer.port());
        stream.set_nodelay(true).ok();

        let mut stream: crate::ws::BoxedStream = Box::new(stream);
        let initial = read_initial(
            &mut stream,
            &self.config.secret,
            if self.config.fake_tls_domain.is_empty() {
                None
            } else {
                Some(self.config.fake_tls_domain.as_str())
            },
            self.config.proxy_protocol,
            &self.replay,
        )
        .await;

        match initial {
            Ok(Initial::EarlyEof) => {
                debug!("[{label}] early disconnect");
            }
            Ok(Initial::Redirect) => {
                let domain = self.config.fake_tls_domain.as_str();
                let redirect = format!(
                    "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{domain}/\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(redirect.as_bytes()).await;
                let _ = stream.flush().await;
            }
            Ok(Initial::Mask { initial_data }) => {
                let domain = self.config.fake_tls_domain.clone();
                self.stats.inc(&self.stats.connections_masked);
                proxy_to_masking_domain(stream, &initial_data, &domain, &label).await;
            }
            Ok(Initial::Handshake {
                handshake,
                leftover,
                fake_tls,
            }) => {
                self.handle_handshake(stream, handshake, leftover, fake_tls, &label)
                    .await;
            }
            Err(exc) => {
                debug!("[{label}] initial read failed: {exc}");
            }
        }

        self.stats
            .connections_active
            .fetch_sub(1, Ordering::Relaxed);
    }

    async fn handle_handshake(
        self: &Arc<Self>,
        stream: crate::ws::BoxedStream,
        handshake: [u8; HANDSHAKE_LEN],
        leftover: Vec<u8>,
        fake_tls: bool,
        label: &str,
    ) {
        let Some(parsed) = try_handshake(&handshake, &self.config.secret) else {
            self.stats.inc(&self.stats.connections_bad);
            warn!("[{label}] bad handshake (wrong secret or proto)");
            return;
        };

        let mut dc = parsed.dc;
        let is_test_dc = self.config.force_test_dc || dc >= 10000;
        if dc >= 10000 {
            info!("[{label}] test DC{dc} -> DC{}", dc - 10000);
            dc -= 10000;
        }
        let is_media = parsed.is_media;
        let proto_tag = parsed.proto_tag;
        let proto_int = proto_int_for_tag(proto_tag);
        let dc_idx = if is_media { -dc } else { dc };

        debug!(
            "[{label}] handshake ok: DC{dc}{} proto=0x{proto_int:08X}",
            if is_media { " media" } else { "" }
        );

        let relay_init = generate_relay_init(proto_tag, dc_idx);
        let crypto = build_crypto(&parsed.client_prekey_iv, &self.config.secret, &relay_init);
        let splitter = MsgSplitter::new(proto_int);

        let (reader, writer) = tokio::io::split(stream);
        let mut client_reader = ClientReader::new(reader, fake_tls, leftover);
        let mut client_writer = ClientWriter::new(writer, fake_tls);

        let key = PoolKey {
            dc,
            is_media,
            is_test_dc,
        };

        if let Some(mut conn) = self.pool_get(key) {
            if conn.send_init(&relay_init).await.is_ok() {
                info!(
                    "[{label}] DC{dc}{} -> WS pool hit",
                    if is_media { " media" } else { "" }
                );
                self.stats.inc(&self.stats.connections_ws);
                bridge_ws(
                    &self.stats,
                    &mut client_reader,
                    &mut client_writer,
                    conn,
                    crypto,
                    Some(splitter),
                    label,
                    dc,
                    is_media,
                )
                .await;
                return;
            }
            warn!("[{label}] pooled WS died before use; falling back");
        }

        let media_tag = if is_media { " media" } else { "" };
        info!("[{label}] DC{dc}{media_tag} WS pool unavailable -> fallback");
        let ok = self
            .do_fallback(
                &mut client_reader,
                &mut client_writer,
                &relay_init,
                label,
                dc,
                is_test_dc,
                is_media,
                crypto,
                Some(splitter),
                Some(proto_tag),
            )
            .await;
        if !ok {
            warn!("[{label}] DC{dc}{media_tag} no fallback available");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_fallback(
        &self,
        reader: &mut ClientReader,
        writer: &mut ClientWriter,
        relay_init: &[u8; HANDSHAKE_LEN],
        label: &str,
        dc: i32,
        is_test_dc: bool,
        is_media: bool,
        crypto: Crypto,
        mut splitter: Option<MsgSplitter>,
        proto_tag: Option<[u8; 4]>,
    ) -> bool {
        let mut crypto = Some(crypto);
        let fallback_dst = if is_test_dc {
            dc_test_ip(dc)
        } else {
            dc_default_ip(dc)
        };
        let media_tag = if is_media { " media" } else { "" };
        let worker_domains = &self.config.cfproxy_worker_domains;

        if !worker_domains.is_empty() && fallback_dst.is_some() {
            let dst = fallback_dst.unwrap();
            match connect_cf_worker(worker_domains, dst, dc).await {
                Ok(mut conn) => {
                    info!("[{label}] DC{dc}{media_tag} -> CF worker");
                    self.stats.inc(&self.stats.connections_cfproxy);
                    if conn.send_init(relay_init).await.is_ok() {
                        bridge_ws(
                            &self.stats,
                            reader,
                            writer,
                            conn,
                            crypto.take().unwrap(),
                            None,
                            label,
                            dc,
                            is_media,
                        )
                        .await;
                        return true;
                    }
                }
                Err(exc) => {
                    debug!("[{label}] CF worker connect failed: {exc}");
                }
            }
        }

        if self.config.fallback_cfproxy && !is_test_dc {
            if is_media && self.config.h2_enabled() && proto_tag.is_some() {
                let domains = {
                    let balancer = self.balancer.lock().unwrap();
                    balancer.get_domains_for_dc(dc)
                };
                if let Some((channel, base)) = self.h2.open(domains, dc, label).await {
                    {
                        let mut balancer = self.balancer.lock().unwrap();
                        balancer.update_domain_for_dc(dc, &base);
                    }
                    self.stats.inc(&self.stats.connections_h2);
                    self.stats.inc(&self.stats.connections_cfproxy);
                    let h2_crypto = crypto.take().unwrap();
                    let _ = bridge_h2(
                        reader,
                        writer,
                        channel,
                        h2_crypto.client_to_tg.dec,
                        h2_crypto.tg_to_client.enc,
                        proto_tag.unwrap(),
                        self.stats.clone(),
                    )
                    .await;
                    return true;
                }
            }

            let domains = {
                let balancer = self.balancer.lock().unwrap();
                balancer.get_domains_for_dc(dc)
            };
            let candidates: Vec<(String, String)> = domains
                .into_iter()
                .map(|base| {
                    let host = format!("kws{dc}.{base}");
                    (base, host)
                })
                .collect();
            match self.connect_cf_domains(candidates, label).await {
                Some((mut conn, base)) => {
                    info!("[{label}] DC{dc}{media_tag} -> CF proxy");
                    {
                        let mut balancer = self.balancer.lock().unwrap();
                        if balancer.update_domain_for_dc(dc, &base) {
                            info!("[{label}] switched active CF domain to {base}");
                        }
                    }
                    self.stats.inc(&self.stats.connections_cfproxy);
                    if conn.send_init(relay_init).await.is_ok() {
                        bridge_ws(
                            &self.stats,
                            reader,
                            writer,
                            conn,
                            crypto.take().unwrap(),
                            splitter.take(),
                            label,
                            dc,
                            is_media,
                        )
                        .await;
                        return true;
                    }
                }
                None => {}
            }
        }

        if let Some(dst) = fallback_dst {
            info!("[{label}] TCP fallback to {dst}:443");
            match tcp_fallback(dst, relay_init).await {
                Ok(upstream) => {
                    self.stats.inc(&self.stats.connections_tcp_fallback);
                    bridge_tcp(
                        &self.stats,
                        reader,
                        writer,
                        upstream,
                        crypto.take().unwrap(),
                        splitter.take(),
                        label,
                    )
                    .await;
                    return true;
                }
                Err(exc) => {
                    warn!("[{label}] TCP fallback to {dst}:443 failed: {exc}");
                }
            }
        }

        false
    }
}

async fn resolve_ws_ip(dc: i32) -> Option<String> {
    let dc = if dc == 203 { 2 } else { dc };
    let host = format!("kws{dc}.web.telegram.org");
    let mut addrs = timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    .ok()?
    .ok()?;
    addrs.find_map(|addr| match addr.ip() {
        IpAddr::V4(ip) => Some(ip.to_string()),
        IpAddr::V6(_) => None,
    })
}

async fn tcp_fallback(
    dst: &str,
    relay_init: &[u8; HANDSHAKE_LEN],
) -> Result<crate::ws::BoxedStream> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect((dst, 443)))
        .await
        .context("TCP fallback timed out")?
        .with_context(|| format!("connect {dst}:443"))?;
    stream.set_nodelay(true).ok();
    stream.write_all(relay_init).await?;
    stream.flush().await.ok();
    Ok(Box::new(stream))
}

async fn connect_cf_worker(
    worker_domains: &[String],
    fallback_dst: &str,
    dc: i32,
) -> Result<WsConn> {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("dst", fallback_dst)
        .append_pair("dc", &dc.to_string())
        .finish();
    let path = format!("/apiws?{query}");
    let mut last_error = None;
    for domain in worker_domains {
        for secure in [true, false] {
            match timeout(
                Duration::from_secs(10),
                WsConn::connect(domain, domain, &path, None, secure),
            )
            .await
            {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(exc)) => {
                    debug!("CF worker connect {domain} (tls={secure}) failed: {exc}");
                    last_error = Some(exc);
                }
                Err(_) => {
                    last_error = Some(anyhow!("CF worker connect timeout"));
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no CF worker domain")))
}

impl App {
    async fn connect_cf_domains(
        &self,
        candidates: Vec<(String, String)>,
        label: &str,
    ) -> Option<(WsConn, String)> {
        let secure = !self.config.disable_secure;
        let started = Instant::now();
        let mut attempts = 0usize;
        let mut last_error: Option<anyhow::Error> = None;

        for (name, host) in candidates {
            if started.elapsed() >= CF_TOTAL_BUDGET {
                break;
            }
            let prefer_tls = {
                let state = self.cf.lock().unwrap();
                state.tls_ok >= state.plain_ok
            };
            let modes = if secure {
                vec![prefer_tls, !prefer_tls]
            } else {
                vec![false]
            };

            for use_tls in modes {
                if attempts >= CF_MAX_ATTEMPTS || started.elapsed() >= CF_TOTAL_BUDGET {
                    break;
                }

                {
                    let mut state = self.cf.lock().unwrap();
                    let now = Instant::now();
                    state.cooldown.retain(|_, until| *until > now);
                    if state
                        .cooldown
                        .get(&(host.clone(), use_tls))
                        .is_some_and(|until| now < *until)
                    {
                        continue;
                    }
                }

                attempts += 1;
                let attempt_timeout = if use_tls {
                    CF_TLS_ATTEMPT_TIMEOUT
                } else {
                    CF_PLAIN_ATTEMPT_TIMEOUT
                };
                match timeout(
                    attempt_timeout,
                    WsConn::connect(&host, &host, WS_PATH, None, use_tls),
                )
                .await
                {
                    Ok(Ok(conn)) => {
                        {
                            let mut state = self.cf.lock().unwrap();
                            state.cooldown.remove(&(host.clone(), use_tls));
                            if use_tls {
                                state.tls_ok += 1;
                            } else {
                                state.plain_ok += 1;
                            }
                        }
                        return Some((conn, name));
                    }
                    Ok(Err(exc)) => {
                        if let Some(handshake) = exc.downcast_ref::<WsHandshakeError>() {
                            debug!(
                                "[{label}] CF WebSocket failed host={host} tls={use_tls}: HTTP {}",
                                handshake.status
                            );
                        } else {
                            debug!(
                                "[{label}] CF WebSocket failed host={host} tls={use_tls}: {exc}"
                            );
                        }
                        last_error = Some(exc);
                        self.cf
                            .lock()
                            .unwrap()
                            .cooldown
                            .insert((host.clone(), use_tls), Instant::now() + CF_COOLDOWN);
                    }
                    Err(_) => {
                        warn!("[{label}] CF WebSocket timed out (host={host} tls={use_tls})");
                        last_error = Some(anyhow!("CF WebSocket timeout"));
                        self.cf
                            .lock()
                            .unwrap()
                            .cooldown
                            .insert((host.clone(), use_tls), Instant::now() + CF_COOLDOWN);
                    }
                }
            }
        }

        if let Some(exc) = last_error {
            debug!("[{label}] CF proxy connect failed: {exc}");
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn bridge_ws(
    stats: &Stats,
    reader: &mut ClientReader,
    writer: &mut ClientWriter,
    conn: WsConn,
    crypto: Crypto,
    mut splitter: Option<MsgSplitter>,
    label: &str,
    dc: i32,
    is_media: bool,
) {
    let (mut ws_reader, ws_writer) = conn.into_split();
    let ws_writer_for_up = ws_writer.clone();
    let Crypto {
        mut client_to_tg,
        mut tg_to_client,
    } = crypto;
    let started = Instant::now();
    let up_bytes = std::sync::atomic::AtomicU64::new(0);
    let down_bytes = std::sync::atomic::AtomicU64::new(0);

    let up = async {
        loop {
            let chunk = reader.read_chunk().await?;
            if chunk.is_empty() {
                if let Some(splitter) = splitter.as_mut() {
                    let tail = splitter.flush();
                    if !tail.is_empty() {
                        let mut ws = ws_writer_for_up.lock().await;
                        ws.send_binary(&tail).await?;
                    }
                }
                break;
            }
            let n = chunk.len();
            stats.add(&stats.bytes_up, n as u64);
            up_bytes.fetch_add(n as u64, Ordering::Relaxed);

            let mut plain = chunk;
            client_to_tg.dec.apply_keystream(&mut plain);
            let mut cipher = plain.clone();
            client_to_tg.enc.apply_keystream(&mut cipher);

            let mut ws = ws_writer_for_up.lock().await;
            if let Some(splitter) = splitter.as_mut() {
                let parts = splitter.split(&cipher, &plain);
                if !parts.is_empty() {
                    if parts.len() == 1 {
                        ws.send_binary(&parts[0]).await?;
                    } else {
                        ws.send_batch(&parts).await?;
                    }
                }
            } else {
                ws.send_binary(&cipher).await?;
            }
        }
        Ok::<(), std::io::Error>(())
    };

    let down = async {
        loop {
            let Some(data) = ws_reader.recv().await? else {
                break;
            };
            let n = data.len();
            stats.add(&stats.bytes_down, n as u64);
            down_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let mut plain = data;
            tg_to_client.dec.apply_keystream(&mut plain);
            let mut cipher = plain;
            tg_to_client.enc.apply_keystream(&mut cipher);
            writer.write_chunk(&cipher).await?;
        }
        Ok::<(), std::io::Error>(())
    };

    let result = tokio::select! {
        result = up => result,
        result = down => result,
    };

    ws_writer.lock().await.close().await;
    writer.shutdown().await;

    let dc_tag = format!("DC{dc}{}", if is_media { "m" } else { "" });
    if let Err(exc) = result {
        debug!("[{label}] {dc_tag} bridge ended: {exc}");
    }
    info!(
        "[{label}] {dc_tag} WS session closed: ^ {} v {} in {:.1}s",
        human_bytes(up_bytes.load(Ordering::Relaxed)),
        human_bytes(down_bytes.load(Ordering::Relaxed)),
        started.elapsed().as_secs_f64()
    );
}

#[allow(clippy::too_many_arguments)]
async fn bridge_tcp(
    stats: &Stats,
    reader: &mut ClientReader,
    writer: &mut ClientWriter,
    upstream: crate::ws::BoxedStream,
    crypto: Crypto,
    mut splitter: Option<MsgSplitter>,
    label: &str,
) {
    let (mut up_reader, mut up_writer) = tokio::io::split(upstream);
    let Crypto {
        mut client_to_tg,
        mut tg_to_client,
    } = crypto;

    let up = async {
        loop {
            let chunk = reader.read_chunk().await?;
            if chunk.is_empty() {
                if let Some(splitter) = splitter.as_mut() {
                    let tail = splitter.flush();
                    if !tail.is_empty() {
                        up_writer.write_all(&tail).await?;
                        up_writer.flush().await?;
                    }
                }
                break;
            }
            stats.add(&stats.bytes_up, chunk.len() as u64);
            let mut plain = chunk;
            client_to_tg.dec.apply_keystream(&mut plain);
            let mut cipher = plain.clone();
            client_to_tg.enc.apply_keystream(&mut cipher);
            if let Some(splitter) = splitter.as_mut() {
                for part in splitter.split(&cipher, &plain) {
                    up_writer.write_all(&part).await?;
                }
            } else {
                up_writer.write_all(&cipher).await?;
            }
            up_writer.flush().await?;
        }
        Ok::<(), std::io::Error>(())
    };

    let down = async {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = up_reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stats.add(&stats.bytes_down, n as u64);
            let mut plain = buf[..n].to_vec();
            tg_to_client.dec.apply_keystream(&mut plain);
            let mut cipher = plain;
            tg_to_client.enc.apply_keystream(&mut cipher);
            writer.write_chunk(&cipher).await?;
        }
        Ok::<(), std::io::Error>(())
    };

    let result = tokio::select! {
        result = up => result,
        result = down => result,
    };
    writer.shutdown().await;
    if let Err(exc) = result {
        debug!("[{label}] TCP bridge ended: {exc}");
    }
}

async fn proxy_to_masking_domain(
    client: crate::ws::BoxedStream,
    initial_data: &[u8],
    domain: &str,
    label: &str,
) {
    let upstream = match timeout(Duration::from_secs(10), TcpStream::connect((domain, 443))).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(exc)) => {
            warn!("[{label}] masking: cannot connect to {domain}:443: {exc}");
            return;
        }
        Err(_) => {
            warn!("[{label}] masking: connect to {domain}:443 timed out");
            return;
        }
    };
    debug!("[{label}] masking -> {domain}:443");
    upstream.set_nodelay(true).ok();

    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut up_reader, mut up_writer) = tokio::io::split(upstream);

    if !initial_data.is_empty() {
        if up_writer.write_all(initial_data).await.is_err() {
            return;
        }
        let _ = up_writer.flush().await;
    }

    let up = async {
        let _ = tokio::io::copy(&mut client_reader, &mut up_writer).await;
        let _ = up_writer.shutdown().await;
    };
    let down = async {
        let _ = tokio::io::copy(&mut up_reader, &mut client_writer).await;
        let _ = client_writer.shutdown().await;
    };
    tokio::join!(up, down);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_formats() {
        assert_eq!(human_bytes(0), "0.0B");
        assert_eq!(human_bytes(1024), "1.0KB");
        assert_eq!(human_bytes(1024 * 1024), "1.0MB");
    }

    #[test]
    fn pool_key_is_hashable() {
        let mut set = HashSet::new();
        set.insert(PoolKey {
            dc: 2,
            is_media: false,
            is_test_dc: false,
        });
        assert!(set.contains(&PoolKey {
            dc: 2,
            is_media: false,
            is_test_dc: false,
        }));
    }

    #[test]
    fn loopback_ip_parses() {
        let _: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    }
}
