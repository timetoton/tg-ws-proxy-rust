use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Stats {
    pub connections_total: AtomicU64,
    pub connections_active: AtomicU64,
    pub connections_ws: AtomicU64,
    pub connections_h2: AtomicU64,
    pub h2_tcp_connections: AtomicU64,
    pub h2_requests: AtomicU64,
    pub h2_errors: AtomicU64,
    pub connections_tcp_fallback: AtomicU64,
    pub connections_cfproxy: AtomicU64,
    pub connections_fronting: AtomicU64,
    pub connections_bad: AtomicU64,
    pub connections_masked: AtomicU64,
    pub ws_errors: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub pool_hits: AtomicU64,
    pub pool_misses: AtomicU64,
    pub cf_pool_hits: AtomicU64,
    pub cf_pool_misses: AtomicU64,
}

impl Stats {
    #[inline]
    pub fn inc(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn add(&self, counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn get(&self, counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }

    pub fn summary(&self) -> String {
        let pool_hits = self.get(&self.pool_hits);
        let pool_total = pool_hits + self.get(&self.pool_misses);
        let pool = if pool_total == 0 {
            "n/a".to_string()
        } else {
            format!("{}/{}", pool_hits, pool_total)
        };

        let cf_hits = self.get(&self.cf_pool_hits);
        let cf_total = cf_hits + self.get(&self.cf_pool_misses);
        let cf_pool = if cf_total == 0 {
            "n/a".to_string()
        } else {
            format!("{}/{}", cf_hits, cf_total)
        };

        format!(
            "total={} active={} ws={} h2={} h2_tcp={} h2_req={} h2_err={} \
             tcp_fb={} cf={} front={} bad={} masked={} err={} pool={} cf_pool={} \
             up={} down={}",
            self.get(&self.connections_total),
            self.get(&self.connections_active),
            self.get(&self.connections_ws),
            self.get(&self.connections_h2),
            self.get(&self.h2_tcp_connections),
            self.get(&self.h2_requests),
            self.get(&self.h2_errors),
            self.get(&self.connections_tcp_fallback),
            self.get(&self.connections_cfproxy),
            self.get(&self.connections_fronting),
            self.get(&self.connections_bad),
            self.get(&self.connections_masked),
            self.get(&self.ws_errors),
            pool,
            cf_pool,
            human_bytes(self.get(&self.bytes_up)),
            human_bytes(self.get(&self.bytes_down)),
        )
    }
}

pub fn human_bytes(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if value.abs() < 1024.0 {
            return format!("{value:.1}{unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1}TB")
}
