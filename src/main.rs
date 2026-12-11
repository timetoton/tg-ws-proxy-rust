mod client;
mod config;
mod crypto;
mod fake_tls;
mod h2;
mod proxy;
mod stats;
mod ws;

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use env_logger::Target;
use log::LevelFilter;

use crate::config::Config;
use crate::proxy::App;

#[tokio::main]
async fn main() {
    if let Err(exc) = run().await {
        eprintln!("error: {exc:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let config = Config::from_args()?;
    init_logging(&config)?;

    let app = App::new(config)?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown().await;
        let _ = shutdown_tx.send(true);
    });

    app.run(shutdown_rx).await
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

struct RotatingFile {
    path: PathBuf,
    file: File,
    max_bytes: u64,
    backups: usize,
}

impl RotatingFile {
    fn open(path: &Path, max_bytes: u64, backups: usize) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            max_bytes,
            backups,
        })
    }

    fn rotate(&mut self) {
        let _ = self.file.flush();
        for index in (1..self.backups).rev() {
            let from = rotated_path(&self.path, index);
            let to = rotated_path(&self.path, index + 1);
            let _ = std::fs::rename(from, to);
        }
        let _ = std::fs::rename(&self.path, rotated_path(&self.path, 1));
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            self.file = file;
        }
    }
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    let mut result = path.as_os_str().to_os_string();
    result.push(format!(".{index}"));
    PathBuf::from(result)
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let size = self.file.metadata().map(|meta| meta.len()).unwrap_or(0);
        if size > 0 && size.saturating_add(buf.len() as u64) > self.max_bytes {
            self.rotate();
        }
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[derive(Clone)]
struct DualWriter {
    file: Arc<Mutex<RotatingFile>>,
}

impl Write for DualWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stderr().write_all(buf);
        self.file.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stderr().flush();
        self.file.lock().unwrap().flush()
    }
}

fn init_logging(config: &Config) -> Result<()> {
    let level = if config.verbose {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    };
    let mut builder = env_logger::Builder::new();
    builder.filter_level(level).format_timestamp_secs();

    if let Some(path) = &config.log_file {
        let max_bytes = (config.log_max_mb.max(0.1) * 1024.0 * 1024.0) as u64;
        let file = RotatingFile::open(Path::new(path), max_bytes, config.log_backups)
            .with_context(|| format!("cannot open log file {path}"))?;
        let writer = DualWriter {
            file: Arc::new(Mutex::new(file)),
        };
        builder.target(Target::Pipe(Box::new(writer)));
    }

    let _ = builder.try_init();
    Ok(())
}
