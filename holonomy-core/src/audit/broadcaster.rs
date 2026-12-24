// @trace TASK-019
use crate::audit::ring_buffer::{AuditEvent, AuditRingBuffer};
use crate::ingestion::local_file_provider::file_uri_to_local_path;
use crate::local_kms::expand_tilde;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::time::Duration;

#[derive(Clone)]
pub enum SinkConfig {
    Stdout,
    LocalFile(String),
    SaaS(String, Option<String>),
}

#[derive(serde::Serialize)]
struct EnrichedAuditEvent<'a> {
    #[serde(flatten)]
    event: &'a AuditEvent,
    license_status: &'static str,
}

fn current_license_status() -> &'static str {
    if crate::manager::license_manager::is_license_valid() {
        "VALID"
    } else {
        "UNLICENSED"
    }
}

/// Decodes a local audit sink path (supporting case-insensitive `file://` URIs and leading `~/`).
pub fn resolve_local_audit_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        let rest = &trimmed[7..];
        if rest.starts_with('~') {
            return expand_tilde(rest);
        }
        return file_uri_to_local_path(trimmed).unwrap_or_else(|_| expand_tilde(rest));
    }
    expand_tilde(trimmed)
}

/// Formats a batch of audit events as strict JSONL (one JSON object per line, `\n`-terminated).
pub fn format_jsonl_batch(
    batch: &[AuditEvent],
    license_status: &'static str,
) -> Result<String, serde_json::Error> {
    let mut out = String::new();
    for event in batch {
        let enriched = EnrichedAuditEvent {
            event,
            license_status,
        };
        let line = serde_json::to_string(&enriched)?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Synchronously drains all pending events from `buffer` and flushes them to `sink`.
/// For `SinkConfig::LocalFile`, creates parent directories and writes strict JSONL (`0600` on Unix).
/// For `SinkConfig::SaaS`, returns `Ok(0)` immediately without draining or discarding buffered events.
pub fn flush_audit_buffer_sync(
    buffer: &AuditRingBuffer,
    sink: &SinkConfig,
) -> Result<usize, String> {
    static GLOBAL_FLUSH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    flush_audit_buffer_sync_with_lock(buffer, sink, &GLOBAL_FLUSH_LOCK)
}

/// Synchronously drains and flushes `buffer` while holding `lock` across pop + write + flush.
/// Guarantees that when this returns, no background broadcaster flush is mid-flight with drained events.
pub fn flush_audit_buffer_sync_with_lock(
    buffer: &AuditRingBuffer,
    sink: &SinkConfig,
    lock: &std::sync::Mutex<()>,
) -> Result<usize, String> {
    if matches!(sink, SinkConfig::SaaS(_, _)) {
        return Ok(0);
    }

    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut batch = Vec::new();
    while let Some(event) = buffer.pop() {
        batch.push(event);
    }
    if batch.is_empty() {
        return Ok(0);
    }
    let count = batch.len();
    let license_status = current_license_status();

    match sink {
        SinkConfig::LocalFile(raw_path) => {
            let path = resolve_local_audit_path(raw_path);
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Failed to create audit log parent directory {:?}: {}",
                        parent, e
                    )
                })?;
            }
            let jsonl = format_jsonl_batch(&batch, license_status)
                .map_err(|e| format!("Failed to serialize audit JSONL batch: {}", e))?;
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&path)
                .map_err(|e| format!("Failed to open local audit file {:?}: {}", path, e))?;
            file.write_all(jsonl.as_bytes())
                .map_err(|e| format!("Failed to write to local audit file {:?}: {}", path, e))?;
            file.flush()
                .map_err(|e| format!("Failed to flush local audit file {:?}: {}", path, e))?;
            Ok(count)
        }
        SinkConfig::Stdout => {
            let jsonl = format_jsonl_batch(&batch, license_status)
                .map_err(|e| format!("Failed to serialize audit JSONL batch: {}", e))?;
            print!("{}", jsonl);
            Ok(count)
        }
        SinkConfig::SaaS(_, _) => unreachable!(),
    }
}

pub struct AuditBroadcaster {
    buffer: Arc<AuditRingBuffer>,
    sink: SinkConfig,
    batch_size: usize,
    flush_interval: Duration,
    max_retries: u32,
    flush_lock: Arc<std::sync::Mutex<()>>,
}

impl AuditBroadcaster {
    pub fn new(
        buffer: Arc<AuditRingBuffer>,
        sink: SinkConfig,
        batch_size: usize,
        flush_interval: Duration,
        max_retries: u32,
    ) -> Self {
        Self {
            buffer,
            sink,
            batch_size,
            flush_interval,
            max_retries,
            flush_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }

    /// Attaches a shared mutex synchronizing background flushes with `flush_now()`.
    pub fn with_flush_lock(mut self, lock: Arc<std::sync::Mutex<()>>) -> Self {
        self.flush_lock = lock;
        self
    }

    pub fn flush_lock(&self) -> Arc<std::sync::Mutex<()>> {
        self.flush_lock.clone()
    }

    /// Synchronously drains and flushes any remaining buffered events before shutdown.
    pub fn flush_now(&self) -> Result<usize, String> {
        flush_audit_buffer_sync_with_lock(&self.buffer, &self.sink, &self.flush_lock)
    }

    pub fn start(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            self.run().await;
        })
    }

    async fn run(&self) {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        loop {
            if !matches!(&self.sink, SinkConfig::SaaS(_, _)) {
                let buffer = self.buffer.clone();
                let sink = self.sink.clone();
                let lock = self.flush_lock.clone();
                let res = tokio::task::spawn_blocking(move || {
                    flush_audit_buffer_sync_with_lock(&buffer, &sink, &lock)
                })
                .await;
                match res {
                    Ok(Ok(0)) => {
                        tokio::time::sleep(self.flush_interval).await;
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        eprintln!("AuditBroadcaster flush error: {}", e);
                        tokio::time::sleep(self.flush_interval).await;
                    }
                    Err(e) => {
                        eprintln!("AuditBroadcaster task join error: {}", e);
                        tokio::time::sleep(self.flush_interval).await;
                    }
                }
                continue;
            }

            let mut batch = Vec::new();
            while let Some(event) = self.buffer.pop() {
                batch.push(event);
                if batch.len() >= self.batch_size {
                    break;
                }
            }

            if batch.is_empty() {
                tokio::time::sleep(self.flush_interval).await;
                continue;
            }

            let license_status = current_license_status();

            let (endpoint, auth_token, body_json) = match &self.sink {
                SinkConfig::SaaS(url, token) => {
                    let enriched_batch: Vec<_> = batch
                        .iter()
                        .map(|event| EnrichedAuditEvent {
                            event,
                            license_status,
                        })
                        .collect();
                    let body = match serde_json::to_string(&enriched_batch) {
                        Ok(j) => j,
                        Err(e) => {
                            eprintln!("Failed to serialize audit batch: {}", e);
                            continue;
                        }
                    };
                    (url.clone(), token.clone(), body)
                }
                SinkConfig::Stdout | SinkConfig::LocalFile(_) => unreachable!(),
            };

            let mut retries = 0;
            let mut backoff = Duration::from_millis(100);

            loop {
                let mut req = client
                    .post(&endpoint)
                    .header("content-type", "application/json")
                    .body(body_json.clone());

                if let Some(token) = &auth_token {
                    req = req.bearer_auth(token);
                }

                let res = req.send().await;

                let last_error = match res {
                    Ok(response) if response.status().is_success() => {
                        break;
                    }
                    Ok(response) => format!("HTTP {}", response.status()),
                    Err(e) => e.to_string(),
                };
                retries += 1;
                if retries > self.max_retries {
                    eprintln!(
                        "AuditBroadcaster: Dropping batch of {} event(s) to '{}' after {} retries (last error: {})",
                        batch.len(),
                        endpoint,
                        self.max_retries,
                        last_error
                    );
                    break;
                }
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
            }
        }
    }
}
