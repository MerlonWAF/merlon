// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;

/// Where events go. Implementations get one JSON line per event.
#[async_trait]
pub trait Sink: Send {
    /// Short name for metrics and logs.
    fn name(&self) -> &'static str;
    /// Writes one event (a JSON object without a trailing newline).
    async fn write(&mut self, line: &str) -> Result<(), String>;
}

/// Writes events to standard output, one per line.
#[derive(Debug, Default)]
pub struct StdoutSink;

#[async_trait]
impl Sink for StdoutSink {
    fn name(&self) -> &'static str {
        "stdout"
    }

    async fn write(&mut self, line: &str) -> Result<(), String> {
        let mut out = tokio::io::stdout();
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        out.write_all(&buf).await.map_err(|e| e.to_string())?;
        out.flush().await.map_err(|e| e.to_string())
    }
}

/// Appends events to a file and rotates it by size: `events.jsonl` becomes
/// `events.jsonl.1`, older files shift up, and the oldest beyond `keep` is deleted.
#[derive(Debug)]
pub struct FileSink {
    path: PathBuf,
    max_bytes: u64,
    keep: u32,
    file: Option<tokio::fs::File>,
    size: u64,
}

impl FileSink {
    /// Creates a sink. The file is opened on first write.
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64, keep: u32) -> Self {
        Self {
            path: path.into(),
            max_bytes: max_bytes.max(1024),
            keep: keep.max(1),
            file: None,
            size: 0,
        }
    }

    fn rotated(path: &Path, n: u32) -> PathBuf {
        let mut s = path.as_os_str().to_owned();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    }

    async fn open(&mut self) -> Result<(), String> {
        let file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        self.size = file.metadata().await.map_or(0, |m| m.len());
        self.file = Some(file);
        Ok(())
    }

    async fn rotate(&mut self) -> Result<(), String> {
        self.file = None;
        let _ = tokio::fs::remove_file(Self::rotated(&self.path, self.keep)).await;
        for n in (1..self.keep).rev() {
            let from = Self::rotated(&self.path, n);
            if tokio::fs::try_exists(&from).await.unwrap_or(false) {
                tokio::fs::rename(&from, Self::rotated(&self.path, n + 1))
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        tokio::fs::rename(&self.path, Self::rotated(&self.path, 1))
            .await
            .map_err(|e| e.to_string())?;
        self.open().await
    }
}

#[async_trait]
impl Sink for FileSink {
    fn name(&self) -> &'static str {
        "file"
    }

    async fn write(&mut self, line: &str) -> Result<(), String> {
        if self.file.is_none() {
            self.open().await?;
        }
        if self.size > 0 && self.size + line.len() as u64 + 1 > self.max_bytes {
            self.rotate().await?;
        }
        let Some(file) = self.file.as_mut() else {
            return Err("file not open".to_owned());
        };
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        file.write_all(&buf).await.map_err(|e| e.to_string())?;
        // tokio's File completes writes on a blocking thread; flush waits for it.
        file.flush().await.map_err(|e| e.to_string())?;
        self.size += buf.len() as u64;
        Ok(())
    }
}

/// Events kept while the stream is unreachable; beyond this the oldest are dropped.
const REDIS_BACKLOG: usize = 4096;
/// Backlog lines flushed per call, so catching up never stalls the writer for long.
const REDIS_FLUSH_BATCH: usize = 512;

type Backlog = std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<String>>>;

async fn xadd(
    conn: &mut redis::aio::ConnectionManager,
    key: &str,
    max_len: usize,
    line: &str,
) -> Result<(), String> {
    redis::cmd("XADD")
        .arg(key)
        .arg("MAXLEN")
        .arg("~")
        .arg(max_len)
        .arg("*")
        .arg("event")
        .arg(line)
        .query_async::<String>(conn)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Sends up to `limit` backlog lines in order; a line that fails goes back to the front.
async fn flush_backlog(
    conn: &mut redis::aio::ConnectionManager,
    backlog: &Backlog,
    key: &str,
    max_len: usize,
    limit: usize,
) {
    for _ in 0..limit {
        let next = backlog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        let Some(line) = next else { return };
        if xadd(conn, key, max_len, &line).await.is_err() {
            backlog
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_front(line);
            return;
        }
    }
}

/// Appends events to a Redis stream (`XADD key MAXLEN ~ n * event <json>`).
///
/// The connection is made in the background (started when the sink is created, so a
/// Redis that is down or slow to connect never holds up the other sinks). Until it
/// exists, and while writes fail, events wait in a bounded backlog that is flushed once the
/// stream is reachable; only when the backlog is full are the oldest dropped (and counted).
/// After the first connection the connection manager reconnects by itself.
pub struct RedisStreamSink {
    client: redis::Client,
    key: String,
    max_len: usize,
    conn: std::sync::Arc<tokio::sync::OnceCell<redis::aio::ConnectionManager>>,
    connecting: std::sync::Arc<std::sync::atomic::AtomicBool>,
    backlog: Backlog,
}

impl std::fmt::Debug for RedisStreamSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisStreamSink")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl RedisStreamSink {
    /// Creates a sink for `url` writing to stream `key`, trimmed to about `max_len`.
    /// Inside a Tokio runtime it starts connecting at once.
    pub fn new(url: &str, key: impl Into<String>, max_len: usize) -> Result<Self, String> {
        let client = redis::Client::open(url).map_err(|e| e.to_string())?;
        let sink = Self {
            client,
            key: key.into(),
            max_len,
            conn: std::sync::Arc::new(tokio::sync::OnceCell::new()),
            connecting: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            backlog: std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            let _ = sink.connection();
        }
        Ok(sink)
    }

    fn connection(&self) -> Option<redis::aio::ConnectionManager> {
        use std::sync::atomic::Ordering;
        if let Some(c) = self.conn.get() {
            return Some(c.clone());
        }
        if !self.connecting.swap(true, Ordering::AcqRel) {
            let client = self.client.clone();
            let cell = std::sync::Arc::clone(&self.conn);
            let flag = std::sync::Arc::clone(&self.connecting);
            let backlog = std::sync::Arc::clone(&self.backlog);
            let key = self.key.clone();
            let max_len = self.max_len;
            tokio::spawn(async move {
                let attempt = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    redis::aio::ConnectionManager::new(client),
                )
                .await;
                match attempt {
                    Ok(Ok(mut c)) => {
                        // Set before flushing: a writer that queued a line after we last
                        // looked sees the connection and flushes it itself.
                        let _ = cell.set(c.clone());
                        flush_backlog(&mut c, &backlog, &key, max_len, usize::MAX).await;
                        return;
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "event stream: redis connection failed; will retry")
                    }
                    Err(_) => {
                        tracing::warn!("event stream: redis connection timed out; will retry")
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                flag.store(false, Ordering::Release);
            });
        }
        None
    }

    /// Queues a line for later; returns an error only when an older line had to be dropped.
    fn hold(&self, line: &str) -> Result<(), String> {
        let mut q = self
            .backlog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let overflow = q.len() >= REDIS_BACKLOG;
        if overflow {
            q.pop_front();
        }
        q.push_back(line.to_owned());
        if overflow {
            Err("redis backlog full; dropped the oldest event".to_owned())
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl Sink for RedisStreamSink {
    fn name(&self) -> &'static str {
        "redis"
    }

    async fn write(&mut self, line: &str) -> Result<(), String> {
        let Some(mut conn) = self.connection() else {
            let held = self.hold(line);
            // The connection may have arrived between the check and the queueing.
            if let Some(mut c) = self.conn.get().cloned() {
                flush_backlog(
                    &mut c,
                    &self.backlog,
                    &self.key,
                    self.max_len,
                    REDIS_FLUSH_BATCH,
                )
                .await;
            }
            return held;
        };
        flush_backlog(
            &mut conn,
            &self.backlog,
            &self.key,
            self.max_len,
            REDIS_FLUSH_BATCH,
        )
        .await;
        match xadd(&mut conn, &self.key, self.max_len, line).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Keep the line for the next attempt; the error still counts.
                let _ = self.hold(line);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("merlon-events-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn file_sink_appends_and_rotates() {
        let dir = tmp("rotate");
        let path = dir.join("events.jsonl");
        let mut s = FileSink::new(&path, 1024, 2);
        let line = "x".repeat(300);
        for _ in 0..10 {
            s.write(&line).await.unwrap();
        }
        assert!(path.exists());
        assert!(FileSink::rotated(&path, 1).exists());
        assert!(FileSink::rotated(&path, 2).exists());
        assert!(
            !FileSink::rotated(&path, 3).exists(),
            "oldest beyond keep is deleted"
        );
        for p in [
            path.clone(),
            FileSink::rotated(&path, 1),
            FileSink::rotated(&path, 2),
        ] {
            let len = std::fs::metadata(&p).unwrap().len();
            assert!(len <= 1024, "{} is {len}", p.display());
            assert!(
                std::fs::read_to_string(&p)
                    .unwrap()
                    .lines()
                    .all(|l| l == line)
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn file_sink_appends_to_existing_file() {
        let dir = tmp("append");
        let path = dir.join("e.jsonl");
        std::fs::write(&path, "old\n").unwrap();
        let mut s = FileSink::new(&path, 1 << 20, 3);
        s.write("new").await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old\nnew\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn file_sink_reports_unwritable_paths() {
        let mut s = FileSink::new("/nonexistent-dir/x/events.jsonl", 1 << 20, 3);
        assert!(s.write("a").await.is_err());
    }

    #[tokio::test]
    async fn redis_sink_returns_fast_when_unreachable() {
        let mut s = RedisStreamSink::new("redis://127.0.0.1:1", "k", 10).unwrap();
        let start = std::time::Instant::now();
        for _ in 0..5 {
            // Held for later, not an error, and never waiting for the connection.
            assert!(s.write("a").await.is_ok());
        }
        assert!(
            start.elapsed() < std::time::Duration::from_millis(100),
            "{:?}",
            start.elapsed()
        );
        assert!(RedisStreamSink::new("not a url", "k", 10).is_err());
    }

    /// Needs `MERLON_TEST_REDIS` (CI sets it); skipped locally without it.
    #[tokio::test]
    async fn redis_sink_writes_to_a_stream() {
        let Ok(url) = std::env::var("MERLON_TEST_REDIS") else {
            assert!(
                std::env::var_os("MERLON_REQUIRE_REDIS").is_none(),
                "MERLON_TEST_REDIS required"
            );
            return;
        };
        let key = format!("merlon:test:{}", std::process::id());
        let mut s = RedisStreamSink::new(&url, key.clone(), 100).unwrap();
        let mut ok = false;
        for _ in 0..100 {
            if s.write("{\"a\":1}").await.is_ok() {
                ok = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(ok, "sink should accept the event");
        let client = redis::Client::open(url.as_str()).unwrap();
        let mut c = client.get_multiplexed_async_connection().await.unwrap();
        let mut len = 0usize;
        for _ in 0..100 {
            len = redis::cmd("XLEN")
                .arg(&key)
                .query_async(&mut c)
                .await
                .unwrap();
            if len == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(len, 1);
        let _: () = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut c)
            .await
            .unwrap();
    }

    /// A sink that cannot connect yet keeps what it is given (up to the cap) and reports
    /// an error only when it has to drop the oldest.
    #[tokio::test]
    async fn redis_sink_holds_events_while_unreachable() {
        // Nothing listens on port 1.
        let mut s = RedisStreamSink::new("redis://127.0.0.1:1", "k", 10).unwrap();
        for i in 0..REDIS_BACKLOG {
            assert!(
                s.write(&format!("{{\"n\":{i}}}")).await.is_ok(),
                "line {i} is held"
            );
        }
        assert!(
            s.write("{\"n\":-1}").await.is_err(),
            "the oldest is dropped when full"
        );
        let q = s.backlog.lock().unwrap();
        assert_eq!(q.len(), REDIS_BACKLOG);
        assert_eq!(q.front().map(String::as_str), Some("{\"n\":1}"));
        assert_eq!(q.back().map(String::as_str), Some("{\"n\":-1}"));
    }

    /// Events written before the connection exists reach the stream once it does.
    #[tokio::test]
    async fn redis_sink_delivers_events_written_before_it_connected() {
        let Ok(url) = std::env::var("MERLON_TEST_REDIS") else {
            assert!(
                std::env::var_os("MERLON_REQUIRE_REDIS").is_none(),
                "MERLON_TEST_REDIS required"
            );
            return;
        };
        let key = format!("merlon:test:early:{}", std::process::id());
        let mut s = RedisStreamSink::new(&url, key.clone(), 100).unwrap();
        for i in 0..5 {
            s.write(&format!("{{\"n\":{i}}}")).await.unwrap();
        }
        let client = redis::Client::open(url.as_str()).unwrap();
        let mut c = client.get_multiplexed_async_connection().await.unwrap();
        let mut len = 0usize;
        for _ in 0..100 {
            len = redis::cmd("XLEN")
                .arg(&key)
                .query_async(&mut c)
                .await
                .unwrap();
            if len == 5 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let _: () = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(len, 5, "all five early events arrive");
    }
}
