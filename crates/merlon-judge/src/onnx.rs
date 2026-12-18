// SPDX-License-Identifier: Apache-2.0

//! The in-process ONNX backend (docs/design.md 5.4, ADR 0014).
//!
//! Loads a model from a registry directory holding `model.onnx`, `tokenizer.json`,
//! `calibration.json` and `card.json` (written by `merlon_train`). Requests are tokenised and
//! run on a small pool of worker threads, each with its own ONNX Runtime session, so the async
//! request path never blocks. The raw logits become distributions, are calibrated from
//! `calibration.json`, and come back as a [`JudgeResponse`].
//!
//! [`OnnxJudge::refresh`] hot-swaps a new model version: it loads and warms the new model
//! completely, then replaces the old one with one atomic pointer swap. Requests already running
//! finish on the old model. A new version that fails to load leaves the old one in place.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use ort::ep;
use ort::session::Session;
use ort::value::Tensor;
use serde::Deserialize;
use tokenizers::Tokenizer;
use tokio::sync::oneshot;

use crate::calibration::Calibration;
use crate::types::{
    Answer, Judge, JudgeError, JudgeRequest, JudgeResponse, Question, QuestionKind, validate,
};

/// Where the model runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// CPU (slow for a transformer; for tests and small deployments).
    Cpu,
    /// An NVIDIA GPU through the CUDA execution provider.
    Cuda {
        /// CUDA device index.
        device_id: i32,
    },
}

/// How to run the model.
#[derive(Debug, Clone)]
pub struct OnnxOptions {
    /// Path to the ONNX Runtime shared library. `None` uses `ORT_DYLIB_PATH`, then the
    /// system default.
    pub library: Option<PathBuf>,
    /// CPU or GPU.
    pub provider: Provider,
    /// Worker threads, each holding one session (and, on GPU, one copy of the weights).
    pub workers: usize,
    /// Intra-op threads per CPU session (0 = ONNX Runtime's default).
    pub intra_threads: usize,
    /// Requests that may wait for a worker before new ones are refused.
    pub queue: usize,
    /// Inferences run on a new model before it takes traffic.
    pub warmup: usize,
    /// Tokens the proxy builds model states for. A model that reads fewer is refused: the
    /// tokenizer would cut the state blindly. 0 disables the check.
    pub min_model_tokens: usize,
}

impl Default for OnnxOptions {
    fn default() -> Self {
        Self {
            library: None,
            provider: Provider::Cpu,
            workers: 1,
            intra_threads: 0,
            queue: 64,
            warmup: 5,
            min_model_tokens: 0,
        }
    }
}

/// `card.json`, the parts the runtime needs.
#[derive(Debug, Deserialize)]
struct Card {
    version: String,
    #[serde(default = "default_max_len")]
    max_len: usize,
    /// Output order of the `category` head. Falls back to the standard nine.
    #[serde(default)]
    categories: Vec<String>,
}

fn default_max_len() -> usize {
    512
}

fn standard_categories() -> Vec<String> {
    [
        "none",
        "sqli",
        "xss",
        "rce",
        "path_traversal",
        "ssrf",
        "credential_stuffing",
        "scraping",
        "business_logic",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

const OUT_MALICIOUS: &str = "malicious_logit";
const OUT_CATEGORY: &str = "category_logits";
const OUT_SEVERITY: &str = "severity_logits";

/// Raw model outputs for one request.
#[derive(Debug, Clone, PartialEq)]
pub struct RawOutputs {
    /// Logit that the request is malicious.
    pub malicious: f32,
    /// Logits per category, in `card.json` order.
    pub category: Vec<f32>,
    /// Logits per severity level 1 to 5.
    pub severity: Vec<f32>,
}

struct Job {
    text: String,
    /// When the job was queued.
    queued: Instant,
    /// When the caller stops waiting for the answer.
    deadline: Instant,
    reply: oneshot::Sender<Reply>,
}

/// What a worker sends back for one job.
enum Reply {
    /// The model ran.
    Done(Result<RawOutputs, String>),
    /// Not run: the job waited so long in the queue that the answer could no longer arrive
    /// before the caller's deadline.
    Expired,
}

/// Whether a worker should run a job it just took from the queue, or skip it.
///
/// Under overload the queue fills with jobs whose callers have already given up or soon will.
/// Running those keeps the workers busy with answers nobody reads, and every newer job then
/// waits past its deadline too, so almost nothing gets scored (docs/benchmarks/
/// throughput-sweep.md). Skipping them keeps the workers on jobs that can still make it.
///
/// A job is skipped when its caller is gone, or when an inference would end after the
/// deadline *because the job waited*. `run` is how long to allow for the inference: the typical
/// time plus a margin for the slower ones (`Load::run_estimate`), so a job that would most
/// likely finish late (a `timeout`, GPU time spent on an answer nobody reads) is skipped
/// instead. A model that is simply slower than the whole budget (a CPU deployment with a GPU
/// deadline) still runs every job, so its timing keeps being measured and a slow spell can
/// never lock the workers out.
fn worth_running(job: &Job, now: Instant, run: Duration) -> bool {
    if job.reply.is_closed() {
        return false;
    }
    let finishes_in_time =
        |start: Instant| start.checked_add(run).is_some_and(|t| t <= job.deadline);
    finishes_in_time(now) || !finishes_in_time(job.queued)
}

/// A moving average of recent inference times (weight 1/8 for the newest).
fn moving_average(prev: Duration, sample: Duration) -> Duration {
    if prev.is_zero() {
        return sample;
    }
    prev.checked_mul(7)
        .and_then(|p| p.checked_add(sample))
        .map_or(sample, |sum| sum / 8)
}

/// A moving average of how far inference times stray from the typical time (weight 1/4 for
/// the newest), the way TCP tracks round-trip variation.
fn moving_spread(prev: Duration, typical: Duration, sample: Duration) -> Duration {
    let dev = sample.abs_diff(typical);
    prev.checked_mul(3)
        .and_then(|p| p.checked_add(dev))
        .map_or(dev, |sum| sum / 4)
}

/// How many spreads above the typical time to allow for one inference. Two covers most slow
/// runs without refusing much work that would have made it.
const SPREAD_MARGIN: u32 = 2;

/// What the callers and the workers of one model version share about the load: how many jobs
/// are waiting and how long a typical inference takes.
#[derive(Default)]
struct Load {
    /// Jobs sent to the queue and not yet taken by a worker.
    waiting: AtomicUsize,
    /// Moving average of recent inference times, in nanoseconds (0 = not measured yet).
    typical_ns: AtomicU64,
    /// Moving average of how far inference times stray from `typical_ns`, in nanoseconds.
    spread_ns: AtomicU64,
}

impl Load {
    fn typical(&self) -> Duration {
        Duration::from_nanos(self.typical_ns.load(Ordering::Relaxed))
    }

    fn spread(&self) -> Duration {
        Duration::from_nanos(self.spread_ns.load(Ordering::Relaxed))
    }

    /// How long to allow for one inference: the typical time plus a margin for slower runs.
    fn run_estimate(&self) -> Duration {
        let margin = self.spread().saturating_mul(SPREAD_MARGIN);
        self.typical().saturating_add(margin)
    }

    fn record(&self, sample: Duration) {
        // Workers update these without a lock. A lost update between two of them only skews
        // the averages by one sample.
        let typical = self.typical();
        let nanos = |d: Duration| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        if !typical.is_zero() {
            let spread = moving_spread(self.spread(), typical, sample);
            self.spread_ns.store(nanos(spread), Ordering::Relaxed);
        }
        let next = moving_average(typical, sample);
        self.typical_ns.store(nanos(next), Ordering::Relaxed);
    }

    /// Counts one more job as waiting.
    fn enter(&self) {
        self.waiting.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one job as taken off the queue (or never sent).
    fn leave(&self) {
        // Saturating, so a job sent without `enter` (tests) can't wrap the counter.
        let mut n = self.waiting.load(Ordering::Relaxed);
        while n > 0 {
            match self
                .waiting
                .compare_exchange_weak(n, n - 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(now) => n = now,
            }
        }
    }
}

/// Whether a new job can still be answered before `deadline`, given how many are waiting.
///
/// The queue's configured size is fixed, but how much waiting a deadline allows depends on the
/// GPU, the request mix and the number of workers. This sizes the queue from the measured
/// inference time instead: with `waiting` jobs ahead and `workers` running in parallel, a new
/// job starts after about `waiting / workers * typical` and then needs `run` (the typical time
/// plus a margin for slower runs, `Load::run_estimate`). A job that can't make it is refused at
/// once (`expired`) instead of queueing only to be skipped or time out later. The margin is
/// added once, for the job's own run: the slow and fast runs ahead of it mostly even out.
///
/// No estimate yet, or a model slower than the whole deadline (a CPU deployment with a GPU
/// deadline): nothing is refused on the estimate, so the timing keeps being measured.
fn admits(
    waiting: usize,
    workers: usize,
    typical: Duration,
    run: Duration,
    deadline: Duration,
) -> bool {
    if typical.is_zero() || typical > deadline {
        return true;
    }
    let workers = (workers as u128).max(1);
    // Compared multiplied by `workers` to stay in integers.
    let queued = (waiting as u128).saturating_mul(typical.as_nanos());
    let own = workers.saturating_mul(run.as_nanos());
    queued.saturating_add(own) <= workers.saturating_mul(deadline.as_nanos())
}

/// One loaded model version: its workers, tokenizer settings and calibration.
struct Loaded {
    /// Waiting jobs and inference time, shared with the workers.
    load: Arc<Load>,
    /// Worker threads.
    workers: usize,
    version: String,
    categories: Vec<String>,
    calibration: Calibration,
    /// Taken (closed) on drop, which tells the workers to finish and exit.
    tx: Option<SyncSender<Job>>,
    /// The worker threads, joined on drop (see `Drop for Loaded`).
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    /// Wait for the workers when dropped, instead of leaving that to a helper thread.
    join_on_drop: AtomicBool,
    /// Identifies the files this was loaded from, for change detection.
    fingerprint: Fingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Fingerprint {
    dir: PathBuf,
    /// Modification time and size of each file that makes up a model version.
    files: Vec<Option<(SystemTime, u64)>>,
}

/// The files of one model version; a change to any of them is a new version.
const MODEL_FILES: [&str; 4] = [
    "model.onnx",
    "tokenizer.json",
    "calibration.json",
    "card.json",
];

fn fingerprint(registry: &Path) -> Result<Fingerprint, String> {
    let dir = registry
        .canonicalize()
        .map_err(|e| format!("{}: {e}", registry.display()))?;
    let files = MODEL_FILES
        .iter()
        .map(|f| {
            let m = std::fs::metadata(dir.join(f)).ok()?;
            Some((m.modified().ok()?, m.len()))
        })
        .collect();
    Ok(Fingerprint { dir, files })
}

/// The in-process ONNX judge.
pub struct OnnxJudge {
    registry: PathBuf,
    options: OnnxOptions,
    current: ArcSwap<Loaded>,
    /// Serialises refreshes.
    refreshing: Mutex<()>,
}

impl std::fmt::Debug for OnnxJudge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnnxJudge")
            .field("registry", &self.registry)
            .field("version", &self.version())
            .finish_non_exhaustive()
    }
}

/// The ONNX Runtime environment lives for the whole process.
static ENVIRONMENT: OnceLock<Result<ort::environment::Environment, String>> = OnceLock::new();

fn init_runtime(library: Option<&Path>) -> Result<(), String> {
    let env = ENVIRONMENT.get_or_init(|| {
        let builder = match library {
            Some(path) => ort::init_from(path).map_err(|e| format!("onnxruntime library: {e}"))?,
            None => ort::init(),
        };
        builder.build().map_err(|e| format!("onnxruntime: {e}"))
    });
    env.as_ref().map(|_| ()).map_err(Clone::clone)
}

impl OnnxJudge {
    /// Loads the model in `registry` (a directory, or a symlink to one) and starts its workers.
    ///
    /// This blocks while the model loads and warms up; call it at startup or from a blocking
    /// task.
    pub fn load(registry: impl Into<PathBuf>, options: OnnxOptions) -> Result<Self, String> {
        let registry = registry.into();
        init_runtime(options.library.as_deref())?;
        let loaded = Loaded::load(&registry, &options)?;
        Ok(Self {
            registry,
            options,
            current: ArcSwap::from_pointee(loaded),
            refreshing: Mutex::new(()),
        })
    }

    /// The model version currently serving requests.
    pub fn version(&self) -> String {
        self.current.load().version.clone()
    }

    /// Calibration version currently in use.
    pub fn calibration_version(&self) -> String {
        self.current.load().calibration.version.clone()
    }

    /// Loads a newer model from the registry, if the files changed, and swaps it in.
    ///
    /// Returns `Ok(true)` after a swap, `Ok(false)` if nothing changed. On error the previous
    /// model keeps serving. Blocking: call from a blocking task.
    pub fn refresh(&self) -> Result<bool, String> {
        let _one_at_a_time = self
            .refreshing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = fingerprint(&self.registry)?;
        if now == self.current.load().fingerprint {
            return Ok(false);
        }
        let loaded = Loaded::load(&self.registry, &self.options)?;
        tracing::info!(
            from = %self.current.load().version,
            to = %loaded.version,
            "onnx model swapped"
        );
        self.current.store(Arc::new(loaded));
        Ok(true)
    }

    /// Raw logits for `state` (no calibration). Used by parity checks and benchmarks.
    pub async fn raw(&self, state: &str, deadline: Duration) -> Result<RawOutputs, JudgeError> {
        let loaded = self.current.load_full();
        loaded.infer(state.to_owned(), deadline).await
    }
}

impl Loaded {
    fn load(registry: &Path, options: &OnnxOptions) -> Result<Self, String> {
        let fingerprint = fingerprint(registry)?;
        let dir = &fingerprint.dir;
        let card: Card = {
            let path = dir.join("card.json");
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?
        };
        if card.max_len < 8 {
            return Err("card.json: max_len is too small".to_owned());
        }
        if card.max_len < options.min_model_tokens {
            return Err(format!(
                "card.json: model reads {} tokens but judge.max_tokens is {}; the state would \
                 be cut blindly",
                card.max_len, options.min_model_tokens
            ));
        }
        let categories = if card.categories.is_empty() {
            standard_categories()
        } else {
            card.categories
        };
        let calibration = Calibration::from_file(&dir.join("calibration.json"))?;
        let mut tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| format!("tokenizer.json: {e}"))?;
        tokenizer.with_truncation(None).map_err(|e| e.to_string())?;
        tokenizer.with_padding(None);
        let tokenizer = Arc::new(tokenizer);

        let workers = options.workers.max(1);
        let (tx, rx) = sync_channel::<Job>(options.queue.max(1));
        let rx = Arc::new(Mutex::new(rx));
        let load = Arc::new(Load::default());
        let mut sessions = Vec::with_capacity(workers);
        for _ in 0..workers {
            sessions.push(build_session(&dir.join("model.onnx"), options)?);
        }
        let mut threads = Vec::with_capacity(workers);
        for (n, session) in sessions.into_iter().enumerate() {
            let (rx, tokenizer, max_len) = (Arc::clone(&rx), Arc::clone(&tokenizer), card.max_len);
            let load = Arc::clone(&load);
            threads.push(
                std::thread::Builder::new()
                    .name(format!("merlon-onnx-{n}"))
                    .spawn(move || worker(session, &tokenizer, max_len, &rx, &load))
                    .map_err(|e| format!("could not start an onnx worker: {e}"))?,
            );
        }
        let loaded = Self {
            load,
            workers,
            version: card.version,
            categories,
            calibration,
            tx: Some(tx),
            threads: Mutex::new(threads),
            join_on_drop: AtomicBool::new(false),
            fingerprint,
        };
        loaded.warm_up(options.warmup, workers)?;
        Ok(loaded)
    }

    /// Runs a few inferences on every worker so the first real request is not the slow one
    /// (CUDA kernels and memory pools are set up lazily).
    fn warm_up(&self, rounds: usize, workers: usize) -> Result<(), String> {
        let text = "method: GET\npath: /warmup\nquery: {}\nbody: null";
        for _ in 0..rounds.saturating_mul(workers) {
            let (reply, rx) = oneshot::channel();
            let now = Instant::now();
            let tx = self.sender()?;
            self.load.enter();
            let sent = tx.send(Job {
                text: text.to_owned(),
                queued: now,
                deadline: later(now, Duration::from_secs(300)),
                reply,
            });
            if sent.is_err() {
                self.load.leave();
                return Err("onnx workers stopped during warm-up".to_owned());
            }
            // Poll rather than `blocking_recv`, which panics inside a tokio runtime (load can
            // be called from async startup code).
            let mut rx = rx;
            let give_up = Instant::now() + Duration::from_secs(300);
            let result = loop {
                match rx.try_recv() {
                    Ok(r) => break r,
                    Err(oneshot::error::TryRecvError::Empty) if Instant::now() < give_up => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => return Err("onnx worker stopped during warm-up".to_owned()),
                }
            };
            match result {
                Reply::Done(Ok(_)) => {}
                Reply::Done(Err(e)) => return Err(format!("warm-up inference failed: {e}")),
                Reply::Expired => return Err("warm-up inference was skipped".to_owned()),
            }
        }
        Ok(())
    }

    fn sender(&self) -> Result<&SyncSender<Job>, String> {
        self.tx
            .as_ref()
            .ok_or_else(|| "onnx workers stopped".to_owned())
    }

    async fn infer(&self, text: String, deadline: Duration) -> Result<RawOutputs, JudgeError> {
        let (reply, rx) = oneshot::channel();
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| JudgeError::Unavailable("onnx workers stopped".to_owned()))?;
        let waiting = self.load.waiting.load(Ordering::Relaxed);
        if !admits(
            waiting,
            self.workers,
            self.load.typical(),
            self.load.run_estimate(),
            deadline,
        ) {
            return Err(JudgeError::Expired);
        }
        let now = Instant::now();
        let job = Job {
            text,
            queued: now,
            deadline: later(now, deadline),
            reply,
        };
        self.load.enter();
        tx.try_send(job).map_err(|e| {
            self.load.leave();
            match e {
                std::sync::mpsc::TrySendError::Full(_) => {
                    JudgeError::Unavailable("onnx queue is full".to_owned())
                }
                std::sync::mpsc::TrySendError::Disconnected(_) => {
                    JudgeError::Unavailable("onnx workers stopped".to_owned())
                }
            }
        })?;
        match tokio::time::timeout(deadline, rx).await {
            Err(_) => Err(JudgeError::Timeout),
            Ok(Err(_)) => Err(JudgeError::Unavailable("onnx worker stopped".to_owned())),
            // Skipped because it could not finish in time: shed load, reported early.
            Ok(Ok(Reply::Expired)) => Err(JudgeError::Expired),
            Ok(Ok(Reply::Done(Err(e)))) => Err(JudgeError::BadResponse(e)),
            Ok(Ok(Reply::Done(Ok(raw)))) => Ok(raw),
        }
    }
}

impl Drop for Loaded {
    fn drop(&mut self) {
        // Closing the queue tells the workers to finish what they have and exit. Their sessions
        // (and any GPU memory) are released as they do. Wait for that before the process can
        // exit: tearing down CUDA while a worker is still releasing a session crashes. A model
        // swapped out while serving is reaped on a helper thread, so no request ever waits.
        drop(self.tx.take());
        let handles = std::mem::take(
            &mut *self
                .threads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let join = move || {
            for h in handles {
                let _ = h.join();
            }
        };
        if self.join_on_drop.load(Ordering::Relaxed) {
            join();
        } else {
            let _ = std::thread::Builder::new()
                .name("merlon-onnx-reaper".to_owned())
                .spawn(join);
        }
    }
}

impl Drop for OnnxJudge {
    fn drop(&mut self) {
        self.current
            .load()
            .join_on_drop
            .store(true, Ordering::Relaxed);
    }
}

fn build_session(model: &Path, options: &OnnxOptions) -> Result<Session, String> {
    let err = |e: &dyn std::fmt::Display| format!("{}: {e}", model.display());
    let env = match ENVIRONMENT.get() {
        Some(Ok(env)) => env,
        Some(Err(e)) => return Err(e.clone()),
        None => return Err("the onnx runtime is not initialised".to_owned()),
    };
    let mut builder = Session::builder(env).map_err(|e| err(&e))?;
    if let Provider::Cuda { device_id } = options.provider {
        builder = builder
            .with_execution_providers([ep::CUDA::default()
                .with_device_id(device_id)
                .build()
                .error_on_failure()])
            .map_err(|e| err(&e))?;
    }
    if options.intra_threads > 0 {
        builder = builder
            .with_intra_threads(options.intra_threads)
            .map_err(|e| err(&e))?;
    }
    let session = builder.commit_from_file(model).map_err(|e| err(&e))?;
    let outputs: Vec<&str> = session.outputs().iter().map(|o| o.name()).collect();
    for want in [OUT_MALICIOUS, OUT_CATEGORY, OUT_SEVERITY] {
        if !outputs.contains(&want) {
            return Err(format!("{}: no output named {want}", model.display()));
        }
    }
    Ok(session)
}

/// Keeps the first two thirds and the last third of `max_len` tokens (the same rule as
/// `merlon_train.train.truncate_head_tail`).
fn truncate_head_tail(ids: &[u32], max_len: usize) -> Vec<i64> {
    if ids.len() <= max_len {
        return ids.iter().map(|&i| i64::from(i)).collect();
    }
    let head = max_len * 2 / 3;
    let tail = max_len - head;
    ids[..head]
        .iter()
        .chain(&ids[ids.len() - tail..])
        .map(|&i| i64::from(i))
        .collect()
}

/// `now + d`, or a day later if that overflows (it can't for real deadlines).
fn later(now: Instant, d: Duration) -> Instant {
    now.checked_add(d)
        .or_else(|| now.checked_add(Duration::from_secs(86_400)))
        .unwrap_or(now)
}

fn worker(
    mut session: Session,
    tokenizer: &Tokenizer,
    max_len: usize,
    rx: &Mutex<Receiver<Job>>,
    load: &Load,
) {
    // Each inference time feeds the shared estimate used to shed load (`worth_running`,
    // `admits`). A worker's first inference is left out: it sets up CUDA kernels and memory and
    // can take seconds.
    let mut first = true;
    loop {
        // Wait for work. The lock is held only while waiting, so idle workers queue up here
        // and each job goes to exactly one of them.
        let job = {
            let Ok(guard) = rx.lock() else { return };
            match guard.recv() {
                Ok(job) => job,
                Err(_) => return, // every sender is gone: this model was swapped out
            }
        };
        load.leave();
        if !worth_running(&job, Instant::now(), load.run_estimate()) {
            let _ = job.reply.send(Reply::Expired);
            continue;
        }
        let started = Instant::now();
        let result = run_one(&mut session, tokenizer, max_len, &job.text);
        if first {
            first = false;
        } else {
            load.record(started.elapsed());
        }
        let _ = job.reply.send(Reply::Done(result)); // the caller may have given up (deadline)
    }
}

fn run_one(
    session: &mut Session,
    tokenizer: &Tokenizer,
    max_len: usize,
    text: &str,
) -> Result<RawOutputs, String> {
    let encoding = tokenizer
        .encode(text, true)
        .map_err(|e| format!("tokenizer: {e}"))?;
    let ids = truncate_head_tail(encoding.get_ids(), max_len);
    let n = ids.len();
    let mask = vec![1_i64; n];
    let e = |e: ort::Error| e.to_string();
    let input_ids = Tensor::from_array(([1_usize, n], ids)).map_err(e)?;
    let attention = Tensor::from_array(([1_usize, n], mask)).map_err(e)?;
    let outputs = session
        .run(ort::inputs! { "input_ids" => input_ids, "attention_mask" => attention })
        .map_err(e)?;
    let get = |name: &str| -> Result<Vec<f32>, String> {
        let (_, data) = outputs[name].try_extract_tensor::<f32>().map_err(e)?;
        Ok(data.to_vec())
    };
    let malicious = *get(OUT_MALICIOUS)?
        .first()
        .ok_or_else(|| "empty malicious output".to_owned())?;
    Ok(RawOutputs {
        malicious,
        category: get(OUT_CATEGORY)?,
        severity: get(OUT_SEVERITY)?,
    })
}

fn softmax(logits: &[f32]) -> Vec<f32> {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let exps: Vec<f32> = logits.iter().map(|l| (l - max).exp()).collect();
    let sum: f32 = exps.iter().sum();
    exps.into_iter().map(|x| x / sum).collect()
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

/// Turns raw logits into the answers `questions` asked for.
fn answers_for(
    categories: &[String],
    questions: &[Question],
    raw: &RawOutputs,
) -> Result<BTreeMap<String, Answer>, JudgeError> {
    let bad = |m: String| JudgeError::BadResponse(m);
    let mut out = BTreeMap::new();
    for q in questions {
        let answer = match (q.id.as_str(), &q.kind) {
            ("malicious", QuestionKind::Boolean) => {
                let p = sigmoid(raw.malicious);
                Answer {
                    dist: BTreeMap::from([("true".to_owned(), p), ("false".to_owned(), 1.0 - p)]),
                    confidence: p.max(1.0 - p),
                    expected: None,
                }
            }
            ("category", QuestionKind::Choice { options }) => {
                if raw.category.len() != categories.len() {
                    return Err(bad("category head size does not match card.json".to_owned()));
                }
                let probs = softmax(&raw.category);
                let model: Vec<(String, f32)> = categories.iter().cloned().zip(probs).collect();
                restrict(&model, options, false)?
            }
            ("severity", QuestionKind::Scale { options }) => {
                let probs = softmax(&raw.severity);
                let levels: Vec<(String, f32)> = probs
                    .into_iter()
                    .enumerate()
                    .map(|(i, p)| ((i + 1).to_string(), p))
                    .collect();
                restrict(&levels, options, true)?
            }
            (id, _) => {
                return Err(bad(format!(
                    "the onnx model cannot answer question \"{id}\" as asked"
                )));
            }
        };
        out.insert(q.id.clone(), answer);
    }
    Ok(out)
}

/// The model's distribution limited to the options that were asked, renormalised.
fn restrict(
    model: &[(String, f32)],
    options: &[String],
    numeric: bool,
) -> Result<Answer, JudgeError> {
    let mut dist = BTreeMap::new();
    for o in options {
        let p = model
            .iter()
            .find(|(k, _)| k == o)
            .map(|(_, p)| *p)
            .ok_or_else(|| {
                JudgeError::BadResponse(format!("the onnx model has no option \"{o}\""))
            })?;
        dist.insert(o.clone(), p);
    }
    let sum: f32 = dist.values().sum();
    if sum <= 0.0 || !sum.is_finite() {
        return Err(JudgeError::BadResponse(
            "degenerate distribution".to_owned(),
        ));
    }
    for p in dist.values_mut() {
        *p /= sum;
    }
    let confidence = dist.values().copied().fold(0.0, f32::max);
    let expected = numeric.then(|| {
        dist.iter()
            .filter_map(|(k, p)| Some(k.parse::<f32>().ok()? * p))
            .sum()
    });
    Ok(Answer {
        dist,
        confidence,
        expected,
    })
}

#[async_trait]
impl Judge for OnnxJudge {
    async fn judge(
        &self,
        req: JudgeRequest,
        deadline: Duration,
    ) -> Result<JudgeResponse, JudgeError> {
        let started = Instant::now();
        let loaded = self.current.load_full();
        let raw = loaded.infer(req.state, deadline).await?;
        let mut answers = answers_for(&loaded.categories, &req.questions, &raw)?;
        loaded.calibration.apply(&mut answers);
        let resp = JudgeResponse {
            answers,
            model: loaded.version.clone(),
            calibration: loaded.calibration.version.clone(),
            latency_ms: started.elapsed().as_secs_f32() * 1000.0,
        };
        validate(&req.questions, &resp)?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests;
