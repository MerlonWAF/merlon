// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Tests against the tiny fixture models in `tests/corpora/onnx/` (see
//! `scripts/make-tiny-onnx.py`). They need the ONNX Runtime library: set `ORT_DYLIB_PATH`
//! (the dev image does). Skipped without it unless `MERLON_REQUIRE_ORT` is set.

use super::*;
use crate::types::default_questions;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpora/onnx")
}

fn runtime_available() -> bool {
    let ok = std::env::var_os("ORT_DYLIB_PATH").is_some();
    assert!(
        ok || std::env::var_os("MERLON_REQUIRE_ORT").is_none(),
        "ORT_DYLIB_PATH is required"
    );
    ok
}

fn req(state: &str) -> JudgeRequest {
    JudgeRequest {
        state: state.to_owned(),
        questions: default_questions(),
        profile: "test".to_owned(),
    }
}

const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
struct Expected {
    state: String,
    tokens: usize,
    malicious_logit: f32,
    category_logits: Vec<f32>,
    severity_logits: Vec<f32>,
}

fn expected(dir: &str) -> Vec<Expected> {
    let text = std::fs::read_to_string(fixtures().join(dir).join("expected.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("merlon-onnx-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn rust_logits_match_python_to_1e_minus_4() {
    if !runtime_available() {
        return;
    }
    let judge = OnnxJudge::load(fixtures().join("tiny-v1"), OnnxOptions::default()).unwrap();
    let cases = expected("tiny-v1");
    assert!(cases.iter().any(|c| c.tokens == 16), "a truncated probe");
    for c in cases {
        let raw = judge.raw(&c.state, DEADLINE).await.unwrap();
        let close = |a: f32, b: f32| (a - b).abs() < 1e-4;
        assert!(
            close(raw.malicious, c.malicious_logit),
            "{:?}: {} vs {}",
            c.state,
            raw.malicious,
            c.malicious_logit
        );
        assert_eq!(raw.category.len(), c.category_logits.len());
        assert!(
            raw.category
                .iter()
                .zip(&c.category_logits)
                .all(|(a, b)| close(*a, *b))
        );
        assert!(
            raw.severity
                .iter()
                .zip(&c.severity_logits)
                .all(|(a, b)| close(*a, *b))
        );
    }
}

#[tokio::test]
async fn answers_are_calibrated_distributions() {
    if !runtime_available() {
        return;
    }
    let judge = OnnxJudge::load(fixtures().join("tiny-v2"), OnnxOptions::default()).unwrap();
    let benign = judge
        .judge(req("hello shop order"), DEADLINE)
        .await
        .unwrap();
    let attack = judge
        .judge(req("union select passwd"), DEADLINE)
        .await
        .unwrap();
    assert_eq!(attack.model, "tiny-v2");
    assert_eq!(attack.calibration, "ts-tiny-v2");
    let p = |r: &JudgeResponse| r.answers["malicious"].dist["true"];
    assert!(
        p(&attack) > 0.5 && p(&benign) < 0.5,
        "{} {}",
        p(&attack),
        p(&benign)
    );
    // tiny-v2 has bias -1 and temperature 2: sigmoid((1.5 * 5 / 3 * ... ) / 2) from the raw logit.
    let want = {
        let raw = judge.raw("union select passwd", DEADLINE).await.unwrap();
        1.0 / (1.0 + (-raw.malicious / 2.0).exp())
    };
    assert!((p(&attack) - want).abs() < 1e-5);
    let cat = &attack.answers["category"];
    assert_eq!(cat.top().unwrap().0, "sqli");
    assert_eq!(attack.answers["severity"].dist.len(), 5);
    assert!(attack.answers["severity"].expected.is_some());
    assert!((cat.dist.values().sum::<f32>() - 1.0).abs() < 1e-4);
}

#[tokio::test]
async fn a_subset_of_options_is_renormalised_and_unknown_ones_are_refused() {
    if !runtime_available() {
        return;
    }
    let judge = OnnxJudge::load(fixtures().join("tiny-v1"), OnnxOptions::default()).unwrap();
    let mut r = req("script alert");
    r.questions = vec![Question {
        id: "category".to_owned(),
        text: None,
        kind: QuestionKind::Choice {
            options: vec!["sqli".to_owned(), "xss".to_owned()],
        },
    }];
    let resp = judge.judge(r.clone(), DEADLINE).await.unwrap();
    let dist = &resp.answers["category"].dist;
    assert!((dist.values().sum::<f32>() - 1.0).abs() < 1e-4);
    assert!(dist["xss"] > dist["sqli"]);

    r.questions = vec![Question {
        id: "category".to_owned(),
        text: None,
        kind: QuestionKind::Choice {
            options: vec!["nonsense".to_owned()],
        },
    }];
    assert!(matches!(
        judge.judge(r.clone(), DEADLINE).await,
        Err(JudgeError::BadResponse(_))
    ));
    r.questions = vec![Question {
        id: "mood".to_owned(),
        text: None,
        kind: QuestionKind::Boolean,
    }];
    assert!(matches!(
        judge.judge(r, DEADLINE).await,
        Err(JudgeError::BadResponse(_))
    ));
}

#[tokio::test]
async fn hot_swap_replaces_the_model_and_a_bad_version_changes_nothing() {
    if !runtime_available() {
        return;
    }
    let registry = temp("swap");
    copy_dir(&fixtures().join("tiny-v1"), &registry);
    let judge = OnnxJudge::load(&registry, OnnxOptions::default()).unwrap();
    assert_eq!(judge.version(), "tiny-v1");
    assert!(!judge.refresh().unwrap(), "nothing changed yet");
    let before = judge.judge(req("union select"), DEADLINE).await.unwrap();

    // A broken new version is refused and the old model keeps serving.
    std::fs::write(registry.join("tokenizer.json"), "not json").unwrap();
    assert!(judge.refresh().is_err());
    assert_eq!(judge.version(), "tiny-v1");
    assert!(judge.judge(req("union select"), DEADLINE).await.is_ok());

    // A good new version takes over, model and calibration together.
    copy_dir(&fixtures().join("tiny-v2"), &registry);
    assert!(judge.refresh().unwrap());
    assert_eq!(judge.version(), "tiny-v2");
    assert_eq!(judge.calibration_version(), "ts-tiny-v2");
    let after = judge.judge(req("union select"), DEADLINE).await.unwrap();
    assert_eq!(after.model, "tiny-v2");
    assert_ne!(
        before.answers["malicious"].dist["true"],
        after.answers["malicious"].dist["true"]
    );
    assert!(!judge.refresh().unwrap());
    let _ = std::fs::remove_dir_all(registry);
}

#[tokio::test]
async fn requests_in_flight_across_a_swap_all_succeed() {
    if !runtime_available() {
        return;
    }
    let registry = temp("flight");
    copy_dir(&fixtures().join("tiny-v1"), &registry);
    let judge = Arc::new(
        OnnxJudge::load(
            &registry,
            OnnxOptions {
                workers: 2,
                queue: 512,
                ..OnnxOptions::default()
            },
        )
        .unwrap(),
    );
    let mut tasks = Vec::new();
    for i in 0..200 {
        let j = Arc::clone(&judge);
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(i % 20)).await;
            j.judge(req("union select passwd"), DEADLINE).await
        }));
    }
    copy_dir(&fixtures().join("tiny-v2"), &registry);
    let swapper = Arc::clone(&judge);
    let swap = tokio::task::spawn_blocking(move || swapper.refresh());
    for t in tasks {
        let r = t.await.unwrap().expect("no request fails during a swap");
        assert!(r.model == "tiny-v1" || r.model == "tiny-v2");
    }
    assert!(swap.await.unwrap().unwrap());
    let _ = std::fs::remove_dir_all(registry);
}

#[test]
fn a_missing_registry_is_an_error_not_a_panic() {
    if !runtime_available() {
        return;
    }
    assert!(OnnxJudge::load("/nonexistent/merlon", OnnxOptions::default()).is_err());
    let empty = temp("empty");
    assert!(OnnxJudge::load(&empty, OnnxOptions::default()).is_err());
    let _ = std::fs::remove_dir_all(empty);
}

#[test]
fn a_model_that_reads_fewer_tokens_than_the_proxy_builds_is_refused() {
    if !runtime_available() {
        return;
    }
    // tiny-v1 reads 16 tokens.
    let too_short = OnnxOptions {
        min_model_tokens: 512,
        ..OnnxOptions::default()
    };
    let err = OnnxJudge::load(fixtures().join("tiny-v1"), too_short)
        .err()
        .unwrap();
    assert!(err.contains("512"), "{err}");
    let fits = OnnxOptions {
        min_model_tokens: 16,
        ..OnnxOptions::default()
    };
    assert!(OnnxJudge::load(fixtures().join("tiny-v1"), fits).is_ok());
}

#[test]
fn truncation_keeps_head_and_tail() {
    let ids: Vec<u32> = (0..100).collect();
    let out = truncate_head_tail(&ids, 30);
    assert_eq!(out.len(), 30);
    assert_eq!(&out[..20], &(0..20).collect::<Vec<i64>>()[..]);
    assert_eq!(&out[20..], &(90..100).collect::<Vec<i64>>()[..]);
    assert_eq!(truncate_head_tail(&ids[..10], 30).len(), 10);
}

#[tokio::test]
async fn a_full_queue_refuses_new_requests_instead_of_waiting() {
    if !runtime_available() {
        return;
    }
    let judge = Arc::new(
        OnnxJudge::load(
            fixtures().join("tiny-v1"),
            OnnxOptions {
                queue: 1,
                ..OnnxOptions::default()
            },
        )
        .unwrap(),
    );
    let mut tasks = Vec::new();
    for _ in 0..300 {
        let j = Arc::clone(&judge);
        tasks.push(tokio::spawn(async move {
            j.judge(req("union select"), DEADLINE).await
        }));
    }
    let (mut ok, mut refused) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(JudgeError::Unavailable(_)) => refused += 1,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert!(ok > 0 && refused > 0, "ok {ok}, refused {refused}");
}

fn job(queued: Instant, deadline: Instant) -> (Job, oneshot::Receiver<Reply>) {
    let (reply, rx) = oneshot::channel();
    let job = Job {
        text: "union select".to_owned(),
        queued,
        deadline,
        reply,
    };
    (job, rx)
}

const MS: Duration = Duration::from_millis(1);

#[test]
fn a_job_that_can_still_finish_in_time_runs() {
    let t0 = Instant::now();
    let (j, _rx) = job(t0, t0 + 25 * MS);
    assert!(worth_running(&j, t0, 5 * MS));
    assert!(worth_running(&j, t0 + 20 * MS, 5 * MS));
}

#[test]
fn a_job_that_waited_too_long_to_finish_in_time_is_skipped() {
    let t0 = Instant::now();
    let (j, _rx) = job(t0, t0 + 25 * MS);
    assert!(!worth_running(&j, t0 + 21 * MS, 5 * MS));
    assert!(!worth_running(&j, t0 + 30 * MS, 5 * MS));
}

#[test]
fn a_job_whose_caller_is_gone_is_skipped() {
    let t0 = Instant::now();
    let (j, rx) = job(t0, t0 + 25 * MS);
    drop(rx);
    assert!(!worth_running(&j, t0, 5 * MS));
}

#[test]
fn a_model_slower_than_the_whole_budget_still_runs_every_job() {
    // A CPU model at 180 ms with a 25 ms deadline: skipping on the estimate would skip
    // everything forever, and the estimate would never be measured again.
    let t0 = Instant::now();
    let (j, _rx) = job(t0, t0 + 25 * MS);
    assert!(worth_running(&j, t0 + 10 * MS, 180 * MS));
}

#[test]
fn the_moving_average_follows_recent_inference_times() {
    assert_eq!(moving_average(Duration::ZERO, 6 * MS), 6 * MS);
    assert_eq!(moving_average(8 * MS, 16 * MS), 9 * MS);
    let mut t = 100 * MS;
    for _ in 0..60 {
        t = moving_average(t, 5 * MS);
    }
    assert!(t < 6 * MS, "{t:?}");
}

#[test]
fn the_queue_admits_only_what_can_finish_before_the_deadline() {
    // 5 ms per inference with no variation, 25 ms deadline, one worker: a job with 4 ahead
    // finishes at about 25 ms and is admitted; with 5 ahead it would finish at 30 ms.
    let steady = |waiting, workers, t| admits(waiting, workers, t, t, 25 * MS);
    assert!(steady(0, 1, 5 * MS));
    assert!(steady(4, 1, 5 * MS));
    assert!(!steady(5, 1, 5 * MS));
    // Two workers drain the queue twice as fast.
    assert!(steady(8, 2, 5 * MS));
    assert!(!steady(9, 2, 5 * MS));
    // A faster card allows a longer queue for the same deadline.
    assert!(steady(20, 1, MS));
}

#[test]
fn the_margin_for_slow_runs_is_left_free() {
    // Same model, but its runs vary: allowing 10 ms for the job's own run leaves room for 3
    // ahead instead of 4. The margin counts once, not for every job ahead.
    assert!(admits(3, 1, 5 * MS, 10 * MS, 25 * MS));
    assert!(!admits(4, 1, 5 * MS, 10 * MS, 25 * MS));
    // And a job that would most likely finish late is skipped at the worker.
    let t0 = Instant::now();
    let (j, _rx) = job(t0, t0 + 25 * MS);
    assert!(worth_running(&j, t0 + 15 * MS, 10 * MS));
    assert!(!worth_running(&j, t0 + 16 * MS, 10 * MS));
}

#[test]
fn the_run_estimate_tracks_how_much_inference_times_vary() {
    let load = Load::default();
    for _ in 0..50 {
        load.record(5 * MS);
    }
    // Steady runs: no margin.
    assert_eq!(load.run_estimate(), 5 * MS);
    // Runs alternating 4 and 6 ms: typical about 5 ms, spread about 1 ms, so about 7 ms.
    for i in 0..200 {
        load.record(if i % 2 == 0 { 4 * MS } else { 6 * MS });
    }
    let est = load.run_estimate();
    assert!(est > 6 * MS && est < 8 * MS, "{est:?}");
    // Steady again: the margin fades.
    for _ in 0..100 {
        load.record(5 * MS);
    }
    assert!(
        load.run_estimate() < 5 * MS + MS / 10,
        "{:?}",
        load.run_estimate()
    );
}

#[test]
fn the_queue_admits_everything_without_a_usable_estimate() {
    // Not measured yet.
    assert!(admits(1000, 1, Duration::ZERO, Duration::ZERO, 25 * MS));
    // A CPU model slower than the whole deadline: refusing on the estimate would refuse
    // everything forever, so it behaves as before (the configured queue size still applies).
    assert!(admits(1000, 1, 180 * MS, 200 * MS, 25 * MS));
}

#[test]
fn the_load_counter_never_goes_below_zero() {
    let load = Load::default();
    load.leave();
    assert_eq!(load.waiting.load(Ordering::Relaxed), 0);
    load.enter();
    load.enter();
    load.leave();
    assert_eq!(load.waiting.load(Ordering::Relaxed), 1);
}

#[test]
fn shed_load_has_its_own_label() {
    assert_eq!(JudgeError::Expired.label(), "expired");
    assert_eq!(JudgeError::Timeout.label(), "timeout");
}

#[tokio::test]
async fn a_request_that_cannot_finish_in_time_is_refused_at_once_as_expired() {
    if !runtime_available() {
        return;
    }
    let judge = OnnxJudge::load(fixtures().join("tiny-v1"), OnnxOptions::default()).unwrap();
    let loaded = judge.current.load();
    // Pretend 10 jobs are waiting on a 5 ms model, with a 25 ms deadline.
    loaded.load.waiting.store(10, Ordering::Relaxed);
    loaded.load.typical_ns.store(5_000_000, Ordering::Relaxed);
    let started = Instant::now();
    let err = judge.judge(req("union select"), 25 * MS).await.unwrap_err();
    assert!(matches!(err, JudgeError::Expired), "{err}");
    assert!(
        started.elapsed() < 25 * MS,
        "refused only after {:?}",
        started.elapsed()
    );
    // Once the queue drains, requests are admitted again.
    loaded.load.waiting.store(0, Ordering::Relaxed);
    assert!(judge.judge(req("union select"), DEADLINE).await.is_ok());
}

#[tokio::test]
async fn a_worker_skips_a_job_that_can_no_longer_finish_in_time() {
    if !runtime_available() {
        return;
    }
    let judge = OnnxJudge::load(fixtures().join("tiny-v1"), OnnxOptions::default()).unwrap();
    let loaded = judge.current.load();
    let now = Instant::now();
    let (expired, rx) = job(now - Duration::from_secs(1), now - MS);
    loaded.sender().unwrap().send(expired).unwrap();
    assert!(matches!(rx.await.unwrap(), Reply::Expired));
    // A job with time left still runs on the same worker.
    let (fresh, rx) = job(now, now + DEADLINE);
    loaded.sender().unwrap().send(fresh).unwrap();
    assert!(matches!(rx.await.unwrap(), Reply::Done(Ok(_))));
}

// --- the real model (not in the repository: set MERLON_TEST_MODEL) --------------------------

#[derive(Deserialize)]
struct Parity {
    cases: Vec<Expected>,
}

fn real_model() -> Option<PathBuf> {
    let dir = std::env::var_os("MERLON_TEST_MODEL").map(PathBuf::from);
    assert!(
        dir.is_some() || std::env::var_os("MERLON_REQUIRE_MODEL").is_none(),
        "MERLON_TEST_MODEL is required"
    );
    dir
}

/// The golden file: `parity-m4-v1.json`, or the one named by `MERLON_TEST_PARITY` (for the
/// model in `MERLON_TEST_MODEL`, e.g. `parity-m8-1024.json`).
fn parity_cases() -> Vec<Expected> {
    let name = std::env::var("MERLON_TEST_PARITY").unwrap_or_else(|_| "parity-m4-v1.json".into());
    let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
    serde_json::from_str::<Parity>(&text).unwrap().cases
}

/// The exported model, run by `ort` on CPU, reproduces the Python outputs to 1e-4.
#[tokio::test]
async fn real_model_matches_python_on_cpu() {
    let Some(dir) = real_model() else { return };
    if !runtime_available() {
        return;
    }
    let judge = OnnxJudge::load(dir, OnnxOptions::default()).unwrap();
    let cases = parity_cases();
    assert!(cases.len() >= 20);
    let mut worst = 0.0_f32;
    for c in &cases {
        let raw = judge.raw(&c.state, Duration::from_secs(60)).await.unwrap();
        let diffs = std::iter::once((raw.malicious - c.malicious_logit).abs())
            .chain(
                raw.category
                    .iter()
                    .zip(&c.category_logits)
                    .map(|(a, b)| (a - b).abs()),
            )
            .chain(
                raw.severity
                    .iter()
                    .zip(&c.severity_logits)
                    .map(|(a, b)| (a - b).abs()),
            );
        for d in diffs {
            worst = worst.max(d);
        }
    }
    assert!(worst < 1e-4, "largest logit difference {worst}");
}

/// On GPU (fp16), kernels differ, so logits agree loosely and clear decisions exactly.
#[tokio::test]
async fn real_model_on_gpu_makes_the_same_decisions() {
    let Some(dir) = real_model() else { return };
    if std::env::var_os("MERLON_TEST_GPU").is_none() || !runtime_available() {
        return;
    }
    let judge = OnnxJudge::load(
        dir,
        OnnxOptions {
            provider: Provider::Cuda { device_id: 0 },
            ..OnnxOptions::default()
        },
    )
    .unwrap();
    let mut worst = 0.0_f32;
    for c in parity_cases() {
        let raw = judge.raw(&c.state, Duration::from_secs(60)).await.unwrap();
        worst = worst.max((raw.malicious - c.malicious_logit).abs());
        assert_eq!(
            raw.malicious > 0.0,
            c.malicious_logit > 0.0,
            "decision flipped"
        );
        let top = |v: &[f32]| {
            v.iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
                .map(|x| x.0)
        };
        // fp16 moves logits by a few tenths, so the top category is only compared when the
        // reference has a clear winner (a near-tie may legitimately go either way).
        let mut sorted = c.category_logits.clone();
        sorted.sort_by(|a, b| b.total_cmp(a));
        if sorted[0] - sorted[1] > 0.5 {
            assert_eq!(
                top(&raw.category),
                top(&c.category_logits),
                "category flipped: gpu {:?} vs golden {:?}",
                raw.category,
                c.category_logits
            );
        }
    }
    eprintln!("gpu parity: largest malicious logit difference {worst}");
    // The shipped model is fp16, and fp16 GPU kernels drift more than the CPU run (0.04): on
    // m10 the worst of 48 states moves 0.37 (logit 2.53 to 2.15, p 0.926 to 0.896) and the
    // rest by under 0.17. Decisions at logit 0 and clear category winners still match.
    assert!(worst < 0.5, "largest malicious logit difference {worst}");
}

/// The deployment pattern: version directories side by side and a `current` symlink flipped to
/// the new one (an atomic rename), which is what `judge.registry = "models/current"` follows.
#[cfg(unix)]
#[tokio::test]
async fn flipping_the_current_symlink_swaps_the_model() {
    if !runtime_available() {
        return;
    }
    let root = temp("symlink");
    copy_dir(&fixtures().join("tiny-v1"), &root.join("v1"));
    copy_dir(&fixtures().join("tiny-v2"), &root.join("v2"));
    std::os::unix::fs::symlink("v1", root.join("current")).unwrap();
    let judge = OnnxJudge::load(root.join("current"), OnnxOptions::default()).unwrap();
    assert_eq!(judge.version(), "tiny-v1");
    assert!(!judge.refresh().unwrap());

    std::os::unix::fs::symlink("v2", root.join("current.next")).unwrap();
    std::fs::rename(root.join("current.next"), root.join("current")).unwrap();
    assert!(judge.refresh().unwrap());
    assert_eq!(judge.version(), "tiny-v2");
    assert_eq!(
        judge
            .judge(req("union select"), DEADLINE)
            .await
            .unwrap()
            .model,
        "tiny-v2"
    );
    let _ = std::fs::remove_dir_all(root);
}
