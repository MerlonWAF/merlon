// SPDX-License-Identifier: Apache-2.0

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;

use super::*;

fn req(state: &str) -> JudgeRequest {
    JudgeRequest {
        state: state.to_owned(),
        questions: default_questions(),
        profile: "login".into(),
    }
}

#[test]
fn questions_use_the_wire_format() {
    let json = serde_json::to_value(default_questions()).unwrap();
    assert_eq!(json[0]["id"], "malicious");
    assert_eq!(json[0]["type"], "boolean");
    assert_eq!(json[1]["type"], "choice");
    assert_eq!(json[1]["options"][0], "none");
    assert_eq!(json[2]["type"], "scale");
    let back: Vec<Question> = serde_json::from_value(json).unwrap();
    assert_eq!(back, default_questions());
}

#[tokio::test]
async fn stub_is_deterministic_and_well_formed() {
    let j = StubJudge;
    let d = Duration::from_millis(50);
    let bad = j
        .judge(req("GET /s?q=1 union select password"), d)
        .await
        .unwrap();
    let good = j.judge(req("GET /hello"), d).await.unwrap();
    assert!(bad.answers["malicious"].dist["true"] > 0.9);
    assert!(good.answers["malicious"].dist["true"] < 0.1);
    assert_eq!(bad.answers["category"].top().unwrap().0, "sqli");
    assert_eq!(good.answers["category"].top().unwrap().0, "none");
    assert_eq!(
        bad,
        j.judge(req("GET /s?q=1 union select password"), d)
            .await
            .unwrap()
    );
    // The stub's own output passes the response validator.
    crate::types::validate(&default_questions(), &bad).unwrap();
}

#[tokio::test]
async fn stub_fault_injection() {
    let j = StubJudge;
    let d = Duration::from_millis(20);
    assert!(matches!(
        j.judge(req("STUB_ERROR"), d).await,
        Err(JudgeError::Unavailable(_))
    ));
    assert!(matches!(
        j.judge(req("STUB_TIMEOUT"), d).await,
        Err(JudgeError::Timeout)
    ));
}

#[tokio::test]
async fn calibrated_wrapper_applies_calibration() {
    let cal = Calibration::from_json(
        r#"{"version":"ts-test","heads":{"malicious":{"temperature":3.0}}}"#,
    )
    .unwrap();
    let j = Calibrated::new(Arc::new(StubJudge), cal);
    let r = j
        .judge(req("union select"), Duration::from_millis(50))
        .await
        .unwrap();
    assert_eq!(r.calibration, "ts-test");
    let p = r.answers["malicious"].dist["true"];
    assert!(p < 0.95 && p > 0.5, "{p}");
}

/// A tiny h2c server. `handler` gets the request body and returns (status, body).
async fn serve(
    handler: impl Fn(String) -> (u16, String) + Send + Sync + 'static,
    delay: Duration,
) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let handler = Arc::clone(&handler);
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let svc = service_fn(move |r: Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(r.version(), hyper::Version::HTTP_2, "must use HTTP/2");
                        assert_eq!(r.uri().path(), "/v1/judge");
                        let body = r.into_body().collect().await.unwrap().to_bytes();
                        tokio::time::sleep(delay).await;
                        let (status, out) = handler(String::from_utf8_lossy(&body).into_owned());
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(out)))
                                .unwrap(),
                        )
                    }
                });
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (url, hits)
}

fn remote(url: &str) -> RemoteJudge {
    RemoteJudge::new(&RemoteOptions {
        url: url.to_owned(),
        ..RemoteOptions::default()
    })
    .unwrap()
}

#[tokio::test]
async fn remote_sends_the_wire_format_over_http2_and_parses_the_reply() {
    let stub_reply = serde_json::to_string(
        &StubJudge
            .judge(req("union select"), Duration::from_millis(50))
            .await
            .unwrap(),
    )
    .unwrap();
    let (url, hits) = serve(
        move |body| {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["profile"], "login");
            assert_eq!(v["deadlineMs"], 500);
            assert_eq!(v["state"], "union select");
            assert_eq!(v["questions"][0]["type"], "boolean");
            (200, stub_reply.clone())
        },
        Duration::ZERO,
    )
    .await;
    let r = remote(&url)
        .judge(req("union select"), Duration::from_millis(500))
        .await
        .unwrap();
    assert_eq!(r.model, "stub-1");
    assert!(r.answers["malicious"].dist["true"] > 0.9);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn remote_failures_map_to_typed_errors() {
    let d = Duration::from_millis(300);
    // Slow server: deadline.
    let (url, _) = serve(|_| (200, "{}".into()), Duration::from_millis(600)).await;
    assert!(matches!(
        remote(&url).judge(req("x"), d).await,
        Err(JudgeError::Timeout)
    ));
    // Server error.
    let (url, _) = serve(|_| (503, String::new()), Duration::ZERO).await;
    assert!(matches!(
        remote(&url).judge(req("x"), d).await,
        Err(JudgeError::Unavailable(_))
    ));
    // Garbage and incomplete bodies.
    let (url, _) = serve(|_| (200, "nope".into()), Duration::ZERO).await;
    assert!(matches!(
        remote(&url).judge(req("x"), d).await,
        Err(JudgeError::BadResponse(_))
    ));
    let (url, _) = serve(
        |_| {
            (
                200,
                r#"{"answers":{},"model":"m","calibration":"none","latencyMs":1}"#.into(),
            )
        },
        Duration::ZERO,
    )
    .await;
    assert!(matches!(
        remote(&url).judge(req("x"), d).await,
        Err(JudgeError::BadResponse(_))
    ));
    // Nothing listening.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    assert!(matches!(
        remote(&dead).judge(req("x"), d).await,
        Err(JudgeError::Unavailable(_))
    ));
}

#[tokio::test]
async fn remote_rejects_distributions_that_are_not_probabilities() {
    let mut r = StubJudge
        .judge(req("x"), Duration::from_millis(50))
        .await
        .unwrap();
    r.answers
        .get_mut("malicious")
        .unwrap()
        .dist
        .insert("true".into(), 0.9);
    r.answers
        .get_mut("malicious")
        .unwrap()
        .dist
        .insert("false".into(), 0.9);
    let body = serde_json::to_string(&r).unwrap();
    let (url, _) = serve(move |_| (200, body.clone()), Duration::ZERO).await;
    assert!(matches!(
        remote(&url)
            .judge(req("x"), Duration::from_millis(300))
            .await,
        Err(JudgeError::BadResponse(_))
    ));
}

#[test]
fn bad_urls_are_rejected() {
    assert!(
        RemoteJudge::new(&RemoteOptions {
            url: "ftp://x".into(),
            ..RemoteOptions::default()
        })
        .is_err()
    );
}
