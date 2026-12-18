// SPDX-License-Identifier: Apache-2.0

//! `RemoteJudge` against the real Python service (stub backend), checking that the two
//! sides agree on the wire format over HTTP/2.
//!
//! Needs a running service: `python -m merlon_judge_service --backend stub --port 8000`,
//! and `MERLON_TEST_JUDGE=http://127.0.0.1:8000`. Skipped without it unless
//! `MERLON_REQUIRE_JUDGE` is set, as in CI.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use merlon_judge::{
    Judge, JudgeError, JudgeRequest, Question, QuestionKind, RemoteJudge, RemoteOptions,
    default_questions,
};

fn judge() -> Option<RemoteJudge> {
    let Ok(url) = std::env::var("MERLON_TEST_JUDGE") else {
        assert!(
            std::env::var_os("MERLON_REQUIRE_JUDGE").is_none(),
            "MERLON_TEST_JUDGE is not set"
        );
        eprintln!("skipping: MERLON_TEST_JUDGE not set");
        return None;
    };
    Some(
        RemoteJudge::new(&RemoteOptions {
            url,
            ..RemoteOptions::default()
        })
        .unwrap(),
    )
}

fn req(state: &str, questions: Vec<Question>) -> JudgeRequest {
    JudgeRequest {
        state: state.to_owned(),
        questions,
        profile: "login".to_owned(),
    }
}

#[tokio::test]
async fn default_questions_round_trip() {
    let Some(j) = judge() else { return };
    let d = Duration::from_millis(500);
    let bad = j
        .judge(
            req("GET /s?q=1 union select password", default_questions()),
            d,
        )
        .await
        .unwrap();
    assert!(bad.answers["malicious"].dist["true"] > 0.9);
    assert_eq!(bad.answers["category"].top().unwrap().0, "sqli");
    assert!(bad.answers["severity"].expected.unwrap() > 3.0);
    assert_eq!(bad.model, "stub-1");
    let good = j
        .judge(req("GET /hello", default_questions()), d)
        .await
        .unwrap();
    assert!(good.answers["malicious"].dist["true"] < 0.1);
}

#[tokio::test]
async fn custom_questions_and_failures() {
    let Some(j) = judge() else { return };
    let q = vec![
        Question {
            id: "malicious".into(),
            text: None,
            kind: QuestionKind::Boolean,
        },
        Question {
            id: "kind".into(),
            text: Some("What is it?".into()),
            kind: QuestionKind::Choice {
                options: vec!["a".into(), "b".into(), "none".into()],
            },
        },
    ];
    let r = j
        .judge(req("hello", q.clone()), Duration::from_millis(500))
        .await
        .unwrap();
    assert_eq!(r.answers.len(), 2);
    // A slow backend hits the deadline; a failing one is an error, not a panic.
    assert!(matches!(
        j.judge(req("STUB_SLOW", q.clone()), Duration::from_millis(100))
            .await,
        Err(JudgeError::Timeout)
    ));
    assert!(matches!(
        j.judge(req("STUB_ERROR", q), Duration::from_millis(500))
            .await,
        Err(JudgeError::Unavailable(_))
    ));
}
