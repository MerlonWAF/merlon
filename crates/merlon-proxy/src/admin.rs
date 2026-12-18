// SPDX-License-Identifier: Apache-2.0

//! The admin listener: `/healthz`, `/readyz` and `/metrics`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use http::{Method, Response, StatusCode};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;

use crate::metrics::Metrics;

/// Serves health and metrics endpoints.
#[derive(Debug)]
pub struct AdminApp {
    metrics: Arc<Metrics>,
    ready: Arc<AtomicBool>,
}

impl AdminApp {
    /// Creates the admin app. `ready` drives `/readyz`.
    pub fn new(metrics: Arc<Metrics>, ready: Arc<AtomicBool>) -> Self {
        Self { metrics, ready }
    }

    /// Builds the response for a method and path. Separated from the session for tests.
    pub fn respond(&self, method: &Method, path: &str) -> Response<Vec<u8>> {
        if method != Method::GET && method != Method::HEAD {
            return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        }
        match path {
            // Liveness: the process is up and serving.
            "/healthz" => text(StatusCode::OK, "ok\n"),
            // Readiness: the server has finished starting. From M1 this also checks
            // that dependencies (Redis, the signature engine) are usable.
            "/readyz" => {
                if self.ready.load(Ordering::Acquire) {
                    text(StatusCode::OK, "ready\n")
                } else {
                    text(StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
                }
            }
            "/metrics" => build(
                StatusCode::OK,
                "text/plain; version=0.0.4; charset=utf-8",
                self.metrics.render(),
            ),
            _ => text(StatusCode::NOT_FOUND, "not found\n"),
        }
    }
}

#[async_trait]
impl ServeHttp for AdminApp {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let req = session.req_header();
        self.respond(&req.method, req.uri.path())
    }
}

fn text(status: StatusCode, body: &str) -> Response<Vec<u8>> {
    build(
        status,
        "text/plain; charset=utf-8",
        body.as_bytes().to_vec(),
    )
}

fn build(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response<Vec<u8>> {
    let len = body.len();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> (AdminApp, Arc<AtomicBool>) {
        let ready = Arc::new(AtomicBool::new(false));
        let app = AdminApp::new(Arc::new(Metrics::new().unwrap()), Arc::clone(&ready));
        (app, ready)
    }

    #[test]
    fn healthz_is_always_ok() {
        let (app, _) = app();
        assert_eq!(
            app.respond(&Method::GET, "/healthz").status(),
            StatusCode::OK
        );
    }

    #[test]
    fn readyz_follows_flag() {
        let (app, ready) = app();
        assert_eq!(
            app.respond(&Method::GET, "/readyz").status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        ready.store(true, Ordering::Release);
        assert_eq!(
            app.respond(&Method::GET, "/readyz").status(),
            StatusCode::OK
        );
    }

    #[test]
    fn metrics_and_errors() {
        let (app, _) = app();
        let resp = app.respond(&Method::GET, "/metrics");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(String::from_utf8_lossy(resp.body()).contains("merlon_build_info"));
        assert_eq!(
            resp.headers()[CONTENT_LENGTH],
            resp.body().len().to_string()
        );

        assert_eq!(
            app.respond(&Method::GET, "/nope").status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.respond(&Method::POST, "/healthz").status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
}
