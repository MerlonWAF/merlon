// SPDX-License-Identifier: Apache-2.0

//! The Merlon proxy service.
//!
//! M0 scope: forward every request to its configured upstream, and serve
//! `/healthz`, `/readyz` and `/metrics` on a separate admin listener. Later
//! milestones add normalisation, Tier 1/2 checks and policy enforcement in the
//! request filters of [`service::MerlonProxy`].

pub mod admin;
pub mod challenge;
pub mod clientip;
pub mod metrics;
pub mod pipeline;
pub mod reload;
pub mod service;
pub mod tier2;
pub mod upstream;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use merlon_config::ConfigStore;
use pingora::server::Server;
use pingora::server::configuration::{Opt, ServerConf};
use pingora::services::listening::Service;

use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use merlon_config::{Config, Mode};
use merlon_events::{
    EventBus, EventMetrics, EventWriter, FileSink, RedisStreamSink, Sink, StdoutSink,
};
use merlon_modsec_sys::{EngineConfig, ModSecEngine};
use merlon_policy::PolicySet;
use merlon_tier1::{ModSecAdapter, PrefixSet, RateCounters, Reputation, Tier1};
use pingora::server::ShutdownWatch;
use pingora::services::background::{BackgroundService, background_service};

use crate::admin::AdminApp;
use crate::metrics::Metrics;
use crate::pipeline::Pipeline;
use crate::reload::Reloader;
use crate::service::MerlonProxy;
use crate::upstream::UpstreamResolver;

/// The event writer and its sinks, handed to the background service at startup.
type WriterParts = (EventWriter, Vec<Box<dyn Sink>>);

/// Background work that needs the server's runtime: the event writer and the
/// reputation list reloader.
struct Background {
    writer: std::sync::Mutex<Option<WriterParts>>,
    reputation: Arc<Reputation>,
    reloader: Arc<Reloader>,
    /// The in-process model's slot, where to load it from, and how often to look for a new
    /// version (or for a first one, if the proxy started before the registry was filled).
    model_watch: Option<(crate::tier2::OnnxSlot, crate::tier2::OnnxSource, Duration)>,
    /// The live config: the model watcher only holds the model while Tier 2 is on.
    store: Arc<ConfigStore>,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for Background {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Background")
    }
}

#[async_trait]
impl BackgroundService for Background {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        self.reputation.spawn_reloader();
        tokio::spawn(Arc::clone(&self.reloader).run(shutdown.clone()));
        if let Some((slot, source, every)) = self.model_watch.clone() {
            tokio::spawn(watch_model(
                slot,
                source,
                Arc::clone(&self.store),
                every,
                Arc::clone(&self.metrics),
                shutdown.clone(),
            ));
        }
        let taken = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((writer, sinks)) = taken {
            writer
                .run(sinks, async move {
                    let _ = shutdown.changed().await;
                })
                .await;
        }
    }
}

/// Polls the model registry and hot-swaps a new version when the files change. A new version
/// that fails to load is reported and the current one keeps serving. If the proxy started
/// without a model, the first one found is loaded into the empty slot.
///
/// The model is only held while `judge.enabled` is true: switching Tier 2 off by a reload
/// drops it at the next poll, and switching it on loads it again.
async fn watch_model(
    slot: crate::tier2::OnnxSlot,
    source: crate::tier2::OnnxSource,
    store: Arc<ConfigStore>,
    every: Duration,
    metrics: Arc<Metrics>,
    mut shutdown: ShutdownWatch,
) {
    // The last first-load error, so a registry that keeps failing is logged once, not on
    // every poll.
    let mut last_error: Option<String> = None;
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            _ = shutdown.changed() => return,
        }
        if !store.current().judge.enabled {
            // Requests still holding the old model finish with it; the memory is freed after.
            source.set_warming(true);
            if slot.swap(None).is_some() {
                tracing::info!("Tier 2 is off: onnx model unloaded");
            }
            last_error = None;
            continue;
        }
        let Some(judge) = slot.load_full() else {
            let src = source.clone();
            let loaded = tokio::task::spawn_blocking(move || src.load_if_present()).await;
            match loaded {
                Ok(Ok(None)) => {}
                Ok(Ok(Some(judge))) => {
                    tracing::info!(
                        model = %judge.version(),
                        calibration = %judge.calibration_version(),
                        "onnx judge loaded"
                    );
                    slot.store(Some(Arc::new(judge)));
                    metrics.observe_reload("onnx_model", true);
                    last_error = None;
                }
                Ok(Err(e)) => {
                    if last_error.as_deref() != Some(e.as_str()) {
                        tracing::error!(error = %e, "onnx model load failed; Tier 2 stays unavailable");
                        metrics.observe_reload("onnx_model", false);
                        last_error = Some(e);
                    }
                }
                Err(e) => tracing::error!(error = %e, "onnx model load task failed"),
            }
            // Loaded or not, it has settled (after the slot was filled, so no request sees
            // neither): from here an empty slot means "unavailable" and the route's failure
            // mode applies, as for a proxy started without a model.
            if source.is_warming() {
                source.set_warming(false);
                if slot.load().is_none() {
                    tracing::warn!(
                        "Tier 2 was switched on but the onnx model did not load; Tier 2 is \
                         unavailable until it does"
                    );
                }
            }
            continue;
        };
        // Loading and warming a model takes seconds: keep it off the request threads.
        match tokio::task::spawn_blocking(move || judge.refresh()).await {
            Ok(Ok(false)) => {}
            Ok(Ok(true)) => metrics.observe_reload("onnx_model", true),
            Ok(Err(e)) => {
                tracing::error!(error = %e, "onnx model reload failed; keeping the current model");
                metrics.observe_reload("onnx_model", false);
            }
            Err(e) => tracing::error!(error = %e, "onnx model reload task failed"),
        }
    }
}

fn event_sinks(cfg: &Config) -> anyhow::Result<Vec<Box<dyn Sink>>> {
    let mut sinks: Vec<Box<dyn Sink>> = Vec::new();
    for name in &cfg.events.sinks {
        match name.as_str() {
            "stdout" => sinks.push(Box::new(StdoutSink)),
            "file" => sinks.push(Box::new(FileSink::new(
                cfg.events.file.clone(),
                cfg.events.file_max_bytes,
                cfg.events.file_keep,
            ))),
            "redis" => {
                let url = cfg
                    .redis
                    .as_ref()
                    .map(|r| r.url.as_str())
                    .context("redis sink needs [redis]")?;
                sinks.push(Box::new(
                    RedisStreamSink::new(
                        url,
                        cfg.events.redis_stream.clone(),
                        cfg.events.redis_stream_maxlen,
                    )
                    .map_err(anyhow::Error::msg)?,
                ));
            }
            other => anyhow::bail!("unknown events sink {other}"),
        }
    }
    Ok(sinks)
}

/// A configured server, ready to run.
#[allow(missing_debug_implementations)] // pingora's `Server` is not `Debug`
pub struct Built {
    /// The Pingora server with the proxy and admin services added.
    pub server: Server,
    /// Set to true once the server is about to accept traffic; drives `/readyz`.
    pub ready: Arc<AtomicBool>,
}

/// Builds the Pingora server: the proxy service and the admin service.
pub fn build_server(store: Arc<ConfigStore>) -> anyhow::Result<Built> {
    let cfg = store.current();

    let conf = ServerConf {
        threads: cfg.server.threads,
        grace_period_seconds: Some(cfg.server.grace_period_secs),
        graceful_shutdown_timeout_seconds: Some(cfg.server.grace_period_secs),
        pid_file: "/tmp/merlon.pid".to_owned(),
        upgrade_sock: "/tmp/merlon_upgrade.sock".to_owned(),
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(Option::<Opt>::None, conf);
    server.bootstrap();

    let metrics = Arc::new(Metrics::new()?);
    let ready = Arc::new(AtomicBool::new(false));

    if cfg.mode == Mode::Enforce {
        tracing::warn!("mode = \"enforce\": policy decisions are applied");
    }

    // Policy: decision tables per profile. Loading is async, so use a short-lived runtime.
    let policies = tokio::runtime::Builder::new_current_thread()
        .build()
        .context("cannot start a runtime to load policies")?
        .block_on(PolicySet::load(
            &cfg.policy.profiles_dir,
            &cfg.policy.policies_dir,
            cfg.policy.allow_model_block,
            cfg.policy.workers,
        ))
        .context("cannot load the policy profiles")?;
    let policies = Arc::new(policies);
    reload::check_profiles(&cfg, &policies).map_err(anyhow::Error::msg)?;
    if !policies.has_profile("default") {
        anyhow::bail!("policy: a \"default\" profile is required as the fallback");
    }

    // Tier 1: signature engine, reputation lists, rate counters.
    let engine = ModSecEngine::new(&EngineConfig {
        rules_dir: cfg.tier1.crs_dir.clone(),
        paranoia: cfg.tier1.paranoia,
        body_limit: cfg.tier1.body_inspect_limit,
    })
    .with_context(|| {
        format!(
            "cannot load the OWASP CRS from {} (run scripts/fetch-crs.sh, or set tier1.crs_dir)",
            cfg.tier1.crs_dir.display()
        )
    })?;
    let sig = ModSecAdapter::new(
        engine,
        cfg.tier1.sig_workers,
        Duration::from_millis(cfg.tier1.sig_timeout_ms),
    );
    let reputation = Arc::new(Reputation::load(&cfg.tier1.reputation).map_err(anyhow::Error::msg)?);
    let redis_timeout = Duration::from_millis(cfg.tier1.rate.redis_timeout_ms);
    let rates = match &cfg.redis {
        Some(r) => RateCounters::with_redis(&r.url, redis_timeout).map_err(anyhow::Error::msg)?,
        None => RateCounters::in_memory(),
    };
    let tier1 = Tier1::new(
        cfg.tier1.clone(),
        Arc::new(sig),
        Arc::new(rates),
        Arc::clone(&reputation),
    );

    // Events: the queue exists now; the writer starts with the server's runtime.
    let event_metrics = EventMetrics::register(metrics.registry())?;
    let (bus, writer) = EventBus::channel(cfg.events.queue, event_metrics);
    let tier2 = crate::tier2::Tier2::new(&cfg).map_err(anyhow::Error::msg)?;
    let model_watch = tier2
        .onnx_watch()
        .zip(cfg.judge.onnx.as_ref())
        .filter(|(_, o)| o.watch_secs > 0)
        .map(|((slot, source), o)| (slot, source, Duration::from_secs(o.watch_secs)));
    let pipeline = Arc::new(Pipeline::new(
        tier1,
        Arc::clone(&policies),
        tier2,
        bus,
        Arc::clone(&metrics),
    ));
    let background = background_service(
        "merlon-background",
        Background {
            writer: std::sync::Mutex::new(Some((writer, event_sinks(&cfg)?))),
            reputation,
            reloader: Arc::new(Reloader::new(
                Arc::clone(&store),
                Arc::clone(&policies),
                Arc::clone(&metrics),
            )),
            model_watch,
            store: Arc::clone(&store),
            metrics: Arc::clone(&metrics),
        },
    );

    let trusted = PrefixSet::parse(&cfg.server.trusted_proxies.join("\n")).0;
    let resolver = UpstreamResolver::new(cfg.upstreams.values().cloned());
    let proxy = MerlonProxy::new(
        Arc::clone(&store),
        resolver,
        Arc::clone(&metrics),
        pipeline,
        trusted,
    );
    let mut proxy_service =
        pingora::proxy::http_proxy_service_with_name(&server.configuration, proxy, "merlon-proxy");
    proxy_service.add_tcp(&cfg.server.listen.to_string());

    let mut admin_service = Service::new(
        "merlon-admin".to_owned(),
        AdminApp::new(Arc::clone(&metrics), Arc::clone(&ready)),
    );
    admin_service.add_tcp(&cfg.server.admin_listen.to_string());

    server.add_service(background);
    server.add_service(proxy_service);
    server.add_service(admin_service);

    Ok(Built { server, ready })
}
