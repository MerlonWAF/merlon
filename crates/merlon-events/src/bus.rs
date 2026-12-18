// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::time::Duration;

use prometheus::{IntCounter, IntCounterVec, Opts, Registry};
use tokio::sync::mpsc;

use crate::event::DecisionEvent;
use crate::sinks::Sink;

/// Counters for the event pipeline.
#[derive(Debug, Clone)]
pub struct EventMetrics {
    /// Events dropped because the channel was full or the writer had stopped.
    pub dropped: IntCounter,
    /// Events handed to the sinks.
    pub emitted: IntCounter,
    /// Sink write failures, by sink.
    pub sink_errors: IntCounterVec,
}

impl EventMetrics {
    /// Creates the counters and registers them in `registry`.
    pub fn register(registry: &Registry) -> prometheus::Result<Self> {
        let dropped = IntCounter::with_opts(Opts::new(
            "merlon_events_dropped_total",
            "Decision events dropped because the event channel was full.",
        ))?;
        let emitted = IntCounter::with_opts(Opts::new(
            "merlon_events_emitted_total",
            "Decision events passed to the sinks.",
        ))?;
        let sink_errors = IntCounterVec::new(
            Opts::new(
                "merlon_events_sink_errors_total",
                "Failed or timed-out sink writes.",
            ),
            &["sink"],
        )?;
        registry.register(Box::new(dropped.clone()))?;
        registry.register(Box::new(emitted.clone()))?;
        registry.register(Box::new(sink_errors.clone()))?;
        Ok(Self {
            dropped,
            emitted,
            sink_errors,
        })
    }
}

/// How long one sink may take for one event before it is skipped. A stuck sink must
/// not hold up the others.
const SINK_TIMEOUT: Duration = Duration::from_millis(250);

/// Hands events to a background writer without ever blocking the caller.
#[derive(Debug, Clone)]
pub struct EventBus {
    tx: mpsc::Sender<DecisionEvent>,
    metrics: EventMetrics,
}

/// The receiving side. Run it inside a Tokio runtime with [`EventWriter::run`].
#[derive(Debug)]
pub struct EventWriter {
    rx: mpsc::Receiver<DecisionEvent>,
    metrics: EventMetrics,
}

impl EventBus {
    /// Creates the bounded queue. `capacity` is the number of events held before new
    /// ones are dropped. Needs no runtime: the writer is started separately.
    pub fn channel(capacity: usize, metrics: EventMetrics) -> (Self, EventWriter) {
        let (tx, rx) = mpsc::channel::<DecisionEvent>(capacity.max(1));
        (
            Self {
                tx,
                metrics: metrics.clone(),
            },
            EventWriter { rx, metrics },
        )
    }

    /// Convenience for tests: creates the queue and spawns the writer.
    pub fn start(sinks: Vec<Box<dyn Sink>>, capacity: usize, metrics: EventMetrics) -> Self {
        let (bus, writer) = Self::channel(capacity, metrics);
        tokio::spawn(writer.run(sinks, std::future::pending::<()>()));
        bus
    }

    /// Queues an event. Never blocks: if the queue is full the event is dropped.
    pub fn emit(&self, event: DecisionEvent) {
        if self.tx.try_send(event).is_err() {
            self.metrics.dropped.inc();
        }
    }

    /// Wraps the bus for sharing.
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }
}

impl EventWriter {
    async fn write_one(&self, sinks: &mut [Box<dyn Sink>], ev: &DecisionEvent) {
        let line = match serde_json::to_string(ev) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "cannot serialise decision event");
                return;
            }
        };
        self.metrics.emitted.inc();
        for sink in sinks.iter_mut() {
            let name = sink.name();
            match tokio::time::timeout(SINK_TIMEOUT, sink.write(&line)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.metrics.sink_errors.with_label_values(&[name]).inc();
                    tracing::warn!(sink = name, error = %e, "event sink write failed");
                }
                Err(_) => {
                    self.metrics.sink_errors.with_label_values(&[name]).inc();
                    tracing::warn!(sink = name, "event sink write timed out");
                }
            }
        }
    }

    /// Writes events to the sinks until `stop` completes or every sender is gone, then
    /// flushes what is already queued.
    pub async fn run(
        mut self,
        mut sinks: Vec<Box<dyn Sink>>,
        stop: impl std::future::Future<Output = ()>,
    ) {
        tokio::pin!(stop);
        loop {
            tokio::select! {
                biased;
                ev = self.rx.recv() => match ev {
                    Some(ev) => self.write_one(&mut sinks, &ev).await,
                    None => return,
                },
                () = &mut stop => break,
            }
        }
        // Shutting down: write what is queued, within a bounded time.
        let drain = async {
            while let Ok(ev) = self.rx.try_recv() {
                self.write_one(&mut sinks, &ev).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::event::DecisionEvent;

    struct Collect(Arc<Mutex<Vec<String>>>);
    #[async_trait]
    impl Sink for Collect {
        fn name(&self) -> &'static str {
            "collect"
        }
        async fn write(&mut self, line: &str) -> Result<(), String> {
            self.0.lock().unwrap().push(line.to_owned());
            Ok(())
        }
    }

    struct Stuck;
    #[async_trait]
    impl Sink for Stuck {
        fn name(&self) -> &'static str {
            "stuck"
        }
        async fn write(&mut self, _: &str) -> Result<(), String> {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok(())
        }
    }

    fn event(id: &str) -> DecisionEvent {
        let mut e = crate::event::tests_sample();
        e.request_id = id.to_owned();
        e
    }

    #[tokio::test]
    async fn delivers_events_in_order() {
        let got = Arc::new(Mutex::new(Vec::new()));
        let m = EventMetrics::register(&Registry::new()).unwrap();
        let bus = EventBus::start(vec![Box::new(Collect(Arc::clone(&got)))], 16, m.clone());
        for i in 0..5 {
            bus.emit(event(&format!("r{i}")));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while got.lock().unwrap().len() < 5 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let lines = got.lock().unwrap().clone();
        assert!(
            lines[0].contains("\"requestId\":\"r0\"") && lines[4].contains("\"requestId\":\"r4\"")
        );
        assert_eq!(m.dropped.get(), 0);
    }

    #[tokio::test]
    async fn full_queue_drops_instead_of_blocking() {
        let m = EventMetrics::register(&Registry::new()).unwrap();
        let bus = EventBus::start(vec![Box::new(Stuck)], 2, m.clone());
        let start = std::time::Instant::now();
        for i in 0..50 {
            bus.emit(event(&format!("r{i}")));
        }
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "emit must not block"
        );
        assert!(m.dropped.get() >= 40, "dropped {}", m.dropped.get());
    }

    #[tokio::test]
    async fn a_stuck_sink_does_not_starve_the_others_forever() {
        let got = Arc::new(Mutex::new(Vec::new()));
        let m = EventMetrics::register(&Registry::new()).unwrap();
        let bus = EventBus::start(
            vec![Box::new(Stuck), Box::new(Collect(Arc::clone(&got)))],
            8,
            m.clone(),
        );
        bus.emit(event("a"));
        tokio::time::timeout(Duration::from_secs(3), async {
            while got.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(m.sink_errors.with_label_values(&["stuck"]).get(), 1);
    }
}
