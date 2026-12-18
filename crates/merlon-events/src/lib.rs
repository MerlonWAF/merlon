// SPDX-License-Identifier: Apache-2.0

//! Decision events and their sinks.
//!
//! One JSON event is emitted per request. Events carry decisions and signals only,
//! never request content: no bodies, query values, headers or addresses. Sending an
//! event goes through a bounded channel and never blocks the response; when the channel
//! is full the event is dropped and counted.

mod bus;
mod event;
mod sinks;

pub use bus::{EventBus, EventMetrics, EventWriter};
pub use event::{
    DecisionEvent, FlagsEvent, PolicyEvent, RateEvent, ReputationEvent, Tier1Event, Tier2Event,
    now_rfc3339,
};
pub use sinks::{FileSink, RedisStreamSink, Sink, StdoutSink};
