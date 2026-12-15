//! Flutter Rust Bridge v2 control-plane bindings (`aether-frb`).
//!
//! Exposes `aether_facade::ControlPlaneFacade` and adapts `TelemetrySink`
//! callbacks into a `StreamSink<TelemetryEvent>` (FACADE_API §4).

pub mod api;
