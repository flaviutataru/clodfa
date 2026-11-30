//! Clodfa shield — Rust port of the Python reference implementation (`shield/` in the repo root).
//!
//! This is the skeleton of the production shield: the decision logic only, no networking yet.
//! The Python tests are the specification; every behaviour here mirrors one there, plus the
//! trust score and circuit breaker designed in docs/PROJECT.md §22.

pub mod breaker;
pub mod challenge;
pub mod clock;
pub mod conn;
pub mod crawler;
pub mod h2budget;
pub mod key;
pub mod ratelimit;
pub mod shield;
pub mod trust;

pub use key::ClientKey;
pub use shield::{tiny_503, Action, Decision, Request, Shield, ShieldConfig};
