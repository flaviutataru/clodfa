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
pub mod persist;
pub mod ratelimit;
pub mod secret;
pub mod shield;
pub mod trust;

pub use key::ClientKey;
pub use shield::{
    tiny_503, Action, CrawlerStatus, Decision, FloodMode, HierarchyConfig, LevelLimit,
    NewClientBudget, Request, RestoreReport, Shield, ShieldConfig, ShieldStats,
};
