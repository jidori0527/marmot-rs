//! The stream layer: reliable, flow-controlled streams carried in STREAM
//! frames (internal/stream in the Go tree).

pub mod bytequeue;
pub mod rangeset;
pub mod tally;
pub mod wire;

pub const STRIPE_MAX: u64 = 256;

pub use wire::*;
