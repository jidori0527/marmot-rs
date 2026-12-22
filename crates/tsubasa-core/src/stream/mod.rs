//! The stream layer: reliable, flow-controlled streams carried in STREAM
//! frames (internal/stream in the Go tree).

pub mod bbr;
pub mod bytequeue;
pub mod chance;
pub mod conn;
pub mod fec;
pub mod rangeset;
pub mod resume;
pub mod stream;
pub mod stripe;
pub mod tally;
pub mod wire;

pub const STRIPE_MAX: u64 = 256;

pub use conn::{Config, Conn, Stats};
pub use wire::*;
