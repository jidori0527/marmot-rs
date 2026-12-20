//! QUIC-look carrier shaping (PROTOCOL.md 7): a session opens as Chrome's
//! QUIC handshake and every packet after is a QUIC short-header packet.

pub mod handshake;
pub mod hello;
pub mod quic;

pub use handshake::{chrome_quic_params, conn_id, ClientHandshake, DataShaper, Shape};
pub use hello::{chrome_quic, Template};
pub use quic::QuicError;
