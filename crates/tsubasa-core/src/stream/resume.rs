//! Path memory for a new connection: `internal/stream/resume.go` (the `Resume`
//! record and its constants; the careful state machine lives in conn.rs).

use std::time::Duration;

#[derive(Debug, Clone, Copy, Default)]
pub struct Resume {
    pub bandwidth: f64,
    pub min_rtt: Duration,
    pub loss: f64,
    pub seen: f64,
}

pub const CR_RTT_LOW: f64 = 0.5;
pub const CR_RTT_HIGH: f64 = 2.0;
pub const CR_QUEUE_RTT: f64 = 1.5;
pub const CR_EXCESS_LOSS: f64 = 0.05;
pub const CR_PHASE: u8 = 4;
pub const CR_RETREAT_SHARE: f64 = 0.5;
pub const CR_CEILING: f64 = 0.9;
