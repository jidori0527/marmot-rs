//! One reliable, ordered byte stream of a Conn: `internal/stream/stream.go`.
//!
//! Single-threaded port: the Go mutex/cond become the caller's turn. Writes
//! are synchronous (queue what fits of the send buffer and say how much
//! went), reads drain the receive queue; there is no blocking.

use std::time::{Duration, Instant};

use super::bytequeue::ByteQueue;

pub const WINDOW_STEP: u64 = 8;
pub const INIT_CWND_PACKETS: u64 = 32; // bbr.go's initCwndPackets, for the window floor

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamErr {
    Closed,
    Reset,
}

/// Bytes that arrived ahead of a gap, kept until the gap fills.
#[derive(Debug, Clone)]
pub struct Segment {
    pub off: u64,
    pub b: Vec<u8>,
}

pub struct Stream {
    pub id: u64,
    pub local: bool, // this end opened it

    pub addr: String, // where the opener asked to go
    pub accepted: bool,

    // Sending: sendQ holds the bytes written and not yet sent, from offset
    // sendNext on. unacked counts the bytes gone and not yet known to be
    // there. (Go's `fed` is not needed: writers are synchronous here.)
    pub send_q: ByteQueue,
    pub send_next: u64,
    pub unacked: u64,
    pub write_closed: bool,
    pub fin_sent: bool,
    pub fin_acked: bool,
    pub peer_max: u64,
    pub peer_told: bool, // the peer has said how far this stream may go (fMaxData)
    pub open_sent: bool,
    pub open_acked: bool,

    // Receiving: readQ holds bytes in order not yet read; segs, bytes that
    // arrived ahead of a gap.
    pub read_q: ByteQueue,
    pub read_closed: bool,
    pub consumed: u64,
    pub recv_next: u64,
    pub recv_high: u64,
    pub recv_max: u64,
    // What the reader takes: the most it has read in one round trip, halved
    // for each round trip since, and what it had read, and when, as the
    // round trip now being counted began (readerPace).
    pub pace: u64,
    pub took: u64,
    pub took_at: Option<Instant>,
    pub segs: Vec<Segment>,
    pub fin_recv: bool,
    pub recv_fin_off: u64,

    pub reset_sent: bool,
    pub reset_recv: bool,
    pub reset_acked: bool,
    pub want_reset: bool,
    pub reset_code: u8,
    pub err: Option<StreamErr>,

    pub dg_in: Vec<Vec<u8>>, // datagrams arrived and unread (datagram.go)

    // The config values the window is computed from (conn.rs keeps the rest).
    pub stream_window: u64,
    pub max_packet: usize,
}

impl Stream {
    pub fn new(
        id: u64,
        addr: &str,
        local: bool,
        peer_window: u64,
        stream_window: u64,
        max_packet: usize,
    ) -> Stream {
        Stream {
            id,
            local,
            addr: addr.to_string(),
            accepted: false,
            send_q: ByteQueue::new(),
            send_next: 0,
            unacked: 0,
            write_closed: false,
            fin_sent: false,
            fin_acked: false,
            peer_max: peer_window,
            peer_told: false,
            open_sent: false,
            open_acked: false,
            read_q: ByteQueue::new(),
            read_closed: false,
            consumed: 0,
            recv_next: 0,
            recv_high: 0,
            recv_max: stream_window,
            pace: 0,
            took: 0,
            took_at: None,
            segs: Vec::new(),
            fin_recv: false,
            recv_fin_off: 0,
            reset_sent: false,
            reset_recv: false,
            reset_acked: false,
            want_reset: false,
            reset_code: 0,
            err: None,
            dg_in: Vec::new(),
            stream_window,
            max_packet,
        }
    }

    // ---- the helpers for the connection's turn ----

    pub fn fin_queued(&self) -> bool {
        self.write_closed
    }

    pub fn fin_off(&self) -> u64 {
        self.send_next + self.send_q.len() as u64
    }

    pub fn has_sendable(&self, conn_credit: bool) -> bool {
        if self.reset_sent || self.reset_recv {
            return false;
        }
        if self.local && !self.open_sent {
            return true;
        }
        if self.send_next < self.fin_off() && self.send_next < self.peer_max && conn_credit {
            return true;
        }
        self.write_closed && !self.fin_sent && self.send_next == self.fin_off()
    }

    pub fn consumed_total(&self) -> u64 {
        self.consumed
    }

    /// writeOffLocked takes all that has arrived of a stream that is reset as
    /// read, for the connection's window, and drops what waited behind a gap.
    pub fn write_off_locked(&mut self) {
        self.consumed = std::cmp::max(self.consumed, self.recv_high);
        self.segs = Vec::new();
    }

    /// recvLimit is how far the peer may send: the stream's window beyond
    /// what the application has read, and beyond that what has arrived ahead
    /// of a hole.
    pub fn recv_limit(&self) -> u64 {
        self.consumed + self.window() + (self.recv_high - self.recv_next)
    }

    /// window is how far ahead of its reader the stream lets the peer send:
    /// four times what the reader takes in a round trip, a step more for the
    /// news going a step at a time, never less than a first flight, never
    /// more than the stream's window as set.
    pub fn window(&self) -> u64 {
        if self.took_at.is_none() {
            return self.stream_window; // no round trip of reading counted yet
        }
        let mut w = 4 * self.pace;
        w += w / (WINDOW_STEP - 1);
        std::cmp::min(
            std::cmp::max(w, INIT_CWND_PACKETS * self.max_packet as u64),
            self.stream_window,
        )
    }

    /// readerPace counts what the reader took in the round trip just over,
    /// if one is over.
    pub fn reader_pace(&mut self, now: Instant, rtt: Duration) {
        if rtt.is_zero() {
            return; // no round trip known: the window stays as it is set
        }
        if self.took_at.is_none() {
            self.pace = self.stream_window;
            self.took = self.consumed;
            self.took_at = Some(now);
            return;
        }
        let took_at = self.took_at.unwrap();
        let trips = now.saturating_duration_since(took_at).as_nanos() / rtt.as_nanos();
        let trips = trips as u64;
        if trips == 0 {
            return;
        }
        let taken = self.consumed.saturating_sub(self.took) / trips;
        self.pace = std::cmp::max(taken, self.pace >> std::cmp::min(trips, 63));
        self.took = self.consumed;
        self.took_at = Some(now);
    }

    /// keepSegment keeps a copy of data at off, in order of offset: the
    /// longest copy of what starts at an offset.
    pub fn keep_segment(&mut self, off: u64, data: &[u8]) {
        let i = self.segs.partition_point(|s| s.off < off);
        if i < self.segs.len() && self.segs[i].off == off {
            if self.segs[i].b.len() < data.len() {
                self.segs[i].b = data.to_vec();
            }
            return;
        }
        self.segs.insert(i, Segment { off, b: data.to_vec() });
    }

    /// deliverLocked appends bytes that continue the stream in order.
    pub fn deliver_locked(&mut self, b: &[u8]) {
        if self.read_closed {
            self.consumed += b.len() as u64;
        } else {
            self.read_q.push(b);
        }
        self.recv_next += b.len() as u64;
    }

    /// finished: nothing more will go either way.
    pub fn finished(&self) -> bool {
        if self.reset_recv || (self.reset_sent && self.reset_acked) {
            return true;
        }
        let send_done =
            self.write_closed && self.fin_acked && self.send_q.is_empty() && self.unacked == 0;
        let recv_done =
            self.fin_recv && self.recv_next >= self.recv_fin_off && (self.read_closed || self.read_q.is_empty());
        send_done && recv_done
    }

    pub fn fail(&mut self, err: StreamErr) {
        if self.err.is_none() {
            self.err = Some(err);
        }
    }

    /// pushDatagram keeps a datagram that arrived, dropping the oldest unread
    /// one when the stream holds 64 of them. True if one was dropped.
    pub fn push_datagram(&mut self, p: &[u8]) -> bool {
        let mut overrun = false;
        if !self.reset_recv && !self.reset_sent && !self.read_closed {
            if self.dg_in.len() >= 64 {
                self.dg_in.remove(0);
                overrun = true;
            }
            self.dg_in.push(p.to_vec());
        }
        overrun
    }
}
