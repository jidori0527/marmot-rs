//! What has arrived, and what this end tells the far end about it:
//! `internal/stream/tally.go`.

use std::time::{Duration, Instant};

use super::wire::{put_uv, uvarint, Reader, F_TALLY};

pub const ARRIVAL_SPAN: usize = 4096;
pub const LATE_SPAN: usize = 512;
pub const MAX_STRIPES_NAMED: usize = 32;
/// How many stripes a report a peer that reads 312 may name (Go stripesAll).
pub const STRIPES_ALL: usize = 400;

#[derive(Debug, Clone, Copy, Default)]
pub struct HeldStripe {
    pub first: u64,
    pub whole: bool,
    pub packets: i64,
    pub repairs: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Tally {
    pub largest: u64,
    pub delay: u64,
    pub settled: u64,
    pub next: u64,
    pub missing: u64,
    pub bytes: u64,
    pub ahead: u64,
    pub stripes: Vec<HeldStripe>,
    pub more: bool,
}

pub fn append_tally(b: &mut Vec<u8>, t: &Tally) {
    // Version 310 TALLY: largest, settled delta, next delta, stripes; the
    // per-path delay/bytes/loss accounting moved to the tunnel's own report.
    b.push(F_TALLY);
    put_uv(b, t.largest);
    put_uv(b, t.largest + 1 - t.settled);
    put_uv(b, t.largest + 1 - t.next);
    let mut n = (t.stripes.len() as u64) << 1;
    if t.more {
        n |= 1;
    }
    put_uv(b, n);
    let mut prev = t.largest;
    for (i, s) in t.stripes.iter().enumerate() {
        if i == 0 {
            put_uv(b, prev - s.first);
        } else {
            put_uv(b, s.first - prev);
        }
        prev = s.first;
        if s.whole {
            b.push(0);
        } else {
            put_uv(b, s.packets as u64 + 1);
            put_uv(b, s.repairs as u64);
        }
    }
}

/// Read a TALLY body (the type byte has been consumed).
pub fn read_tally(r: &mut Reader) -> Option<Tally> {
    let mut t = Tally {
        largest: r.uv(),
        ..Default::default()
    };
    let settled = r.uv();
    let next = r.uv();
    let n = r.uv();
    if r.err
        || settled > t.largest + 1
        || next > t.largest + 1
        || (n >> 1) as usize > STRIPES_ALL
    {
        return None;
    }
    t.settled = t.largest + 1 - settled;
    t.next = t.largest + 1 - next;
    t.more = n & 1 != 0;
    let mut prev = t.largest;
    for i in 0..(n >> 1) {
        let gap = r.uv();
        let mut s = HeldStripe::default();
        if i == 0 && gap <= prev {
            s.first = prev - gap;
        } else if i > 0 && gap > 0 && gap <= t.largest - prev {
            s.first = prev + gap;
        } else {
            return None;
        }
        prev = s.first;
        let st = r.uv();
        if st == 0 {
            s.whole = true;
        } else {
            let rep = r.uv();
            if st - 1 > super::STRIPE_MAX || rep > 4 * super::STRIPE_MAX {
                return None;
            }
            s.packets = (st - 1) as i64;
            s.repairs = rep as i64;
        }
        if r.err || s.first == 0 {
            return None;
        }
        t.stripes.push(s);
    }
    Some(t)
}

#[derive(Debug, Clone, Copy)]
struct TopMark {
    n: u64,
    at: Instant,
}

#[derive(Debug, Default)]
pub struct Arrivals {
    pub top: u64,
    pub top_at: Option<Instant>,
    pub settled: u64,
    pub next: u64,
    sizes: Vec<u16>,
    open: i64,
    pub missing: u64,
    pub bytes: u64,
    pub ahead: u64,
    tops: Vec<TopMark>,
    past: usize,
    late: Duration,
    late_was: Duration,
    late_in: usize,
}

impl Arrivals {
    pub fn lateness(&self) -> Duration {
        self.late.max(self.late_was)
    }

    pub fn add(&mut self, pn: u64, size: usize, now: Instant, fresh: bool) {
        if self.settled == 0 {
            self.settled = 1;
        }
        if pn >= self.settled {
            if pn - self.settled >= 4 * ARRIVAL_SPAN as u64 {
                self.settle_to(pn - ARRIVAL_SPAN as u64);
            }
            let i = (pn - self.settled) as usize;
            while self.sizes.len() <= i {
                self.sizes.push(0);
                self.open += 1;
            }
            if self.sizes[i] != 0 {
                return; // here already
            }
            let sz = size.clamp(1, u16::MAX as usize) as u16;
            self.sizes[i] = sz;
            self.open -= 1;
            self.ahead += sz as u64;
            self.bytes += sz as u64;
        } else if fresh {
            self.bytes += size as u64;
            if self.missing > 0 {
                self.missing -= 1;
            }
        } else {
            return;
        }
        self.late_in += 1;
        if self.late_in >= LATE_SPAN {
            self.late_was = self.late;
            self.late = Duration::ZERO;
            self.late_in = 0;
        }
        if pn > self.top || self.top_at.is_none() {
            self.top = pn;
            self.top_at = Some(now);
            self.tops.push(TopMark { n: pn, at: now });
            if self.tops.len() >= 2 * ARRIVAL_SPAN {
                let drop = self.tops.len() - ARRIVAL_SPAN;
                if self.past < drop {
                    self.settle_to(self.tops[drop - 1].n + 1);
                }
                self.past = self.past.saturating_sub(drop);
                self.tops.drain(..drop);
            }
            return;
        }
        let i = self.tops.partition_point(|m| m.n <= pn);
        if i < self.tops.len() {
            let d = now.saturating_duration_since(self.tops[i].at);
            if d > self.late {
                self.late = d;
            }
        }
    }

    pub fn settle(&mut self, now: Instant) -> bool {
        let before = now.checked_sub(self.lateness());
        let mut i = self.past;
        match before {
            Some(before) => {
                while i < self.tops.len() && self.tops[i].at <= before {
                    i += 1;
                }
            }
            None => return false,
        }
        if i == self.past {
            return false;
        }
        self.settle_to(self.tops[i - 1].n + 1)
    }

    pub fn settle_to(&mut self, w: u64) -> bool {
        if self.settled == 0 {
            self.settled = 1;
        }
        if w <= self.settled {
            return false;
        }
        let mut lost = false;
        let n = w - self.settled;
        let take = (n as usize).min(self.sizes.len());
        for i in 0..take {
            if self.sizes[i] != 0 {
                self.ahead -= self.sizes[i] as u64;
            } else {
                self.open -= 1;
                self.missing += 1;
                lost = true;
            }
        }
        if (n as usize) > self.sizes.len() {
            self.missing += n - self.sizes.len() as u64;
            lost = true;
            self.sizes.clear();
        } else {
            self.sizes.drain(..take);
        }
        self.settled = w;
        while self.past < self.tops.len() && self.tops[self.past].n < w {
            self.past += 1;
        }
        lost
    }

    pub fn settle_due(&self) -> Option<Instant> {
        if self.open == 0 || self.past >= self.tops.len() {
            return None;
        }
        self.tops[self.past].at.checked_add(self.lateness())
    }
    pub fn has_open(&self) -> bool {
        self.open > 0
    }
}

/// Read a uvarint at the start (helper for callers that want a peek).
pub fn peek_uvarint(b: &[u8]) -> Option<(u64, usize)> {
    uvarint(b)
}

#[cfg(test)]
pub fn arrivals_test() {
    let now = Instant::now();
    let mut a = Arrivals::default();
    for pn in [1u64, 2, 4, 5] {
        a.add(pn, 100, now, true);
    }
    assert_eq!(a.top, 5);
    assert_eq!(a.bytes, 400);
    assert_eq!(a.ahead, 400);
    assert_eq!(a.settled, 1);
    // settle past 5: 3 never arrived
    assert!(a.settle_to(6));
    assert_eq!(a.missing, 1);
    // it arrives late: counted back
    a.add(3, 100, now, true);
    assert_eq!(a.missing, 0);
    assert_eq!(a.bytes, 500);
}
