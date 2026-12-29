//! Stripes: groups of packets that FEC repairs cover, and the loss share
//! accounting around them: `internal/stream/stripe.go`.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use super::fec::Block;

pub const STRIPE_MIN: i64 = 64;
pub const MAX_STRIPE_SPAN: u64 = 4 * super::STRIPE_MAX;
pub const STRIPE_QUIET: Duration = Duration::from_millis(2); // the silence that closes the open stripe
pub const SURE: f64 = 0.97; // the chance that the repairs on their way suffice, when it is made sure
pub const SMALL: usize = 512;
pub const CERTAIN: f64 = 0.999;
pub const MAX_LOSS: f64 = 0.8; // the share of packets lost that repairs are sized for, at most
pub const REPAIR_HEADER: usize = 1 + 10 + 2 + 2 + 4 + 3;
pub const REPORT_REPEAT: i32 = 3; // reports that go, by themselves if need be, when a stripe becomes whole
pub const MARK_DELAY: Duration = Duration::from_secs(1);
pub const MAX_RECV_SPAN: usize = 1 << 18; // packet numbers above the watermark a receiver keeps track of
pub const MAX_RECV_SETS: usize = 1 << 12; // stripes it holds repairs of at once

pub const LOSS_SPAN: usize = 512; // packets the share is taken over
pub const LOSS_RECENT: usize = 64; // the last packets, counted by themselves to see the path change
pub const LOSS_HINT: usize = 64; // packets a remembered loss counts for

pub const SEEN_EVERY: usize = 16; // numbered packets arrived before the count goes back without a report to go with
pub const SEEN_ROOM: usize = 5; // the bytes of an fSeen at most

pub const BULK: f64 = 0.5;

// ---- loss share ----

#[derive(Debug, Clone, Copy, Default)]
pub struct LossShare {
    pub share: f64,
    pub seen: usize, // packets it rests on, up to lossSpan
    pub recent: u64, // the last 64 packets, a bit set for each lost
    pub filled: usize, // how many of those bits are of packets, up to 64
    pub settle: usize, // packets until the share starts again from the last 64, after a change was seen
}

impl LossShare {
    pub fn fates(&mut self, n: usize, lost: usize) {
        for i in 0..n {
            let l = lost > 0 && (i + 1) * lost / n > i * lost / n;
            self.fate(l);
        }
    }

    pub fn fate(&mut self, lost: bool) {
        let x = if lost { 1.0 } else { 0.0 };
        if self.seen < LOSS_SPAN {
            self.seen += 1;
        }
        self.share += (x - self.share) / self.seen as f64;
        self.recent <<= 1;
        if lost {
            self.recent |= 1;
        }
        if self.filled < LOSS_RECENT {
            self.filled += 1;
        }
        if self.filled < LOSS_RECENT {
            return;
        }
        let late = self.recent.count_ones() as f64 / LOSS_RECENT as f64;
        if self.settle > 0 {
            self.settle -= 1;
            if self.settle == 0 {
                self.share = late;
                self.seen = LOSS_RECENT;
            }
            return;
        }
        if self.seen <= LOSS_RECENT {
            return;
        }
        // How likely the long share makes this many lost, or a count
        // further from it, of 64. A share of none or all would make any
        // other count impossible: hold it a packet in the span from either.
        let inv_span = 1.0 / LOSS_SPAN as f64;
        let p = self.share.clamp(inv_span, 1.0 - inv_span);
        let k = self.recent.count_ones() as usize;
        if crate::stream::chance::too_few(LOSS_RECENT, k, p)
            || crate::stream::chance::too_many(LOSS_RECENT, k, p)
        {
            self.share = late;
            self.seen = LOSS_RECENT;
            self.settle = LOSS_RECENT;
        }
    }

    pub fn remember(&mut self, loss: f64) {
        if loss > 0.0 && self.seen == 0 {
            self.share = loss.min(1.0);
            self.seen = LOSS_HINT;
        }
    }

    pub fn sized(&self, margin: bool) -> f64 {
        let mut p = self.share;
        if margin && self.seen > 0 && p > 0.0 && p < 1.0 {
            p += (p * (1.0 - p) / self.seen as f64).sqrt();
        }
        p.min(MAX_LOSS)
    }
}

// ---- the stripe itself ----

#[derive(Default)]
pub struct Stripe {
    pub first: u64, // its first packet's number
    pub span: u64,  // its last packet's number, less that
    pub k: i64,     // how many packets it has
    // Its packets, in order: a packet's place here is its index. The packet
    // as it went (`b`) is kept by it until the stripe has it laid out for
    // coding or is whole; `r#in` says the far end has it.
    pub members: Vec<Rc<RefCell<super::conn::SentPacket>>>,
    pub size: usize, // their bytes
    pub reps: Vec<Rc<RefCell<super::conn::SentPacket>>>, // its repairs, in order
    pub heard: usize, // how many of its packets, from the first, are known to be at the far end
    pub closed: bool, // no more packets join it
    pub done: bool,   // whole at the far end, or nothing more to be done for it
    pub touched: bool, // something about it changed since it was last reviewed
    pub block: Option<Block>, // its packets laid out for coding, once a repair is wanted
    pub next_r: i32, // the next repair's index
    pub fly: i64, // packets of it on their way: numbered at or above the settled mark of the report that last spoke of it
    pub must: i64, // packets of it with something that has to arrive
    pub rep_fly: i64, // repairs on their way, likewise
    pub got: i64,
    pub rep_got: i64,
    pub aim: f64,
    pub ahead: bool,
    pub poke: i64, // repairs to go whatever the chances: to prompt the peer, or as probes
    pub queued: bool, // in the connection's queue of stripes to supply
    pub tail: bool, // supplied when the sender stopped: its repairs are not held to the window
    pub burst_rate: f64, // the rate of the short burst it went in, if it did: its repairs go as fast
}

impl Stripe {
    pub fn settled(&self) -> bool {
        if !self.closed || self.fly > 0 {
            return false;
        }
        if self.missing() == 0 {
            return true;
        }
        self.must == 0 && self.rep_fly == 0 && self.aim == 0.0 && self.poke == 0
    }

    pub fn missing(&self) -> i64 {
        std::cmp::max(self.k - self.fly - self.got, 0)
    }

    pub fn need(&self) -> i64 {
        2 * self.missing() - self.rep_got
    }

    pub fn sure(&self) -> f64 {
        if self.size <= SMALL {
            CERTAIN
        } else {
            SURE
        }
    }
}

pub type StripeRef = Rc<RefCell<Stripe>>;

pub fn new_stripe(first: u64) -> StripeRef {
    Rc::new(RefCell::new(Stripe {
        first,
        ..Default::default()
    }))
}

/// A packet is of a stripe if it carries anything but a ping; it must arrive
/// unless all it carries is a datagram.
pub fn member(frames: &[super::conn::SentFrame]) -> (bool, bool) {
    let mut is = false;
    let mut must = false;
    for f in frames {
        if f.typ != super::wire::F_PING {
            is = true;
            if f.typ != super::wire::F_DATAGRAM {
                must = true;
            }
        }
    }
    (is, must)
}

// ---- the probability the repairs suffice ----

/// The chance that `reps` repair symbols suffice to recover `need` symbols,
/// given `srcs` source packets that are still on their way and may be lost
/// (each losing one puts two more symbols beyond repair).
pub fn covered(p: f64, need: i64, srcs: i64, reps: i64) -> f64 {
    if need <= 0 && srcs == 0 {
        return 1.0;
    }
    if p <= 0.0 {
        if reps >= need {
            return 1.0;
        }
        return 0.0;
    }
    if reps < need {
        return 0.0;
    }
    let reps = reps as usize;
    let mut at_least = binom_row(reps, 1.0 - p);
    let mut sum = 0.0;
    for m in (0..=reps).rev() {
        sum += at_least[m];
        at_least[m] = sum;
    }
    let at = |m: i64| -> f64 {
        if m <= 0 {
            return 1.0;
        }
        if m > reps as i64 {
            return 0.0;
        }
        at_least[m as usize]
    };
    if srcs == 0 {
        return at(need);
    }
    let mut chance = 0.0;
    let row = binom_row(srcs as usize, p); // y of the packets on their way lost
    for (y, &py) in row.iter().enumerate() {
        if py > 0.0 {
            chance += py * at(need + 2 * y as i64);
        }
    }
    chance
}

/// A row of binomial coefficients C(n, k) q^k (1-q)^(n-k), computed from the
/// mode outward by recurrence, the mode's value by a log-gamma approximation.
pub fn binom_row(n: usize, q: f64) -> Vec<f64> {
    let mut row = vec![0.0f64; n + 1];
    if n == 0 {
        row[0] = 1.0;
        return row;
    }
    let nf = n as f64;
    let mut mode = ((nf + 1.0) * q) as usize; // Go: int(float64(n+1) * q)
    if mode > n {
        mode = n;
    }
    let lg = |x: usize| lgamma(x as f64 + 1.0);
    let mut t1 = if mode == 0 { 0.0 } else { mode as f64 * q.ln() };
    let mut t2 = if n == mode {
        0.0
    } else {
        (n - mode) as f64 * (1.0 - q).ln_1p()
    };
    let _ = &mut t1;
    let _ = &mut t2;
    row[mode] = (lg(n) - lg(mode) - lg(n - mode) + t1 + t2).exp();
    let odds = q / (1.0 - q);
    for i in mode..n {
        row[i + 1] = row[i] * (n - i) as f64 / (i + 1) as f64 * odds;
    }
    for i in (1..=mode).rev() {
        row[i - 1] = row[i] * i as f64 / (n - i + 1) as f64 / odds;
    }
    row
}

/// log Γ(x), Lanczos approximation g=7 n=9 (Go's math.Lgamma to ~1e-12 for
/// the integer arguments binom_row uses).
pub fn lgamma(x: f64) -> f64 {
    const C: [f64; 9] = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];
    if x < 0.5 {
        // reflection: Γ(x)Γ(1-x) = π / sin(πx)
        let s = (std::f64::consts::PI * x).sin().abs();
        if s == 0.0 {
            return f64::INFINITY;
        }
        return (std::f64::consts::PI / s).ln() - lgamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut a = C[0];
    for i in 1..9 {
        a += C[i] / (x + i as f64);
    }
    let t = x + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

// ---- the receiver's store of packets and repair sets ----

#[derive(Debug, Default)]
pub struct RecvSlot {
    pub got: bool,
    pub b: Option<Vec<u8>>,
    pub first: u64, // the first packet of the stripe it is of, if it is of one (packets are numbered from 1)
    pub index: usize, // and its index there
}

#[derive(Debug, Default)]
pub struct RecvStore {
    pub base: u64, // the watermark
    pub slots: Vec<RecvSlot>,
    pub held: i64, // bytes kept
}

impl RecvStore {
    pub fn advance(&mut self, w: u64) {
        if w <= self.base {
            return;
        }
        let n = std::cmp::min(w - self.base, self.slots.len() as u64) as usize;
        for i in 0..n {
            self.held -= self.slots[i].b.as_ref().map_or(0, |b| b.len()) as i64;
            self.slots[i] = RecvSlot::default();
        }
        self.slots.drain(..n);
        self.base = w;
    }

    pub fn got(&self, pn: u64) -> bool {
        pn < self.base
            || (pn - self.base < self.slots.len() as u64 && self.slots[(pn - self.base) as usize].got)
    }

    pub fn put(&mut self, pn: u64, b: Option<Vec<u8>>, first: u64, index: usize) -> bool {
        if pn < self.base {
            return true;
        }
        let i = (pn - self.base) as usize;
        if i >= MAX_RECV_SPAN {
            return false;
        }
        while self.slots.len() <= i {
            self.slots.push(RecvSlot::default());
        }
        if !self.slots[i].got {
            self.held += b.as_ref().map_or(0, |x| x.len()) as i64;
            self.slots[i] = RecvSlot {
                got: true,
                b,
                first,
                index,
            };
        }
        true
    }

    pub fn slot(&self, pn: u64) -> Option<&RecvSlot> {
        if pn < self.base || pn - self.base >= self.slots.len() as u64 {
            return None;
        }
        Some(&self.slots[(pn - self.base) as usize])
    }

    pub fn slot_mut(&mut self, pn: u64) -> Option<&mut RecvSlot> {
        if pn < self.base || pn - self.base >= self.slots.len() as u64 {
            return None;
        }
        Some(&mut self.slots[(pn - self.base) as usize])
    }
}

#[derive(Debug, Clone)]
pub struct RecvRepair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct RecvSet {
    pub first: u64,
    /// A stripe of datagrams, or of what goes beside a download (312).
    pub brief: bool,
    /// Its packets are coded whole, not in halves: a repair has room for the longest.
    pub uncut: bool,
    pub span: u64,
    pub k: usize,
    pub e: usize,
    pub got: usize, // packets of it that arrived
    pub whole: bool, // every packet of it is here: arrived or rebuilt
    pub repairs: Vec<RecvRepair>,
}