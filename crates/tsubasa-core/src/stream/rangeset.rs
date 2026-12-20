//! A sorted set of disjoint ranges: `internal/stream/rangeset.go`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Default, Clone)]
pub struct RangeSet {
    r: Vec<Span>,
    n: u64,
}

impl RangeSet {
    pub fn new() -> Self {
        RangeSet::default()
    }
    fn from(&self, v: u64) -> usize {
        self.r.partition_point(|s| s.end <= v)
    }
    pub fn add(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        let i = self.r.partition_point(|s| s.end < start);
        let mut j = i;
        let mut had = 0u64;
        while j < self.r.len() && self.r[j].start <= end {
            if self.r[j].start < start {
                start = self.r[j].start;
            }
            if self.r[j].end > end {
                end = self.r[j].end;
            }
            had += self.r[j].end - self.r[j].start;
            j += 1;
        }
        self.n += end - start - had;
        if j == i {
            self.r.insert(i, Span { start, end });
            return;
        }
        self.r[i] = Span { start, end };
        if j > i + 1 {
            self.r.drain(i + 1..j);
        }
    }
    pub fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let i = self.from(start);
        if i == self.r.len() || self.r[i].start >= end {
            return;
        }
        let mut j = i;
        let mut had = 0u64;
        while j < self.r.len() && self.r[j].start < end {
            had += self.r[j].end - self.r[j].start;
            j += 1;
        }
        let mut keep: Vec<Span> = Vec::with_capacity(2);
        if self.r[i].start < start {
            keep.push(Span {
                start: self.r[i].start,
                end: start,
            });
        }
        if self.r[j - 1].end > end {
            keep.push(Span {
                start: end,
                end: self.r[j - 1].end,
            });
        }
        for x in &keep {
            had -= x.end - x.start;
        }
        self.n -= had;
        self.r.splice(i..j, keep);
    }
    pub fn contains(&self, v: u64) -> bool {
        let i = self.from(v);
        i < self.r.len() && self.r[i].start <= v
    }
    pub fn covers(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        let i = self.from(start);
        i < self.r.len() && self.r[i].start <= start && end <= self.r[i].end
    }
    pub fn prefix_end(&self, from: u64) -> u64 {
        let i = self.from(from);
        if i < self.r.len() && self.r[i].start <= from {
            return self.r[i].end;
        }
        from
    }
    pub fn overlapping(&self, start: u64, end: u64) -> Vec<Span> {
        if start >= end {
            return Vec::new();
        }
        let i = self.from(start);
        let mut j = i;
        while j < self.r.len() && self.r[j].start < end {
            j += 1;
        }
        self.r[i..j].to_vec()
    }
    pub fn first(&self) -> Option<Span> {
        self.r.first().copied()
    }
    pub fn trim_below(&mut self, v: u64) {
        self.remove(0, v);
    }
    pub fn keep_newest(&mut self, n: usize) {
        if self.r.len() > n {
            for x in &self.r[..self.r.len() - n] {
                self.n -= x.end - x.start;
            }
            let start = self.r.len() - n;
            self.r = self.r[start..].to_vec();
        }
    }
    pub fn size(&self) -> u64 {
        self.n
    }
    pub fn is_empty(&self) -> bool {
        self.r.is_empty()
    }
    pub fn spans(&self) -> &[Span] {
        &self.r
    }
}
