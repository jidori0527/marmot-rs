//! A FIFO byte queue with positional reads: `internal/stream/bytequeue.go`.

#[derive(Debug, Default)]
pub struct ByteQueue {
    buf: Vec<u8>,
    head: usize,
}

impl ByteQueue {
    pub fn new() -> Self {
        ByteQueue::default()
    }
    pub fn len(&self) -> usize {
        self.buf.len() - self.head
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn push(&mut self, p: &[u8]) {
        self.buf.extend_from_slice(p);
    }
    /// Append `n` bytes at `off` from the front, without taking them.
    pub fn append_at(&self, dst: &mut Vec<u8>, off: usize, n: usize) {
        let from = self.head + off;
        let n = n.min(self.buf.len().saturating_sub(from));
        dst.extend_from_slice(&self.buf[from..from + n]);
    }
    pub fn discard(&mut self, n: usize) {
        let n = n.min(self.len());
        self.head += n;
        if self.head == self.buf.len() {
            self.buf.clear();
            self.head = 0;
        } else if self.head >= 1 << 20 && self.head * 2 >= self.buf.len() {
            self.buf.drain(..self.head);
            self.head = 0;
        }
    }
    /// Read up to `p.len()` bytes from the front.
    pub fn read(&mut self, p: &mut [u8]) -> usize {
        let m = p.len().min(self.len());
        p[..m].copy_from_slice(&self.buf[self.head..self.head + m]);
        self.discard(m);
        m
    }
    pub fn reset(&mut self) {
        self.buf.clear();
        self.head = 0;
    }
}
