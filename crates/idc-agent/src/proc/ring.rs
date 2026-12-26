//! Кольцевой буфер вывода процесса со смещениями.

pub struct ReadSlice {
    pub data: Vec<u8>,
    pub next_offset: u64,
    pub dropped_from: Option<u64>,
    pub dropped_to: Option<u64>,
}

pub struct Ring {
    buf: Vec<u8>,
    cap: usize,
    start: u64,
    written: u64,
}

impl Ring {
    pub fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
            start: 0,
            written: 0,
        }
    }

    /// Сколько байт всего прошло через буфер.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Смещение самого старого сохранённого байта.
    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn push(&mut self, data: &[u8]) {
        self.written += data.len() as u64;
        if self.cap == 0 {
            self.start = self.written;
            return;
        }
        if data.len() >= self.cap {
            let keep = &data[data.len() - self.cap..];
            self.buf.clear();
            self.buf.extend_from_slice(keep);
            self.start = self.written - self.cap as u64;
            return;
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() > self.cap {
            let overflow = self.buf.len() - self.cap;
            self.buf.drain(..overflow);
            self.start += overflow as u64;
        }
    }

    pub fn read_from(&self, offset: u64, max: usize) -> ReadSlice {
        let mut dropped_from = None;
        let mut dropped_to = None;
        let mut from = offset;
        if from < self.start {
            dropped_from = Some(from);
            dropped_to = Some(self.start);
            from = self.start;
        }
        if from > self.written {
            from = self.written;
        }
        let rel = (from - self.start) as usize;
        let end = (rel + max).min(self.buf.len());
        let data = if rel <= end {
            self.buf[rel..end].to_vec()
        } else {
            Vec::new()
        };
        ReadSlice {
            next_offset: from + data.len() as u64,
            data,
            dropped_from,
            dropped_to,
        }
    }
}
