const CHUNK: usize = 4096;

pub struct Journal<T> {
    chunks: Vec<Vec<T>>,
    floor: usize,
    held: usize,
}

impl<T> Journal<T> {
    pub fn new() -> Journal<T> {
        Journal { chunks: Vec::new(), floor: 0, held: 0 }
    }

    pub fn len(&self) -> usize {
        self.held
    }

    pub fn is_empty(&self) -> bool {
        self.held == 0
    }

    pub fn floor(&self) -> usize {
        self.floor
    }

    pub fn mark(&self) -> usize {
        self.floor + self.held
    }

    pub fn push(&mut self, entry: T) {
        let full = match self.chunks.last() {
            Some(last) => last.len() >= CHUNK,
            None => true,
        };
        if full {
            self.chunks.push(Vec::with_capacity(CHUNK));
        }
        if let Some(last) = self.chunks.last_mut() {
            last.push(entry);
            self.held += 1;
        }
    }

    pub fn pop(&mut self) -> Option<T> {
        loop {
            let last = self.chunks.last_mut()?;
            match last.pop() {
                Some(entry) => {
                    self.held -= 1;
                    if last.is_empty() {
                        self.chunks.pop();
                    }
                    return Some(entry);
                }
                None => {
                    self.chunks.pop();
                }
            }
        }
    }

    pub fn forget_before(&mut self, mark: usize) {
        let end = self.mark();
        let mark = if mark > end { end } else { mark };
        if mark <= self.floor {
            return;
        }
        let mut left = mark - self.floor;
        let mut whole: usize = 0;
        while whole < self.chunks.len() && self.chunks[whole].len() <= left {
            left -= self.chunks[whole].len();
            whole += 1;
        }
        self.chunks.drain(..whole);
        if left > 0 {
            if let Some(first) = self.chunks.first_mut() {
                first.drain(..left);
            }
        }
        self.held -= mark - self.floor;
        self.floor = mark;
        if self.chunks.is_empty() {
            self.chunks = Vec::new();
        }
    }
}
