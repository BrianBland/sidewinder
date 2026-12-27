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
        self.floor.saturating_add(self.held)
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
            self.held = self.held.saturating_add(1);
        }
    }

    pub fn pop(&mut self) -> Option<T> {
        loop {
            let last = self.chunks.last_mut()?;
            match last.pop() {
                Some(entry) => {
                    self.held = self.held.saturating_sub(1);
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
        let gone = mark.saturating_sub(self.floor);
        let mut left = gone;
        let mut kept: Vec<Vec<T>> = Vec::new();
        for chunk in std::mem::take(&mut self.chunks) {
            if !kept.is_empty() || left == 0 {
                kept.push(chunk);
            } else if chunk.len() <= left {
                left = left.saturating_sub(chunk.len());
            } else {
                let mut rest: Vec<T> = Vec::with_capacity(CHUNK);
                for (at, entry) in chunk.into_iter().enumerate() {
                    if at >= left {
                        rest.push(entry);
                    }
                }
                left = 0;
                kept.push(rest);
            }
        }
        self.chunks = kept;
        self.held = self.held.saturating_sub(gone);
        self.floor = mark;
        if self.chunks.is_empty() {
            self.chunks = Vec::new();
        }
    }
}
