use std::sync::atomic::{AtomicU64, Ordering};

pub struct Arena {
    next: AtomicU64,
}

impl Arena {
    pub fn new(first_page: u64) -> Arena {
        Arena { next: AtomicU64::new(first_page) }
    }

    pub fn grant(&self, pages: u64) -> u64 {
        self.next.fetch_add(pages, Ordering::SeqCst)
    }

    pub fn end(&self) -> u64 {
        self.next.load(Ordering::SeqCst)
    }
}

pub struct Chunk {
    next: u64,
    end: u64,
    chunk_pages: u64,
    pub spare: Vec<(u64, u64)>,
}

impl Chunk {
    pub fn new(chunk_pages: u64) -> Chunk {
        Chunk { next: 0, end: 0, chunk_pages: if chunk_pages == 0 { 1 } else { chunk_pages }, spare: Vec::new() }
    }

    pub fn take(&mut self, arena: &Arena, pages: u64) -> u64 {
        if self.end - self.next >= pages {
            let base = self.next;
            self.next += pages;
            return base;
        }
        if pages > self.chunk_pages / 4 {
            return arena.grant(pages);
        }
        self.close();
        let base = arena.grant(self.chunk_pages);
        self.next = base + pages;
        self.end = base + self.chunk_pages;
        base
    }

    pub fn close(&mut self) {
        if self.end > self.next {
            self.spare.push((self.next, self.end - self.next));
        }
        self.next = 0;
        self.end = 0;
    }
}
