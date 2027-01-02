const PAGE_NUMBERS: u64 = 1 << 32;

pub struct Allocator {
    next: u64,
    free: Vec<u32>,
    pending: Vec<u32>,
    held: Vec<u32>,
    leaving: Vec<u32>,
}

impl Allocator {
    pub fn new(next: u64, free: Vec<u32>, pending: Vec<u32>) -> Allocator {
        Allocator { next, free, pending, held: Vec::new(), leaving: Vec::new() }
    }

    pub fn take(&mut self) -> Option<u32> {
        if let Some(page) = self.free.pop() {
            return Some(page);
        }
        let page = self.next;
        if page == 0 || page >= PAGE_NUMBERS {
            return None;
        }
        self.next = page + 1;
        Some(page as u32)
    }

    pub fn give(&mut self, page: u32) -> Option<()> {
        if page == 0 || page as u64 >= self.next {
            return None;
        }
        self.pending.push(page);
        Some(())
    }

    pub fn freeze(&mut self) -> bool {
        if !self.leaving.is_empty() {
            return false;
        }
        self.leaving = std::mem::take(&mut self.held);
        self.held = std::mem::take(&mut self.pending);
        true
    }

    pub fn unfreeze(&mut self) -> bool {
        if !self.pending.is_empty() {
            return false;
        }
        self.pending = std::mem::take(&mut self.held);
        self.held = std::mem::take(&mut self.leaving);
        true
    }

    pub fn leaving(&self) -> &[u32] {
        self.leaving.as_slice()
    }

    pub fn settle(&mut self) {
        self.free.extend_from_slice(self.leaving.as_slice());
        self.leaving.clear();
    }

    pub fn allocated(&self) -> u64 {
        [&self.free, &self.pending, &self.held, &self.leaving].into_iter().fold(self.next.saturating_sub(1), |left, idle| left.saturating_sub(idle.len() as u64))
    }
}
