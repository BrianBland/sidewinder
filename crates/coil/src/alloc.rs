use crate::codec::{get_u32, get_u64, push_u32, push_u64};

pub const ORDERS: usize = 41;

pub struct Allocator {
    pub next_page: u64,
    free: Vec<Vec<u64>>,
    pending: Vec<(u64, u8)>,
    held: Vec<(u64, u8)>,
    leaving: Vec<(u64, u8)>,
}

impl Allocator {
    pub fn new() -> Allocator {
        let mut free = Vec::new();
        let mut order = 0usize;
        while order < ORDERS {
            free.push(Vec::new());
            order += 1;
        }
        Allocator { next_page: 1, free, pending: Vec::new(), held: Vec::new(), leaving: Vec::new() }
    }

    pub fn alloc(&mut self, order: u8) -> u64 {
        match self.free[order as usize].pop() {
            Some(base) => base,
            None => {
                let base = self.next_page;
                self.next_page += 1u64 << order;
                base
            }
        }
    }

    pub fn free(&mut self, base: u64, order: u8) {
        self.pending.push((base, order));
    }

    pub fn freeze(&mut self) -> bool {
        if !self.leaving.is_empty() {
            return false;
        }
        self.leaving = std::mem::take(&mut self.held);
        self.held = std::mem::take(&mut self.pending);
        true
    }

    pub fn leaving(&self) -> &[(u64, u8)] {
        self.leaving.as_slice()
    }

    pub fn settle(&mut self) {
        let mut index = 0usize;
        while index < self.leaving.len() {
            let (base, order) = self.leaving[index];
            self.free[order as usize].push(base);
            index += 1;
        }
        self.leaving.clear();
    }

    pub fn release_all(&mut self) {
        self.settle();
        self.leaving = std::mem::take(&mut self.held);
        self.settle();
        self.leaving = std::mem::take(&mut self.pending);
        self.settle();
    }

    pub fn waiting_pages(&self) -> u64 {
        let mut total = 0u64;
        for list in [&self.pending, &self.held, &self.leaving] {
            for (_, order) in list.iter() {
                total += 1u64 << *order;
            }
        }
        total
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        push_u64(out, self.next_page);
        let mut order = 0usize;
        while order < ORDERS {
            let list = &self.free[order];
            let mut count = list.len();
            let mut index = 0usize;
            while index < self.leaving.len() {
                if self.leaving[index].1 as usize == order {
                    count += 1;
                }
                index += 1;
            }
            push_u32(out, count as u32);
            index = 0;
            while index < list.len() {
                push_u64(out, list[index]);
                index += 1;
            }
            index = 0;
            while index < self.leaving.len() {
                if self.leaving[index].1 as usize == order {
                    push_u64(out, self.leaving[index].0);
                }
                index += 1;
            }
            order += 1;
        }
        push_u32(out, self.held.len() as u32);
        let mut index = 0usize;
        while index < self.held.len() {
            push_u64(out, self.held[index].0);
            push_u32(out, self.held[index].1 as u32);
            index += 1;
        }
    }

    pub fn free_pages(&self) -> u64 {
        let mut total = 0u64;
        let mut order = 0usize;
        while order < ORDERS {
            total += (self.free[order].len() as u64) << order;
            order += 1;
        }
        total
    }

    pub fn decode(bytes: &[u8]) -> Option<Allocator> {
        let mut allocator = Allocator::new();
        if bytes.len() < 8 {
            return None;
        }
        allocator.next_page = get_u64(bytes, 0);
        let mut at = 8usize;
        let mut order = 0usize;
        while order < ORDERS {
            if bytes.len() < at + 4 {
                return None;
            }
            let count = get_u32(bytes, at) as usize;
            at += 4;
            if (bytes.len() - at) / 8 < count {
                return None;
            }
            let mut index = 0usize;
            while index < count {
                let base = get_u64(bytes, at);
                if base == 0 || base >= allocator.next_page {
                    return None;
                }
                allocator.free[order].push(base);
                at += 8;
                index += 1;
            }
            order += 1;
        }
        if bytes.len() < at + 4 {
            return None;
        }
        let count = get_u32(bytes, at) as usize;
        at += 4;
        if (bytes.len() - at) / 12 < count {
            return None;
        }
        let mut index = 0usize;
        while index < count {
            let base = get_u64(bytes, at);
            let order = get_u32(bytes, at + 8);
            if base == 0 || base >= allocator.next_page || order as usize >= ORDERS {
                return None;
            }
            allocator.held.push((base, order as u8));
            at += 12;
            index += 1;
        }
        if at != bytes.len() {
            return None;
        }
        Some(allocator)
    }
}
