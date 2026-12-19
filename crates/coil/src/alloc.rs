use crate::codec::{get_u32, get_u64, push_u32, push_u64};

pub const ORDERS: usize = 41;

pub struct Allocator {
    pub next_page: u64,
    free: Vec<Vec<u64>>,
    pending: Vec<(u64, u8)>,
}

impl Allocator {
    pub fn new() -> Allocator {
        let mut free = Vec::new();
        let mut order = 0usize;
        while order < ORDERS {
            free.push(Vec::new());
            order += 1;
        }
        Allocator { next_page: 1, free, pending: Vec::new() }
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

    pub fn release_pending(&mut self) {
        let mut index = 0usize;
        while index < self.pending.len() {
            let (base, order) = self.pending[index];
            self.free[order as usize].push(base);
            index += 1;
        }
        self.pending.clear();
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn release_first(&mut self, count: usize) {
        let mut index = 0usize;
        while index < count && index < self.pending.len() {
            let (base, order) = self.pending[index];
            self.free[order as usize].push(base);
            index += 1;
        }
        self.pending.drain(0..index);
    }

    pub fn encode_released(&self, out: &mut Vec<u8>) {
        push_u64(out, self.next_page);
        let mut order = 0usize;
        while order < ORDERS {
            let list = &self.free[order];
            let mut count = list.len();
            let mut index = 0usize;
            while index < self.pending.len() {
                if self.pending[index].1 as usize == order {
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
            while index < self.pending.len() {
                if self.pending[index].1 as usize == order {
                    push_u64(out, self.pending[index].0);
                }
                index += 1;
            }
            order += 1;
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

    pub fn encode(&self, out: &mut Vec<u8>) {
        push_u64(out, self.next_page);
        let mut order = 0usize;
        while order < ORDERS {
            let list = &self.free[order];
            push_u32(out, list.len() as u32);
            let mut index = 0usize;
            while index < list.len() {
                push_u64(out, list[index]);
                index += 1;
            }
            order += 1;
        }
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
        if at != bytes.len() {
            return None;
        }
        Some(allocator)
    }
}
