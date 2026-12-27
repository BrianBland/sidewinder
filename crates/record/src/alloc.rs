use crate::codec::{get_u64, push_u32, push_u64};
use crate::read::Reader;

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

    #[inline]
    pub fn alloc(&mut self, order: u8) -> Option<u64> {
        if order as usize >= ORDERS {
            return None;
        }
        match self.free.get_mut(order as usize)?.pop() {
            Some(base) => Some(base),
            None => {
                let base = self.next_page;
                self.next_page = base.checked_add(1u64 << order)?;
                Some(base)
            }
        }
    }

    #[inline]
    pub fn free(&mut self, base: u64, order: u8) -> Option<()> {
        if !self.contains(base, order) {
            return None;
        }
        self.pending.push((base, order));
        Some(())
    }

    fn contains(&self, base: u64, order: u8) -> bool {
        base != 0 && base < self.next_page && (order as usize) < ORDERS && 1u64 << order <= self.next_page - base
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

    pub fn leaving(&self) -> &[(u64, u8)] {
        self.leaving.as_slice()
    }

    pub fn settle(&mut self) -> Option<()> {
        for &(_, order) in self.leaving.iter() {
            if order as usize >= self.free.len() {
                return None;
            }
        }
        let mut index = 0usize;
        while index < self.leaving.len() {
            let (base, order) = self.leaving[index];
            self.free.get_mut(order as usize)?.push(base);
            index += 1;
        }
        self.leaving.clear();
        Some(())
    }

    pub fn release_all(&mut self) -> Option<()> {
        self.settle()?;
        self.leaving = std::mem::take(&mut self.held);
        self.settle()?;
        self.leaving = std::mem::take(&mut self.pending);
        self.settle()
    }

    pub fn waiting_pages(&self) -> Option<u64> {
        let mut total = 0u64;
        for list in [&self.pending, &self.held, &self.leaving] {
            for (_, order) in list.iter() {
                total = total.checked_add(1u64.checked_shl(*order as u32)?)?;
            }
        }
        Some(total)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Option<()> {
        if self.free.len() < ORDERS || self.held.len() > u32::MAX as usize {
            return None;
        }
        let mut counts = [0u32; ORDERS];
        let mut order = 0usize;
        while order < ORDERS {
            let mut count = self.free.get(order)?.len();
            let mut index = 0usize;
            while index < self.leaving.len() {
                if self.leaving[index].1 as usize == order {
                    count = count.checked_add(1)?;
                }
                index += 1;
            }
            if count > u32::MAX as usize {
                return None;
            }
            counts[order] = count as u32;
            order += 1;
        }
        push_u64(out, self.next_page);
        order = 0;
        while order < ORDERS {
            let list = self.free.get(order)?;
            push_u32(out, counts[order]);
            let mut index = 0usize;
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
        Some(())
    }

    pub fn free_pages(&self) -> Option<u64> {
        let mut total = 0u64;
        for order in 0..ORDERS {
            let count = self.free.get(order)?.len() as u64;
            total = total.checked_add(count.checked_mul(1u64 << order)?)?;
        }
        Some(total)
    }

    pub fn allocated_pages(&self) -> Option<u64> {
        self.next_page.checked_sub(1)?.checked_sub(self.free_pages()?)?.checked_sub(self.waiting_pages()?)
    }

    pub fn decode(bytes: &[u8]) -> Option<Allocator> {
        let mut allocator = Allocator::new();
        let mut reader = Reader::new(bytes, 0);
        allocator.next_page = get_u64(reader.take(8)?, 0);
        for order in 0..ORDERS {
            let count = reader.u32()?;
            for _ in 0..count {
                let base = get_u64(reader.take(8)?, 0);
                if !allocator.contains(base, order as u8) {
                    return None;
                }
                allocator.free.get_mut(order)?.push(base);
            }
        }
        let count = reader.u32()?;
        for _ in 0..count {
            let base = get_u64(reader.take(8)?, 0);
            let order = reader.u32()?;
            if order as usize >= ORDERS || !allocator.contains(base, order as u8) {
                return None;
            }
            allocator.held.push((base, order as u8));
        }
        if !reader.done() {
            return None;
        }
        allocator.allocated_pages()?;
        Some(allocator)
    }
}
