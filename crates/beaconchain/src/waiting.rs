use std::collections::VecDeque;

use keyed::HashSet;

use crate::Root;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Until {
    Block(Root),
    Payload(Root),
    Data(Root),
    Slot(u64),
}

struct Item<T> {
    until: Until,
    bytes: usize,
    deadline_ms: u64,
    held: T,
}

pub struct Waiting<T> {
    items: VecDeque<Item<T>>,
    bytes: usize,
    most_items: usize,
    most_bytes: usize,
}

fn meets(until: &Until, now: &Until) -> bool {
    match (until, now) {
        (Until::Slot(wanted), Until::Slot(here)) => wanted <= here,
        _ => until == now,
    }
}

impl<T> Waiting<T> {
    pub fn new(most_items: usize, most_bytes: usize) -> Waiting<T> {
        Waiting { items: VecDeque::new(), bytes: 0, most_items: most_items, most_bytes: most_bytes }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn put(&mut self, until: Until, bytes: usize, deadline_ms: u64, held: T) -> Vec<T> {
        let mut out: Vec<T> = Vec::new();
        if bytes > self.most_bytes || self.most_items == 0 {
            out.push(held);
            return out;
        }
        while self.items.len() >= self.most_items || self.bytes > self.most_bytes - bytes {
            match self.items.pop_front() {
                Some(item) => {
                    self.bytes = self.bytes.saturating_sub(item.bytes);
                    out.push(item.held);
                }
                None => break,
            }
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.items.push_back(Item { until: until, bytes: bytes, deadline_ms: deadline_ms, held: held });
        out
    }

    fn taken<F: Fn(&Item<T>) -> bool>(&mut self, wanted: F) -> Vec<T> {
        let mut any = false;
        let mut at: usize = 0;
        while at < self.items.len() && !any {
            any = wanted(&self.items[at]);
            at += 1;
        }
        let mut out: Vec<T> = Vec::new();
        if !any {
            return out;
        }
        let items = std::mem::take(&mut self.items);
        for item in items {
            if wanted(&item) {
                self.bytes = self.bytes.saturating_sub(item.bytes);
                out.push(item.held);
            } else {
                self.items.push_back(item);
            }
        }
        out
    }

    pub fn woken(&mut self, now: &Until) -> Vec<T> {
        self.taken(|item: &Item<T>| meets(&item.until, now))
    }

    pub fn expired(&mut self, now_ms: u64) -> Vec<T> {
        self.taken(|item: &Item<T>| item.deadline_ms <= now_ms)
    }

    pub fn untils(&self) -> Vec<Until> {
        let mut found: Vec<Until> = Vec::new();
        let mut held: HashSet<Until> = HashSet::default();
        for item in self.items.iter() {
            if held.insert(item.until) {
                found.push(item.until);
            }
        }
        found
    }
}
