use beacon::schema::Schema;
use beacon::schema::TypeId;
use hashtree::RootColumn;
use hashtree::Shape;

pub struct Records {
    width: usize,
    element: TypeId,
    listed: bool,
    bytes: Vec<u8>,
    roots: RootColumn,
    stale: Vec<usize>,
}

impl Records {
    pub fn new(width: usize, element: TypeId, shape: Shape, listed: bool) -> Records {
        Records {
            width: width,
            element: element,
            listed: listed,
            bytes: Vec::new(),
            roots: RootColumn::new(shape, Vec::new()),
            stale: Vec::new(),
        }
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn len(&self) -> usize {
        self.bytes.len().checked_div(self.width).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    fn span(&self, index: usize) -> std::ops::Range<usize> {
        let start = index.saturating_mul(self.width);
        start..start.saturating_add(self.width)
    }

    pub fn get(&self, index: usize) -> &[u8] {
        match self.bytes.get(self.span(index)) {
            Some(record) => record,
            None => &[],
        }
    }

    pub fn set(&mut self, index: usize, record: &[u8]) -> Option<Vec<u8>> {
        let span = self.span(index);
        let place = self.bytes.get_mut(span)?;
        if place.len() != record.len() {
            return None;
        }
        let old = place.to_vec();
        for (to, from) in place.iter_mut().zip(record.iter()) {
            *to = *from;
        }
        self.stale.push(index);
        Some(old)
    }

    pub fn push(&mut self, record: &[u8]) {
        if record.len() != self.width {
            return;
        }
        self.stale.push(self.len());
        self.bytes.extend_from_slice(record);
        self.roots.push([0u8; 32]);
    }

    pub fn truncate(&mut self, len: usize) {
        if len < self.len() {
            self.bytes.truncate(len.saturating_mul(self.width));
            self.roots.truncate(len);
        }
    }

    pub fn replace(&mut self, bytes: Vec<u8>) -> Vec<u8> {
        let old = std::mem::replace(&mut self.bytes, bytes);
        let len = self.len();
        self.roots.swap_all(vec![[0u8; 32]; len]);
        self.stale.clear();
        let mut index: usize = 0;
        while index < len {
            self.stale.push(index);
            index += 1;
        }
        old
    }

    pub fn settle(&mut self, schema: &Schema) -> bool {
        let len = self.len();
        let mut sound = true;
        let mut stale = std::mem::take(&mut self.stale);
        for &index in stale.iter() {
            if index < len {
                let root = match schema.root(self.element, self.get(index)) {
                    Some(root) => root,
                    None => {
                        sound = false;
                        [0u8; 32]
                    }
                };
                self.roots.set(index, root);
            }
        }
        stale.clear();
        self.stale = stale;
        sound
    }

    pub fn listed(&self) -> bool {
        self.listed
    }

    pub fn drop_front(&mut self, schema: &Schema, count: usize, added: &[u8]) -> Vec<u8> {
        self.settle(schema);
        let kept = if count < self.len() { count } else { self.len() };
        let rest: &[u8] = match self.bytes.get(kept.saturating_mul(self.width)..) {
            Some(rest) => rest,
            None => &[],
        };
        let mut bytes: Vec<u8> = Vec::with_capacity(rest.len().saturating_add(added.len()));
        bytes.extend_from_slice(rest);
        bytes.extend_from_slice(added);
        let old = std::mem::replace(&mut self.bytes, bytes);
        let len = self.len();
        let mut values: Vec<[u8; 32]> = vec![[0u8; 32]; len];
        let held = self.roots.as_slice();
        let moved = held.len().saturating_sub(kept).min(len);
        for (to, from) in values.iter_mut().zip(held.iter().skip(kept)) {
            *to = *from;
        }
        self.roots.swap_all(values);
        let mut index = moved;
        while index < len {
            self.stale.push(index);
            index += 1;
        }
        old
    }

    pub fn root(&mut self, schema: &Schema, threads: usize) -> [u8; 32] {
        self.settle(schema);
        if self.listed { self.roots.list_root(threads) } else { self.roots.root(threads) }
    }
}
