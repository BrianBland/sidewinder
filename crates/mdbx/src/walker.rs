use crate::env::{Env, Snapshot};
use crate::format::{
    Error, Leaf, PAGE_BRANCH, PAGE_DUPFIX, PAGE_LARGE, PAGE_LEAF, PAGE_META, Tree, item_key, le16, le32, le64, lower_bound,
    node_at, parse_items, upper_bound,
};

pub const RUN_PAGES: usize = 32;

const NO_ITEMS: Leaf = Leaf { base: 0, size: 0, count: 0, fixed_size: 0 };

pub struct Walker {
    root: u32,
    height: usize,
    branches: Vec<Vec<u8>>,
    items: Vec<Leaf>,
    index: Vec<usize>,
    run: Vec<u8>,
    run_first: u32,
    run_count: usize,
    leaf_at: usize,
    positioned: bool,
}

fn check_header(page: &[u8], number: u32, snapshot: &Snapshot) -> Result<u16, Error> {
    if le32(page, 16) != number {
        return Err(Error::PageNumberMismatch);
    }
    if le64(page, 0) > snapshot.meta.txnid {
        return Err(Error::PageFromNewerTransaction);
    }
    Ok(le16(page, 10))
}

impl Walker {
    pub fn new() -> Walker {
        Walker {
            root: crate::format::INVALID_PAGE,
            height: 0,
            branches: Vec::new(),
            items: Vec::new(),
            index: Vec::new(),
            run: Vec::new(),
            run_first: 0,
            run_count: 0,
            leaf_at: 0,
            positioned: false,
        }
    }

    pub fn reset(&mut self, tree: &Tree) {
        self.positioned = false;
        if tree.is_empty() {
            self.root = crate::format::INVALID_PAGE;
            self.height = 0;
            return;
        }
        self.root = tree.root;
        self.height = tree.height as usize;
        while self.items.len() < self.height {
            self.items.push(NO_ITEMS);
            self.index.push(0);
        }
        while self.branches.len() + 1 < self.height {
            self.branches.push(Vec::new());
        }
    }

    pub fn is_positioned(&self) -> bool {
        self.positioned
    }

    fn page(&self, level: usize, page_size: usize) -> &[u8] {
        if level + 1 == self.height {
            &self.run[self.leaf_at..self.leaf_at + page_size]
        } else {
            &self.branches[level]
        }
    }

    fn child(&self, level: usize, page_size: usize) -> Result<u32, Error> {
        let node = node_at(self.page(level, page_size), &self.items[level], self.index[level])?;
        Ok(node.data_size as u32)
    }

    fn contiguous_siblings(&self, page: u32, page_size: usize) -> usize {
        let mut count = 1;
        if self.height < 2 {
            return count;
        }
        let parent = self.height - 2;
        let bytes = self.page(parent, page_size);
        let mut index = self.index[parent] + 1;
        while count < RUN_PAGES && index < self.items[parent].count {
            match node_at(bytes, &self.items[parent], index) {
                Ok(node) => {
                    if node.data_size as u64 != page as u64 + count as u64 {
                        break;
                    }
                }
                Err(_) => break,
            }
            count += 1;
            index += 1;
        }
        count
    }

    fn load(&mut self, env: &Env, snapshot: &Snapshot, level: usize, page: u32, sequential: bool) -> Result<(), Error> {
        let page_size = env.page_size();
        if level + 1 < self.height {
            let buffer = &mut self.branches[level];
            buffer.resize(page_size, 0);
            env.read_pages(snapshot, page, buffer)?;
            let flags = check_header(buffer, page, snapshot)?;
            if flags & PAGE_BRANCH == 0 || flags & (PAGE_LEAF | PAGE_DUPFIX | PAGE_LARGE | PAGE_META) != 0 {
                return Err(Error::PageTypeMismatch);
            }
            let items = parse_items(buffer, 0, page_size)?;
            if items.count == 0 || items.fixed_size != 0 {
                return Err(Error::PageLayout);
            }
            self.items[level] = items;
            return Ok(());
        }
        let cached = self.run_count > 0 && page >= self.run_first && ((page - self.run_first) as usize) < self.run_count;
        if cached {
            self.leaf_at = (page - self.run_first) as usize * page_size;
        } else {
            let mut count = 1;
            if sequential {
                count = self.contiguous_siblings(page, page_size);
                let available = (snapshot.meta.first_unallocated as u64).saturating_sub(page as u64);
                if count as u64 > available {
                    count = if available == 0 { 1 } else { available as usize };
                }
            }
            self.run_count = 0;
            self.run.resize(count * page_size, 0);
            env.read_pages(snapshot, page, &mut self.run)?;
            self.run_first = page;
            self.run_count = count;
            self.leaf_at = 0;
        }
        let bytes = &self.run[self.leaf_at..self.leaf_at + page_size];
        let flags = check_header(bytes, page, snapshot)?;
        if flags & (PAGE_LEAF | PAGE_DUPFIX) == 0 || flags & (PAGE_BRANCH | PAGE_LARGE | PAGE_META) != 0 {
            return Err(Error::PageTypeMismatch);
        }
        let items = parse_items(bytes, 0, page_size)?;
        if items.count == 0 {
            return Err(Error::PageLayout);
        }
        self.items[level] = items;
        Ok(())
    }

    fn descend_first(
        &mut self,
        env: &Env,
        snapshot: &Snapshot,
        from_level: usize,
        from_page: u32,
        sequential: bool,
    ) -> Result<(), Error> {
        let mut level = from_level;
        let mut page = from_page;
        loop {
            self.load(env, snapshot, level, page, sequential)?;
            self.index[level] = 0;
            if level + 1 == self.height {
                return Ok(());
            }
            page = self.child(level, env.page_size())?;
            level += 1;
        }
    }

    pub fn first(&mut self, env: &Env, snapshot: &Snapshot) -> Result<bool, Error> {
        self.positioned = false;
        if self.height == 0 {
            return Ok(false);
        }
        self.descend_first(env, snapshot, 0, self.root, true)?;
        self.positioned = true;
        Ok(true)
    }

    pub fn seek(&mut self, env: &Env, snapshot: &Snapshot, key: &[u8]) -> Result<bool, Error> {
        self.positioned = false;
        if self.height == 0 {
            return Ok(false);
        }
        let page_size = env.page_size();
        let mut page = self.root;
        let mut level = 0;
        while level + 1 < self.height {
            self.load(env, snapshot, level, page, false)?;
            let after = upper_bound(self.page(level, page_size), &self.items[level], 1, key)?;
            self.index[level] = after - 1;
            page = self.child(level, page_size)?;
            level += 1;
        }
        self.load(env, snapshot, level, page, false)?;
        let at = lower_bound(self.page(level, page_size), &self.items[level], 0, key)?;
        self.index[level] = at;
        if at == self.items[level].count {
            return self.next_leaf(env, snapshot);
        }
        self.positioned = true;
        Ok(true)
    }

    pub fn next(&mut self, env: &Env, snapshot: &Snapshot) -> Result<bool, Error> {
        if !self.positioned {
            return Ok(false);
        }
        let level = self.height - 1;
        if self.index[level] + 1 < self.items[level].count {
            self.index[level] += 1;
            return Ok(true);
        }
        self.next_leaf(env, snapshot)
    }

    fn next_leaf(&mut self, env: &Env, snapshot: &Snapshot) -> Result<bool, Error> {
        self.positioned = false;
        let mut level = self.height - 1;
        while level > 0 {
            level -= 1;
            if self.index[level] + 1 < self.items[level].count {
                self.index[level] += 1;
                let page = self.child(level, env.page_size())?;
                self.descend_first(env, snapshot, level + 1, page, true)?;
                self.positioned = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn leaf(&self) -> Result<(&[u8], Leaf, usize), Error> {
        if !self.positioned {
            return Err(Error::NotPositioned);
        }
        let level = self.height - 1;
        let items = self.items[level];
        Ok((&self.run[self.leaf_at..self.leaf_at + items.size], items, self.index[level]))
    }

    pub fn item(&self) -> Result<&[u8], Error> {
        let (bytes, items, index) = self.leaf()?;
        item_key(bytes, &items, index)
    }
}
