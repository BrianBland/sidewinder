use crate::env::{Env, Snapshot};
use crate::format::{
    Error, INVALID_PAGE, Leaf, MAX_TREE_HEIGHT, META_COUNT, NODE_BIG, NODE_DUP, NODE_TREE, Node, PAGE_HEADER_SIZE,
    PAGE_LARGE, TABLE_KNOWN_FLAGS, TABLE_UNSUPPORTED_ORDER, Tree, bytes_equal, inline_data, item_key, le16, le32, le64,
    lexical_less, lower_bound, node_at, parse_items,
};
use crate::walker::Walker;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Unset,
    Inline,
    Large,
    SubPage,
    Nested,
    DupEnd,
}

const NO_NODE: Node = Node { flags: 0, data_size: 0, key_at: 0, key_size: 0, data_at: 0 };
const NO_ITEMS: Leaf = Leaf { base: 0, size: 0, count: 0, fixed_size: 0 };

pub struct Cursor<'e, 'a> {
    env: &'e Env<'a>,
    snapshot: Snapshot,
    tree: Tree,
    outer: Walker,
    inner: Walker,
    state: State,
    node: Node,
    sub: Leaf,
    sub_index: usize,
    dup_items: u64,
    large: Vec<u8>,
    large_page: u32,
}

pub fn check_tree(tree: &Tree, snapshot: &Snapshot) -> Result<(), Error> {
    if tree.flags & !TABLE_KNOWN_FLAGS != 0 || tree.flags & TABLE_UNSUPPORTED_ORDER != 0 {
        return Err(Error::UnsupportedTableFlags);
    }
    if tree.mod_txnid > snapshot.meta.txnid {
        return Err(Error::TreeLayout);
    }
    if tree.root == INVALID_PAGE {
        return Ok(());
    }
    if tree.root < META_COUNT
        || tree.root >= snapshot.meta.first_unallocated
        || tree.height == 0
        || tree.height as usize > MAX_TREE_HEIGHT
    {
        return Err(Error::TreeLayout);
    }
    Ok(())
}

pub fn open_table(env: &Env, snapshot: &Snapshot, name: &[u8]) -> Result<Tree, Error> {
    let mut catalog = Cursor::catalog(env, snapshot);
    if !catalog.seek_exact(name)? {
        return Err(Error::TableNotFound);
    }
    if catalog.node.flags != NODE_TREE {
        return Err(Error::NotATable);
    }
    let (_, record) = catalog.entry()?;
    let tree = match Tree::parse(record) {
        Some(tree) => tree,
        None => return Err(Error::NotATable),
    };
    check_tree(&tree, snapshot)?;
    Ok(tree)
}

pub fn tables(env: &Env, snapshot: &Snapshot) -> Result<Vec<(Vec<u8>, Tree)>, Error> {
    let mut found: Vec<(Vec<u8>, Tree)> = Vec::new();
    let mut catalog = Cursor::catalog(env, snapshot);
    let mut more = catalog.first()?;
    while more {
        if catalog.node.flags == NODE_TREE {
            let (name, record) = catalog.entry()?;
            if let Some(tree) = Tree::parse(record) {
                let mut owned: Vec<u8> = Vec::with_capacity(name.len());
                owned.extend_from_slice(name);
                found.push((owned, tree));
            }
        }
        more = catalog.next_key()?;
    }
    Ok(found)
}

impl<'e, 'a> Cursor<'e, 'a> {
    pub fn new(env: &'e Env<'a>, snapshot: &Snapshot, tree: &Tree) -> Cursor<'e, 'a> {
        let mut outer = Walker::new();
        outer.reset(tree);
        Cursor {
            env,
            snapshot: *snapshot,
            tree: *tree,
            outer,
            inner: Walker::new(),
            state: State::Unset,
            node: NO_NODE,
            sub: NO_ITEMS,
            sub_index: 0,
            dup_items: 0,
            large: Vec::new(),
            large_page: INVALID_PAGE,
        }
    }

    pub fn catalog(env: &'e Env<'a>, snapshot: &Snapshot) -> Cursor<'e, 'a> {
        Cursor::new(env, snapshot, &snapshot.meta.main)
    }

    pub fn open(env: &'e Env<'a>, snapshot: &Snapshot, name: &[u8]) -> Result<Cursor<'e, 'a>, Error> {
        let tree = open_table(env, snapshot, name)?;
        Ok(Cursor::new(env, snapshot, &tree))
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    pub fn is_positioned(&self) -> bool {
        self.state != State::Unset
    }

    fn settle(&mut self, found: bool) -> Result<bool, Error> {
        self.state = State::Unset;
        if !found {
            return Ok(false);
        }
        let (page, items, index) = self.outer.leaf()?;
        if items.fixed_size != 0 {
            return Err(Error::PageTypeMismatch);
        }
        let node = node_at(page, &items, index)?;
        if node.flags & !(NODE_BIG | NODE_TREE | NODE_DUP) != 0 {
            return Err(Error::NodeLayout);
        }
        if node.flags & NODE_DUP == 0 {
            if node.flags & NODE_BIG != 0 {
                if node.flags != NODE_BIG || node.data_at + 4 > items.size {
                    return Err(Error::NodeLayout);
                }
                self.node = node;
                self.state = State::Large;
                return Ok(true);
            }
            inline_data(page, &items, &node)?;
            self.node = node;
            self.dup_items = 1;
            self.state = State::Inline;
            return Ok(true);
        }
        if !self.tree.is_dupsort() || node.flags & NODE_BIG != 0 {
            return Err(Error::NodeLayout);
        }
        let data = inline_data(page, &items, &node)?;
        if node.flags & NODE_TREE == 0 {
            let sub = parse_items(page, node.data_at, node.data_size)?;
            if sub.count == 0 {
                return Err(Error::NodeLayout);
            }
            let mut index = 0;
            while index < sub.count {
                item_key(page, &sub, index)?;
                index += 1;
            }
            self.node = node;
            self.sub = sub;
            self.sub_index = 0;
            self.dup_items = sub.count as u64;
            self.state = State::SubPage;
            return Ok(true);
        }
        let nested = match Tree::parse(data) {
            Some(nested) => nested,
            None => return Err(Error::NodeLayout),
        };
        if nested.is_empty() || nested.mod_txnid > le64(page, 0) {
            return Err(Error::TreeLayout);
        }
        check_tree(&nested, &self.snapshot)?;
        self.node = node;
        self.dup_items = nested.items;
        self.inner.reset(&nested);
        if !self.inner.first(self.env, &self.snapshot)? {
            return Err(Error::TreeLayout);
        }
        self.state = State::Nested;
        Ok(true)
    }

    pub fn first(&mut self) -> Result<bool, Error> {
        self.state = State::Unset;
        let found = self.outer.first(self.env, &self.snapshot)?;
        self.settle(found)
    }

    pub fn seek(&mut self, key: &[u8]) -> Result<bool, Error> {
        self.state = State::Unset;
        let found = self.outer.seek(self.env, &self.snapshot, key)?;
        self.settle(found)
    }

    pub fn seek_exact(&mut self, key: &[u8]) -> Result<bool, Error> {
        if !self.seek(key)? {
            return Ok(false);
        }
        if bytes_equal(self.key()?, key) {
            return Ok(true);
        }
        self.state = State::Unset;
        Ok(false)
    }

    pub fn seek_dup(&mut self, key: &[u8], subkey: &[u8]) -> Result<bool, Error> {
        if !self.tree.is_dupsort() {
            return Err(Error::UnsupportedTableFlags);
        }
        if !self.seek_exact(key)? {
            return Ok(false);
        }
        let found = match self.state {
            State::Inline => {
                let (_, value) = self.entry()?;
                !lexical_less(value, subkey)
            }
            State::SubPage => {
                let (page, _, _) = self.outer.leaf()?;
                let at = lower_bound(page, &self.sub, 0, subkey)?;
                self.sub_index = at;
                at < self.sub.count
            }
            State::Nested => self.inner.seek(self.env, &self.snapshot, subkey)?,
            _ => false,
        };
        if !found {
            self.state = State::Unset;
        }
        Ok(found)
    }

    pub fn next_key(&mut self) -> Result<bool, Error> {
        if self.state == State::Unset {
            return Ok(false);
        }
        self.state = State::Unset;
        let found = self.outer.next(self.env, &self.snapshot)?;
        self.settle(found)
    }

    pub fn next_dup(&mut self) -> Result<bool, Error> {
        match self.state {
            State::Unset | State::DupEnd => Ok(false),
            State::Inline | State::Large => {
                self.state = State::DupEnd;
                Ok(false)
            }
            State::SubPage => {
                if self.sub_index + 1 < self.sub.count {
                    self.sub_index += 1;
                    return Ok(true);
                }
                self.state = State::DupEnd;
                Ok(false)
            }
            State::Nested => {
                self.state = State::DupEnd;
                if self.inner.next(self.env, &self.snapshot)? {
                    self.state = State::Nested;
                    return Ok(true);
                }
                Ok(false)
            }
        }
    }

    pub fn next(&mut self) -> Result<bool, Error> {
        if self.next_dup()? {
            return Ok(true);
        }
        self.next_key()
    }

    pub fn key(&self) -> Result<&[u8], Error> {
        if self.state == State::Unset {
            return Err(Error::NotPositioned);
        }
        let (page, _, _) = self.outer.leaf()?;
        Ok(&page[self.node.key_at..self.node.key_at + self.node.key_size])
    }

    pub fn is_before(&self, end: &[u8]) -> bool {
        match self.key() {
            Ok(key) => lexical_less(key, end),
            Err(_) => false,
        }
    }

    pub fn dup_count(&self) -> Result<u64, Error> {
        if self.state == State::Unset {
            return Err(Error::NotPositioned);
        }
        Ok(self.dup_items)
    }

    fn load_large(&mut self) -> Result<(), Error> {
        let page_size = self.env.page_size();
        let size = self.node.data_size;
        let page = {
            let (bytes, _, _) = self.outer.leaf()?;
            le32(bytes, self.node.data_at)
        };
        let limit = self.snapshot.meta.first_unallocated as u64 * page_size as u64;
        if size as u64 > limit {
            return Err(Error::NodeLayout);
        }
        let pages = (PAGE_HEADER_SIZE + size + page_size - 1) / page_size;
        if self.large_page == page && self.large.len() == pages * page_size {
            return Ok(());
        }
        self.large_page = INVALID_PAGE;
        self.large.resize(pages * page_size, 0);
        self.env.read_pages(&self.snapshot, page, &mut self.large)?;
        if le32(&self.large, 16) != page {
            return Err(Error::PageNumberMismatch);
        }
        if le64(&self.large, 0) > self.snapshot.meta.txnid {
            return Err(Error::PageFromNewerTransaction);
        }
        if le16(&self.large, 10) & PAGE_LARGE == 0 {
            return Err(Error::PageTypeMismatch);
        }
        if (le32(&self.large, 12) as u64) < pages as u64 {
            return Err(Error::PageLayout);
        }
        self.large_page = page;
        Ok(())
    }

    pub fn entry(&mut self) -> Result<(&[u8], &[u8]), Error> {
        if self.state == State::Large {
            self.load_large()?;
        }
        let (page, items, _) = self.outer.leaf()?;
        let key = &page[self.node.key_at..self.node.key_at + self.node.key_size];
        let value = match self.state {
            State::Unset | State::DupEnd => return Err(Error::NotPositioned),
            State::Inline => inline_data(page, &items, &self.node)?,
            State::Large => &self.large[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + self.node.data_size],
            State::SubPage => item_key(page, &self.sub, self.sub_index)?,
            State::Nested => self.inner.item()?,
        };
        Ok((key, value))
    }
}
