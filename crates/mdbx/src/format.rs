#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io(i32),
    ShortRead,
    NotMdbx,
    UnsupportedVersion,
    UnsupportedPageSize,
    NoValidMeta,
    UnsupportedTableFlags,
    TableNotFound,
    NotATable,
    PageOutOfRange,
    PageNumberMismatch,
    PageFromNewerTransaction,
    PageTypeMismatch,
    PageLayout,
    NodeLayout,
    TreeLayout,
    NotPositioned,
}

pub const PAGE_HEADER_SIZE: usize = 20;
pub const NODE_HEADER_SIZE: usize = 8;
pub const TREE_SIZE: usize = 48;
pub const META_SIZE: usize = 224;
pub const META_COUNT: u32 = 3;
pub const MIN_PAGE_SIZE: usize = 256;
pub const MAX_PAGE_SIZE: usize = 65536;
pub const INVALID_PAGE: u32 = 0xffff_ffff;
pub const MAX_PAGE_NUMBER: u32 = 0x7fff_ffff;
pub const MAX_TREE_HEIGHT: usize = 32;

pub const MAGIC: u64 = 0x59659DBDEF4C11;
pub const DATA_VERSION: u64 = 3;
pub const DATA_VERSION_LEGACY: u64 = 2;
pub const MIN_TXNID: u64 = 1;
pub const MAX_TXNID: u64 = 0xffff_ffff_0000_0000 - 1;
pub const SIGN_WEAK: u64 = 1;

pub const PAGE_BRANCH: u16 = 0x01;
pub const PAGE_LEAF: u16 = 0x02;
pub const PAGE_LARGE: u16 = 0x04;
pub const PAGE_META: u16 = 0x08;
pub const PAGE_DUPFIX: u16 = 0x20;
pub const PAGE_SUBPAGE: u16 = 0x40;

pub const NODE_BIG: u8 = 0x01;
pub const NODE_TREE: u8 = 0x02;
pub const NODE_DUP: u8 = 0x04;

pub const TABLE_REVERSE_KEY: u16 = 0x02;
pub const TABLE_DUPSORT: u16 = 0x04;
pub const TABLE_INTEGER_KEY: u16 = 0x08;
pub const TABLE_DUPFIXED: u16 = 0x10;
pub const TABLE_INTEGER_DUP: u16 = 0x20;
pub const TABLE_REVERSE_DUP: u16 = 0x40;
pub const TABLE_KNOWN_FLAGS: u16 = 0x7e;
pub const TABLE_UNSUPPORTED_ORDER: u16 = 0x6a;

pub fn le16(bytes: &[u8], at: usize) -> u16 {
    (bytes[at] as u16) | ((bytes[at + 1] as u16) << 8)
}

pub fn le32(bytes: &[u8], at: usize) -> u32 {
    (bytes[at] as u32) | ((bytes[at + 1] as u32) << 8) | ((bytes[at + 2] as u32) << 16) | ((bytes[at + 3] as u32) << 24)
}

pub fn le64(bytes: &[u8], at: usize) -> u64 {
    (le32(bytes, at) as u64) | ((le32(bytes, at + 4) as u64) << 32)
}

pub fn lexical_less(left: &[u8], right: &[u8]) -> bool {
    let shared = if left.len() < right.len() { left.len() } else { right.len() };
    let mut at = 0;
    while at < shared {
        if left[at] != right[at] {
            return left[at] < right[at];
        }
        at += 1;
    }
    left.len() < right.len()
}

pub fn bytes_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut at = 0;
    while at < left.len() {
        if left[at] != right[at] {
            return false;
        }
        at += 1;
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tree {
    pub flags: u16,
    pub height: u16,
    pub dupfix_size: u32,
    pub root: u32,
    pub branch_pages: u32,
    pub leaf_pages: u32,
    pub large_pages: u32,
    pub sequence: u64,
    pub items: u64,
    pub mod_txnid: u64,
}

impl Tree {
    pub fn parse(bytes: &[u8]) -> Option<Tree> {
        if bytes.len() != TREE_SIZE {
            return None;
        }
        Some(Tree {
            flags: le16(bytes, 0),
            height: le16(bytes, 2),
            dupfix_size: le32(bytes, 4),
            root: le32(bytes, 8),
            branch_pages: le32(bytes, 12),
            leaf_pages: le32(bytes, 16),
            large_pages: le32(bytes, 20),
            sequence: le64(bytes, 24),
            items: le64(bytes, 32),
            mod_txnid: le64(bytes, 40),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.root == INVALID_PAGE || self.height == 0
    }

    pub fn is_dupsort(&self) -> bool {
        self.flags & TABLE_DUPSORT != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub txnid: u64,
    pub steady: bool,
    pub page_size: usize,
    pub lower: u32,
    pub upper: u32,
    pub now: u32,
    pub first_unallocated: u32,
    pub gc: Tree,
    pub main: Tree,
}

impl Meta {
    pub fn parse(page: &[u8], page_number: u32) -> Result<Meta, Error> {
        if page.len() < PAGE_HEADER_SIZE + META_SIZE {
            return Err(Error::ShortRead);
        }
        let body = &page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + META_SIZE];
        let magic_and_version = le64(body, 0);
        if magic_and_version >> 8 != MAGIC {
            return Err(Error::NotMdbx);
        }
        let version = magic_and_version & 0xff;
        if version != DATA_VERSION && version != DATA_VERSION_LEGACY {
            return Err(Error::UnsupportedVersion);
        }
        if le32(page, 16) != page_number || le16(page, 10) != PAGE_META {
            return Err(Error::NoValidMeta);
        }
        let page_size = le32(body, 44) as usize;
        if page_size < MIN_PAGE_SIZE || page_size > MAX_PAGE_SIZE || page_size & (page_size - 1) != 0 {
            return Err(Error::UnsupportedPageSize);
        }
        let txnid = le64(body, 8);
        if txnid != le64(body, 176) || txnid < MIN_TXNID || txnid > MAX_TXNID {
            return Err(Error::NoValidMeta);
        }
        let gc = match Tree::parse(&body[40..88]) {
            Some(tree) => tree,
            None => return Err(Error::NoValidMeta),
        };
        let main = match Tree::parse(&body[88..136]) {
            Some(tree) => tree,
            None => return Err(Error::NoValidMeta),
        };
        if gc.flags & TABLE_KNOWN_FLAGS != TABLE_INTEGER_KEY || main.flags & !TABLE_KNOWN_FLAGS != 0 {
            return Err(Error::NoValidMeta);
        }
        if main.flags & (TABLE_UNSUPPORTED_ORDER | TABLE_DUPSORT) != 0 {
            return Err(Error::UnsupportedTableFlags);
        }
        let lower = le32(body, 24);
        let upper = le32(body, 28);
        let now = le32(body, 32);
        let first_unallocated = le32(body, 36);
        if lower < META_COUNT || upper < lower || first_unallocated < META_COUNT || first_unallocated - 1 > MAX_PAGE_NUMBER {
            return Err(Error::NoValidMeta);
        }
        if !root_is_plausible(&gc, first_unallocated) || !root_is_plausible(&main, first_unallocated) {
            return Err(Error::NoValidMeta);
        }
        if gc.mod_txnid > txnid || main.mod_txnid > txnid {
            return Err(Error::NoValidMeta);
        }
        Ok(Meta {
            txnid,
            steady: le64(body, 168) > SIGN_WEAK,
            page_size,
            lower,
            upper,
            now,
            first_unallocated,
            gc,
            main,
        })
    }
}

fn root_is_plausible(tree: &Tree, first_unallocated: u32) -> bool {
    if tree.root == INVALID_PAGE {
        return true;
    }
    tree.root >= META_COUNT && tree.root < first_unallocated && tree.height as usize <= MAX_TREE_HEIGHT
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub base: usize,
    pub size: usize,
    pub count: usize,
    pub fixed_size: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    pub flags: u8,
    pub data_size: usize,
    pub key_at: usize,
    pub key_size: usize,
    pub data_at: usize,
}

pub fn parse_items(bytes: &[u8], base: usize, size: usize) -> Result<Leaf, Error> {
    if size < PAGE_HEADER_SIZE || base > bytes.len() || size > bytes.len() - base {
        return Err(Error::PageLayout);
    }
    let flags = le16(bytes, base + 10);
    let lower = le16(bytes, base + 12) as usize;
    let upper = le16(bytes, base + 14) as usize;
    let room = size - PAGE_HEADER_SIZE;
    if lower & 1 != 0 || lower > upper || upper > room {
        return Err(Error::PageLayout);
    }
    let count = lower >> 1;
    let mut fixed_size = 0;
    if flags & PAGE_DUPFIX != 0 {
        fixed_size = le16(bytes, base + 8) as usize;
        if fixed_size == 0 || count > room / fixed_size {
            return Err(Error::PageLayout);
        }
    }
    Ok(Leaf { base, size, count, fixed_size })
}

pub fn node_at(bytes: &[u8], items: &Leaf, index: usize) -> Result<Node, Error> {
    if index >= items.count || items.fixed_size != 0 {
        return Err(Error::NodeLayout);
    }
    let room = items.size - PAGE_HEADER_SIZE;
    let start = items.base + PAGE_HEADER_SIZE;
    let offset = le16(bytes, start + 2 * index) as usize;
    if offset < 2 * items.count || offset > room || room - offset < NODE_HEADER_SIZE {
        return Err(Error::NodeLayout);
    }
    let at = start + offset;
    let key_size = le16(bytes, at + 6) as usize;
    if key_size > room - offset - NODE_HEADER_SIZE {
        return Err(Error::NodeLayout);
    }
    Ok(Node {
        flags: bytes[at + 4],
        data_size: le32(bytes, at) as usize,
        key_at: at + NODE_HEADER_SIZE,
        key_size,
        data_at: at + NODE_HEADER_SIZE + key_size,
    })
}

pub fn inline_data<'a>(bytes: &'a [u8], items: &Leaf, node: &Node) -> Result<&'a [u8], Error> {
    let end = items.base + items.size;
    if node.data_at > end || node.data_size > end - node.data_at {
        return Err(Error::NodeLayout);
    }
    Ok(&bytes[node.data_at..node.data_at + node.data_size])
}

pub fn item_key<'a>(bytes: &'a [u8], items: &Leaf, index: usize) -> Result<&'a [u8], Error> {
    if items.fixed_size != 0 {
        if index >= items.count {
            return Err(Error::NodeLayout);
        }
        let at = items.base + PAGE_HEADER_SIZE + index * items.fixed_size;
        return Ok(&bytes[at..at + items.fixed_size]);
    }
    let node = match node_at(bytes, items, index) {
        Ok(node) => node,
        Err(error) => return Err(error),
    };
    Ok(&bytes[node.key_at..node.key_at + node.key_size])
}

pub fn lower_bound(bytes: &[u8], items: &Leaf, from: usize, key: &[u8]) -> Result<usize, Error> {
    let mut low = from;
    let mut high = items.count;
    while low < high {
        let middle = low + (high - low) / 2;
        let candidate = match item_key(bytes, items, middle) {
            Ok(candidate) => candidate,
            Err(error) => return Err(error),
        };
        if lexical_less(candidate, key) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

pub fn upper_bound(bytes: &[u8], items: &Leaf, from: usize, key: &[u8]) -> Result<usize, Error> {
    let mut low = from;
    let mut high = items.count;
    while low < high {
        let middle = low + (high - low) / 2;
        let candidate = match item_key(bytes, items, middle) {
            Ok(candidate) => candidate,
            Err(error) => return Err(error),
        };
        if lexical_less(key, candidate) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    Ok(low)
}
