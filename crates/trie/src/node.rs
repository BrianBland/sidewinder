use crate::nibbles::hex_prefix_decode;
use crate::nibbles::hex_prefix_encode;
use crate::nibbles::hex_prefix_len;
use crate::nibbles::Nibbles;
use crate::Error;
use keccak::keccak256;

#[derive(Clone, Copy)]
pub struct NodeRef {
    len: u8,
    bytes: [u8; 32],
}

impl NodeRef {
    pub fn empty() -> NodeRef {
        NodeRef { len: 0, bytes: [0u8; 32] }
    }

    pub fn hash(hash: &[u8; 32]) -> NodeRef {
        NodeRef { len: 32, bytes: *hash }
    }

    pub fn of_node(encoded: &[u8]) -> NodeRef {
        if encoded.len() >= 32 {
            return NodeRef { len: 32, bytes: keccak256(encoded) };
        }
        let mut bytes = [0u8; 32];
        let mut i: usize = 0;
        while i < encoded.len() {
            bytes[i] = encoded[i];
            i += 1;
        }
        NodeRef { len: encoded.len() as u8, bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_hash(&self) -> bool {
        self.len == 32
    }

    pub fn as_hash(&self) -> Option<[u8; 32]> {
        if self.len == 32 {
            Some(self.bytes)
        } else {
            None
        }
    }

    pub fn inline_node(&self) -> &[u8] {
        if self.len == 32 {
            return &self.bytes[..0];
        }
        &self.bytes[..self.len as usize]
    }

    pub fn encoded_len(&self) -> usize {
        if self.len == 0 {
            1
        } else if self.len == 32 {
            33
        } else {
            self.len as usize
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        if self.len == 0 {
            out.push(0x80);
        } else if self.len == 32 {
            out.push(0xa0);
            out.extend_from_slice(&self.bytes);
        } else {
            out.extend_from_slice(&self.bytes[..self.len as usize]);
        }
    }
}

#[derive(Clone, Copy)]
pub enum ChildRef<'a> {
    Empty,
    Hash([u8; 32]),
    Inline(&'a [u8]),
}

impl<'a> ChildRef<'a> {
    pub fn to_node_ref(&self) -> NodeRef {
        match self {
            ChildRef::Empty => NodeRef::empty(),
            ChildRef::Hash(hash) => NodeRef::hash(hash),
            ChildRef::Inline(raw) => NodeRef::of_node(raw),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Node<'a> {
    Leaf { path: Nibbles, value: &'a [u8] },
    Extension { path: Nibbles, child: ChildRef<'a> },
    Branch { children: [ChildRef<'a>; 16], value: &'a [u8] },
}

fn encode_path(out: &mut Vec<u8>, path: &[u8], leaf: bool) {
    let len = hex_prefix_len(path.len());
    if len > 1 {
        out.push(0x80 + (len as u8));
    }
    hex_prefix_encode(out, path, leaf);
}

fn encoded_path_len(path: &[u8]) -> usize {
    let len = hex_prefix_len(path.len());
    if len > 1 {
        len + 1
    } else {
        1
    }
}

pub fn encode_leaf(out: &mut Vec<u8>, path: &[u8], value: &[u8]) {
    let payload = encoded_path_len(path) + rlp::encoded_len_bytes(value);
    rlp::encode_list_header(out, payload);
    encode_path(out, path, true);
    rlp::encode_bytes(out, value);
}

pub fn encode_extension(out: &mut Vec<u8>, path: &[u8], child: &NodeRef) {
    let payload = encoded_path_len(path) + child.encoded_len();
    rlp::encode_list_header(out, payload);
    encode_path(out, path, false);
    child.encode(out);
}

pub fn encode_branch(out: &mut Vec<u8>, children: &[NodeRef; 16], value: &[u8]) {
    let mut payload = rlp::encoded_len_bytes(value);
    let mut i: usize = 0;
    while i < 16 {
        payload += children[i].encoded_len();
        i += 1;
    }
    rlp::encode_list_header(out, payload);
    i = 0;
    while i < 16 {
        children[i].encode(out);
        i += 1;
    }
    rlp::encode_bytes(out, value);
}

pub fn encode_node(out: &mut Vec<u8>, node: &Node) {
    match node {
        Node::Leaf { path, value } => encode_leaf(out, path.as_slice(), value),
        Node::Extension { path, child } => encode_extension(out, path.as_slice(), &child.to_node_ref()),
        Node::Branch { children, value } => {
            let mut refs = [NodeRef::empty(); 16];
            let mut i: usize = 0;
            while i < 16 {
                refs[i] = children[i].to_node_ref();
                i += 1;
            }
            encode_branch(out, &refs, value);
        }
    }
}

fn lift<T>(result: Result<T, rlp::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Rlp(error)),
    }
}

fn decode_child<'a>(item: &rlp::Rlp<'a>) -> Result<ChildRef<'a>, Error> {
    if item.is_list() {
        let raw = item.raw();
        if raw.len() >= 32 {
            return Err(Error::InvalidChild);
        }
        return Ok(ChildRef::Inline(raw));
    }
    let payload = item.payload();
    if payload.len() == 0 {
        return Ok(ChildRef::Empty);
    }
    if payload.len() != 32 {
        return Err(Error::InvalidChild);
    }
    let mut hash = [0u8; 32];
    let mut i: usize = 0;
    while i < 32 {
        hash[i] = payload[i];
        i += 1;
    }
    Ok(ChildRef::Hash(hash))
}

pub fn decode_node<'a>(encoded: &'a [u8]) -> Result<Node<'a>, Error> {
    let top = lift(rlp::decode_exact(encoded))?;
    let mut cursor = lift(top.items())?;
    let mut items = [top; 17];
    let mut count: usize = 0;
    loop {
        match cursor.next() {
            None => {
                break;
            }
            Some(Err(error)) => {
                return Err(Error::Rlp(error));
            }
            Some(Ok(item)) => {
                if count == 17 {
                    return Err(Error::InvalidNode);
                }
                items[count] = item;
                count += 1;
            }
        }
    }
    if count == 2 {
        let packed = lift(items[0].as_bytes())?;
        let (path, leaf) = match hex_prefix_decode(packed) {
            Some(decoded) => decoded,
            None => {
                return Err(Error::InvalidPath);
            }
        };
        if leaf {
            let value = lift(items[1].as_bytes())?;
            if value.len() == 0 {
                return Err(Error::EmptyValue);
            }
            return Ok(Node::Leaf { path, value });
        }
        if path.is_empty() {
            return Err(Error::InvalidPath);
        }
        let child = decode_child(&items[1])?;
        if let ChildRef::Empty = child {
            return Err(Error::InvalidChild);
        }
        return Ok(Node::Extension { path, child });
    }
    if count != 17 {
        return Err(Error::InvalidNode);
    }
    let mut children = [ChildRef::Empty; 16];
    let mut i: usize = 0;
    while i < 16 {
        children[i] = decode_child(&items[i])?;
        i += 1;
    }
    let value = lift(items[16].as_bytes())?;
    Ok(Node::Branch { children, value })
}
