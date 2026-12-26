use crate::reader::Kind;
use crate::reader::Node;
use crate::text;

#[derive(Clone, Copy)]
pub struct Value<'a> {
    input: &'a [u8],
    nodes: &'a [Node],
    index: usize,
}

#[derive(Clone, Copy)]
pub struct ArrayCursor<'a> {
    input: &'a [u8],
    nodes: &'a [Node],
    index: usize,
    remaining: usize,
}

#[derive(Clone, Copy)]
pub struct ObjectCursor<'a> {
    input: &'a [u8],
    nodes: &'a [Node],
    index: usize,
    remaining: usize,
}

const NO_NODE: Node = Node { start: 0, end: 0, next: 0, tag: 0 };

fn node_at(nodes: &[Node], index: usize) -> Node {
    match nodes.get(index) {
        Some(node) => *node,
        None => NO_NODE,
    }
}

fn span_of<'a>(input: &'a [u8], start: usize, end: usize) -> &'a [u8] {
    match input.get(start..end) {
        Some(span) => span,
        None => &[],
    }
}

impl<'a> Value<'a> {
    pub fn new(input: &'a [u8], nodes: &'a [Node], index: usize) -> Value<'a> {
        Value { input, nodes, index }
    }

    fn node(&self) -> Node {
        node_at(self.nodes, self.index)
    }

    fn span(&self, node: &Node) -> &'a [u8] {
        span_of(self.input, node.start as usize, node.end as usize)
    }

    pub fn kind(&self) -> Kind {
        self.node().kind()
    }

    pub fn tape_index(&self) -> usize {
        self.index
    }

    pub fn raw(&self) -> &'a [u8] {
        let node = self.node();
        let start = node.start as usize;
        let end = node.end as usize;
        if node.kind() == Kind::String {
            return span_of(self.input, start.saturating_sub(1), end.saturating_add(1));
        }
        span_of(self.input, start, end)
    }

    pub fn is_null(&self) -> bool {
        self.kind() == Kind::Null
    }

    pub fn as_bool(&self) -> Option<bool> {
        let kind = self.kind();
        if kind == Kind::True {
            return Some(true);
        }
        if kind == Kind::False {
            return Some(false);
        }
        None
    }

    pub fn as_str_raw(&self) -> Option<&'a [u8]> {
        let node = self.node();
        if node.kind() != Kind::String {
            return None;
        }
        Some(self.span(&node))
    }

    pub fn has_escapes(&self) -> bool {
        self.node().has_escapes()
    }

    pub fn unescape_into(&self, output: &mut Vec<u8>) -> bool {
        let node = self.node();
        if node.kind() != Kind::String {
            return false;
        }
        let raw = self.span(&node);
        if node.has_escapes() {
            return text::unescape_into(raw, output);
        }
        output.extend_from_slice(raw);
        true
    }

    pub fn str_equals(&self, plain: &[u8]) -> bool {
        let node = self.node();
        if node.kind() != Kind::String {
            return false;
        }
        let raw = self.span(&node);
        if node.has_escapes() {
            return text::escaped_equals(raw, plain);
        }
        text::same_bytes(raw, plain)
    }

    pub fn as_number_raw(&self) -> Option<&'a [u8]> {
        let node = self.node();
        if node.kind() != Kind::Number {
            return None;
        }
        Some(self.span(&node))
    }

    pub fn as_u64(&self) -> Option<u64> {
        let digits = self.as_number_raw()?;
        let mut value: u64 = 0;
        let mut index = 0;
        while index < digits.len() {
            let byte = digits[index];
            if byte < b'0' || byte > b'9' {
                return None;
            }
            value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
            index += 1;
        }
        Some(value)
    }

    pub fn len(&self) -> usize {
        self.node().child_count()
    }

    pub fn iter_array(&self) -> ArrayCursor<'a> {
        let node = self.node();
        let remaining = if node.kind() == Kind::Array { node.child_count() } else { 0 };
        ArrayCursor { input: self.input, nodes: self.nodes, index: self.index.saturating_add(1), remaining }
    }

    pub fn iter_object(&self) -> ObjectCursor<'a> {
        let node = self.node();
        let remaining = if node.kind() == Kind::Object { node.child_count() } else { 0 };
        ObjectCursor { input: self.input, nodes: self.nodes, index: self.index.saturating_add(1), remaining }
    }

    pub fn index(&self, position: usize) -> Option<Value<'a>> {
        let node = self.node();
        if node.kind() != Kind::Array || position >= node.child_count() {
            return None;
        }
        let mut index = self.index.saturating_add(1);
        let mut skipped = 0;
        while skipped < position {
            index = node_at(self.nodes, index).next as usize;
            skipped += 1;
        }
        Some(Value { input: self.input, nodes: self.nodes, index })
    }

    pub fn get(&self, key: &[u8]) -> Option<Value<'a>> {
        let node = self.node();
        if node.kind() != Kind::Object {
            return None;
        }
        let mut index = self.index.saturating_add(1);
        let mut remaining = node.child_count();
        while remaining > 0 {
            let name = node_at(self.nodes, index);
            let raw = self.span(&name);
            let found = if name.has_escapes() { text::escaped_equals(raw, key) } else { text::same_bytes(raw, key) };
            if found {
                return Some(Value { input: self.input, nodes: self.nodes, index: index.saturating_add(1) });
            }
            index = node_at(self.nodes, index.saturating_add(1)).next as usize;
            remaining -= 1;
        }
        None
    }
}

impl<'a> ArrayCursor<'a> {
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    pub fn next(&mut self) -> Option<Value<'a>> {
        if self.remaining == 0 {
            return None;
        }
        let value = Value { input: self.input, nodes: self.nodes, index: self.index };
        self.index = node_at(self.nodes, self.index).next as usize;
        self.remaining -= 1;
        Some(value)
    }
}

impl<'a> ObjectCursor<'a> {
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    pub fn next(&mut self) -> Option<(Value<'a>, Value<'a>)> {
        if self.remaining == 0 {
            return None;
        }
        let key = Value { input: self.input, nodes: self.nodes, index: self.index };
        let value = Value { input: self.input, nodes: self.nodes, index: self.index.saturating_add(1) };
        self.index = node_at(self.nodes, self.index.saturating_add(1)).next as usize;
        self.remaining -= 1;
        Some((key, value))
    }
}
