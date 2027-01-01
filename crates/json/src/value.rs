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
    at: Value<'a>,
    remaining: usize,
}

#[derive(Clone, Copy)]
pub struct ObjectCursor<'a> {
    members: ArrayCursor<'a>,
}

const NO_NODE: Node = Node { kind: Kind::Null, start: 0, end: 0, next: 0, count: 0 };

impl<'a> Value<'a> {
    pub fn new(input: &'a [u8], nodes: &'a [Node], index: usize) -> Value<'a> {
        Value { input, nodes, index }
    }

    fn node(&self) -> Node {
        self.nodes.get(self.index).copied().unwrap_or(NO_NODE)
    }

    fn after(&self) -> Value<'a> {
        Value { index: self.node().next as usize, ..*self }
    }

    pub fn kind(&self) -> Kind {
        self.node().kind
    }

    fn within(&self, wanted: Kind) -> Option<&'a [u8]> {
        if self.kind() == wanted { Some(self.text(0)) } else { None }
    }

    pub fn raw(&self) -> &'a [u8] {
        self.text((self.kind() == Kind::String) as usize)
    }

    fn text(&self, quote: usize) -> &'a [u8] {
        let node = self.node();
        self.input.get((node.start as usize).saturating_sub(quote)..(node.end as usize).saturating_add(quote)).unwrap_or_default()
    }

    pub fn is_null(&self) -> bool {
        self.kind() == Kind::Null
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self.kind() {
            Kind::True => Some(true),
            Kind::False => Some(false),
            Kind::Null | Kind::Number | Kind::String | Kind::Array | Kind::Object => None,
        }
    }

    pub fn as_str_raw(&self) -> Option<&'a [u8]> {
        self.within(Kind::String)
    }

    pub fn has_escapes(&self) -> bool {
        let node = self.node();
        node.kind == Kind::String && node.count > 0
    }

    pub fn unescape_into(&self, output: &mut Vec<u8>) -> bool {
        let Some(raw) = self.as_str_raw() else { return false };
        if !self.has_escapes() {
            output.extend_from_slice(raw);
            return true;
        }
        text::unescape(raw).map(|plain| output.extend_from_slice(&plain)).is_some()
    }

    pub fn str_equals(&self, plain: &[u8]) -> bool {
        match self.as_str_raw() {
            Some(raw) if self.has_escapes() => text::unescape(raw).as_deref() == Some(plain),
            found => found == Some(plain),
        }
    }

    pub fn as_number_raw(&self) -> Option<&'a [u8]> {
        self.within(Kind::Number)
    }

    pub fn as_u64(&self) -> Option<u64> {
        let digits = self.as_number_raw()?;
        digits.iter().try_fold(0u64, |value, byte| if byte.is_ascii_digit() { value.checked_mul(10)?.checked_add((*byte - b'0') as u64) } else { None })
    }

    pub fn len(&self) -> usize {
        match self.kind() {
            Kind::Array | Kind::Object => self.node().count as usize,
            Kind::Null | Kind::False | Kind::True | Kind::Number | Kind::String => 0,
        }
    }

    fn children(&self, wanted: Kind) -> ArrayCursor<'a> {
        let remaining = if self.kind() == wanted { self.len() } else { 0 };
        ArrayCursor { at: Value { index: self.index.saturating_add(1), ..*self }, remaining }
    }

    pub fn iter_array(&self) -> ArrayCursor<'a> {
        self.children(Kind::Array)
    }

    pub fn iter_object(&self) -> ObjectCursor<'a> {
        ObjectCursor { members: self.children(Kind::Object) }
    }

    pub fn index(&self, position: usize) -> Option<Value<'a>> {
        let mut items = self.iter_array();
        for _ in 0..position {
            items.next()?;
        }
        items.next()
    }

    pub fn get(&self, key: &[u8]) -> Option<Value<'a>> {
        let mut members = self.iter_object();
        while let Some((name, value)) = members.next() {
            if name.str_equals(key) {
                return Some(value);
            }
        }
        None
    }
}

impl<'a> ArrayCursor<'a> {
    pub fn next(&mut self) -> Option<Value<'a>> {
        self.remaining = self.remaining.checked_sub(1)?;
        let value = self.at;
        self.at = value.after();
        Some(value)
    }
}

impl<'a> ObjectCursor<'a> {
    pub fn next(&mut self) -> Option<(Value<'a>, Value<'a>)> {
        self.members.remaining = self.members.remaining.checked_sub(1)?;
        let name = self.members.at;
        let value = name.after();
        self.members.at = value.after();
        Some((name, value))
    }
}
