use groups::range::{BITS, LEVELS, Span, WAYS, slot, span};
use groups::words::{DEEPEST, Leaf, border_at, depth, encode, filter, find, many, page_at};
use std::sync::Arc;

use crate::approach::touch;
use crate::codec::{get_u32, push_u32};

pub const ACCOUNTS: u32 = 0;
pub const MOST_LEAVES: usize = 64;
const SHELF: usize = 16;
const SHELVES: usize = 256;
pub const FLOOR: usize = SHELF * SHELVES;
const WORDS_A_LINE: usize = 16;

#[derive(Clone)]
pub enum Group {
    Of4(Arc<[u32; 4]>),
    Of8(Arc<[u32; 8]>),
    Of16(Arc<[u32; 16]>),
    Of32(Arc<[u32; 32]>),
    Of64(Arc<[u32; 64]>),
    Of96(Arc<[u32; 96]>),
    Of132(Arc<[u32; 132]>),
    Of196(Arc<[u32; 196]>),
}

fn padded<const N: usize>(words: &[u32]) -> Option<Arc<[u32; N]>> {
    let mut room = [0u32; N];
    room.get_mut(..words.len())?.iter_mut().zip(words).for_each(|(room, word)| *room = *word);
    Some(Arc::new(room))
}

pub fn end_of(start: u64, depth: u32) -> Option<u64> {
    1u64.checked_shl(DEEPEST - depth.min(DEEPEST)).and_then(|size| start.checked_add(size))
}

#[inline(always)]
pub fn wrapped_end(end: Option<u64>) -> u64 {
    end.unwrap_or(0)
}

impl Group {
    pub fn new(depth: u32, filter: u32, leaves: &[Leaf]) -> Option<Group> {
        Group::of(encode(depth, filter, leaves)?.as_slice())
    }

    pub fn of(words: &[u32]) -> Option<Group> {
        Some(match words.len() {
            0..=4 => Group::Of4(padded(words)?),
            5..=8 => Group::Of8(padded(words)?),
            9..=16 => Group::Of16(padded(words)?),
            17..=32 => Group::Of32(padded(words)?),
            33..=64 => Group::Of64(padded(words)?),
            65..=96 => Group::Of96(padded(words)?),
            97..=132 => Group::Of132(padded(words)?),
            _ => Group::Of196(padded(words)?),
        })
    }

    #[inline(always)]
    pub fn words(&self) -> &[u32] {
        match self {
            Group::Of4(words) => words.as_slice(),
            Group::Of8(words) => words.as_slice(),
            Group::Of16(words) => words.as_slice(),
            Group::Of32(words) => words.as_slice(),
            Group::Of64(words) => words.as_slice(),
            Group::Of96(words) => words.as_slice(),
            Group::Of132(words) => words.as_slice(),
            Group::Of196(words) => words.as_slice(),
        }
    }

    fn used(&self) -> Option<&[u32]> {
        let words = self.words();
        let count = many(words);
        let narrow = words.iter().skip(2 + 2 * count).take(count).all(|low| *low == 0);
        words.get(..2 + if narrow { 2 } else { 3 } * count)
    }

    pub fn len(&self) -> usize {
        many(self.words())
    }

    pub fn depth(&self) -> u32 {
        depth(self.words())
    }

    pub fn filter(&self) -> u32 {
        filter(self.words())
    }

    pub fn start(&self) -> u64 {
        border_at(self.words(), 0)
    }

    pub fn end(&self) -> Option<u64> {
        end_of(self.start(), self.depth())
    }

    pub fn leaves(&self) -> Vec<Leaf> {
        let words = self.words();
        (0..many(words)).map(|at| Leaf { border: border_at(words, at), page: page_at(words, at) }).collect()
    }

    pub fn pages(&self) -> impl Iterator<Item = u32> + '_ {
        let words = self.words();
        (0..many(words)).map(move |at| page_at(words, at)).chain(Some(filter(words)).filter(|page| *page != 0))
    }

    pub fn is(&self, other: &Group) -> bool {
        std::ptr::eq(self.words().as_ptr(), other.words().as_ptr())
    }
}

#[derive(Clone)]
pub struct Directory([Node; WAYS]);

#[derive(Clone)]
pub enum Node {
    Pages(Group),
    Deeper(Arc<Directory>),
}

impl Node {
    pub fn of(groups: &[Group]) -> Option<Node> {
        let mut node = Node::Pages(groups.first()?.clone());
        for group in groups {
            node.put(group)?;
        }
        node.is_whole().then_some(node)
    }

    #[inline(always)]
    pub fn group(&self, head: u64) -> Option<&Group> {
        let mut node = self;
        for level in 0..LEVELS {
            match node {
                Node::Pages(_) => break,
                Node::Deeper(directory) => node = directory.0.get(slot(head, level))?,
            }
        }
        match node {
            Node::Pages(group) => Some(group),
            Node::Deeper(_) => None,
        }
    }

    fn put(&mut self, group: &Group) -> Option<()> {
        let (start, depth) = (group.start(), group.depth());
        let mut node = self;
        if depth == 0 {
            *node = Node::Pages(group.clone());
            return Some(());
        }
        for level in 0..LEVELS {
            if let Node::Pages(old) = node {
                let filled = std::array::from_fn(|_| Node::Pages(old.clone()));
                *node = Node::Deeper(Arc::new(Directory(filled)));
            }
            let Node::Deeper(directory) = node else { return None };
            let Directory(slots) = Arc::make_mut(directory);
            if depth <= BITS * (level + 1) {
                let Span { first, many } = span(start, depth, level)?;
                slots.get_mut(first..first + many)?.fill(Node::Pages(group.clone()));
                return Some(());
            }
            node = slots.get_mut(slot(start, level))?;
        }
        None
    }

    fn walk(&self) -> Groups<'_> {
        Groups { node: self, next: Some(0) }
    }

    fn is_whole(&self) -> bool {
        let mut due = Some(0);
        self.walk().all(|group| {
            let fits = due == Some(group.start());
            due = group.end();
            fits
        }) && due.is_none()
    }
}

pub struct Groups<'a> {
    node: &'a Node,
    next: Option<u64>,
}

impl<'a> Iterator for Groups<'a> {
    type Item = &'a Group;

    fn next(&mut self) -> Option<&'a Group> {
        let head = self.next.take()?;
        let group = self.node.group(head)?;
        self.next = group.end().filter(|end| *end > head);
        Some(group)
    }
}

type Shelf = [Option<Node>; SHELF];

#[derive(Clone)]
pub struct Floor([Arc<Shelf>; SHELVES]);

impl Floor {
    fn empty() -> Floor {
        let shelf: Arc<Shelf> = Arc::new(std::array::from_fn(|_| None));
        Floor(std::array::from_fn(|_| Arc::clone(&shelf)))
    }

    fn entry(&mut self, number: usize) -> Option<&mut Option<Node>> {
        Arc::make_mut(self.0.get_mut(number / SHELF % SHELVES)?).get_mut(number % SHELF)
    }
}

#[derive(Clone)]
pub struct Roster {
    floors: Arc<Vec<Arc<Floor>>>,
}

#[derive(Clone, Copy)]
pub struct Place<'a> {
    words: &'a [u32],
    at: usize,
}

impl Place<'_> {
    #[inline(always)]
    pub fn page(&self) -> u64 {
        page_at(self.words, self.at) as u64
    }

    #[inline(always)]
    pub fn lower(&self) -> u64 {
        border_at(self.words, self.at)
    }

    pub fn filter(&self) -> Option<u64> {
        Some(filter(self.words) as u64).filter(|page| *page != 0)
    }

    pub fn depth(&self) -> u32 {
        depth(self.words)
    }

    #[inline(always)]
    pub fn upper(&self) -> Option<u64> {
        if self.at + 1 < many(self.words) { Some(border_at(self.words, self.at + 1)) } else { end_of(border_at(self.words, 0), depth(self.words)) }
    }
}

impl Roster {
    pub fn new() -> Roster {
        Roster { floors: Arc::new(Vec::new()) }
    }

    pub fn from_floors(floors: Vec<Arc<Floor>>) -> Roster {
        Roster { floors: Arc::new(floors) }
    }

    #[inline(always)]
    pub fn get(&self, storage: u32) -> Option<&Node> {
        let number = storage as usize;
        let Floor(shelves) = &**self.floors.get(number / FLOOR)?;
        shelves.get(number / SHELF % SHELVES)?.get(number % SHELF)?.as_ref()
    }

    fn entry(&mut self, storage: u32) -> Option<&mut Option<Node>> {
        let number = storage as usize;
        let floors = Arc::make_mut(&mut self.floors);
        while floors.len() <= number / FLOOR {
            floors.push(Arc::new(Floor::empty()));
        }
        Arc::make_mut(floors.get_mut(number / FLOOR)?).entry(number)
    }

    pub fn numbers(&self) -> u32 {
        (self.floors.len() * FLOOR) as u32
    }

    #[inline(always)]
    pub fn group(&self, storage: u32, head: u64) -> Option<&Group> {
        self.get(storage)?.group(head)
    }

    #[inline(always)]
    pub fn place(&self, storage: u32, head: u64) -> Option<Place<'_>> {
        let words = self.group(storage, head)?.words();
        for line in words.chunks(WORDS_A_LINE) {
            touch(line.as_ptr());
        }
        Some(Place { words, at: find(words, head) })
    }

    pub fn between<'a>(&'a self, storage: u32, start: u64, last: u64) -> impl Iterator<Item = Place<'a>> + 'a {
        let mut next = self.place(storage, start);
        std::iter::from_fn(move || {
            let here = next.take()?;
            next = if here.at + 1 < many(here.words) { Some(Place { at: here.at + 1, ..here }) } else { here.upper().and_then(|head| self.place(storage, head)) };
            Some(here)
        })
        .take_while(move |place| place.lower() <= last)
    }

    pub fn groups(&self, storage: u32) -> impl Iterator<Item = &Group> {
        self.get(storage).into_iter().flat_map(Node::walk)
    }

    pub fn put(&mut self, storage: u32, group: &Group) -> Option<()> {
        match self.entry(storage)? {
            Some(node) => node.put(group),
            vacant => {
                *vacant = Some(Node::of(std::slice::from_ref(group))?);
                Some(())
            }
        }
    }

    pub fn install(&mut self, storage: u32, groups: &[Group]) -> Option<()> {
        *self.entry(storage)? = Some(Node::of(groups)?);
        Some(())
    }

    pub fn vacate(&mut self, storage: u32) -> Option<Node> {
        self.entry(storage)?.take()
    }

    fn change(&mut self, storage: u32, groups: &[Group]) -> Option<()> {
        match (Node::of(groups), groups) {
            (_, []) => *self.entry(storage)? = None,
            (Some(node), _) => *self.entry(storage)? = Some(node),
            (None, _) => {
                let node = self.entry(storage)?.as_mut()?;
                for group in groups {
                    node.put(group)?;
                }
            }
        }
        Some(())
    }

    pub fn replay(&mut self, mut blob: &[u8]) -> Option<()> {
        let mut found: Vec<(u32, Option<Group>)> = Vec::new();
        while !blob.is_empty() {
            let (storage, group, rest) = read_group(blob)?;
            found.push((storage, group));
            blob = rest;
        }
        for run in found.chunk_by(|one, next| one.0 == next.0) {
            let (storage, _) = run.first()?;
            let groups: Vec<Group> = run.iter().filter_map(|(_, group)| group.clone()).collect();
            self.change(*storage, groups.as_slice())?;
        }
        Some(())
    }

    pub fn each_storage(&self) -> impl Iterator<Item = (u32, &Node)> {
        (0..self.numbers()).filter_map(|storage| Some((storage, self.get(storage)?)))
    }

    pub fn is_whole(&self) -> bool {
        self.each_storage().all(|(_, node)| node.is_whole())
    }

    pub fn changed_since(&self, before: &Roster) -> Option<Vec<u8>> {
        let mut blob = Vec::new();
        for (at, floor) in self.floors.iter().enumerate() {
            let old = before.floors.get(at);
            if old.is_some_and(|old| Arc::ptr_eq(old, floor)) {
                continue;
            }
            for (row, shelf) in floor.0.iter().enumerate() {
                let old = old.and_then(|old| old.0.get(row));
                if old.is_some_and(|old| Arc::ptr_eq(old, shelf)) {
                    continue;
                }
                for (place, node) in shelf.iter().enumerate() {
                    let storage = (at * FLOOR + row * SHELF + place) as u32;
                    let old = old.and_then(|old| old.get(place)).and_then(Option::as_ref);
                    match (node, old) {
                        (None, None) => {}
                        (None, Some(_)) => push_header(&mut blob, storage, 0),
                        (Some(node), old) => node_changes(&mut blob, storage, node, old)?,
                    }
                }
            }
        }
        Some(blob)
    }
}

fn node_changes(blob: &mut Vec<u8>, storage: u32, node: &Node, old: Option<&Node>) -> Option<()> {
    match (node, old) {
        (Node::Pages(group), Some(Node::Pages(before))) if group.is(before) => {}
        (Node::Pages(group), _) => push_group(blob, storage, group)?,
        (Node::Deeper(slots), Some(Node::Deeper(before))) if Arc::ptr_eq(slots, before) => {}
        (Node::Deeper(slots), before) => {
            let mut last: Option<&Group> = None;
            for (way, slot) in slots.0.iter().enumerate() {
                let before = match before {
                    Some(Node::Deeper(before)) => before.0.get(way),
                    other => other,
                };
                if let Node::Pages(group) = slot {
                    if last.replace(group).is_some_and(|last| last.is(group)) {
                        continue;
                    }
                }
                node_changes(blob, storage, slot, before)?;
            }
        }
    }
    Some(())
}

fn push_header(blob: &mut Vec<u8>, storage: u32, words: usize) {
    push_u32(blob, storage);
    push_u32(blob, words as u32);
}

pub fn push_group(blob: &mut Vec<u8>, storage: u32, group: &Group) -> Option<()> {
    let words = group.used()?;
    push_header(blob, storage, words.len());
    for word in words {
        push_u32(blob, *word);
    }
    Some(())
}

pub fn read_group(blob: &[u8]) -> Option<(u32, Option<Group>, &[u8])> {
    let (header, rest) = blob.split_first_chunk::<8>()?;
    let count = get_u32(header, 4) as usize;
    let (bytes, rest) = rest.split_at_checked(count.checked_mul(4)?)?;
    let mut words = [0u32; 196];
    let words = words.get_mut(..count)?;
    for (word, bytes) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let group = match count {
        0 => None,
        _ => Some(Group::of(words).filter(|_| is_sound(words))?),
    };
    Some((get_u32(header, 0), group, rest))
}

fn is_sound(words: &[u32]) -> bool {
    words.len() > 2 && groups::range::sound(words, border_at(words, 0), depth(words))
}

pub fn floor_of(groups: &[(u32, Group)]) -> Option<Arc<Floor>> {
    let mut floor = Floor::empty();
    for run in groups.chunk_by(|one, next| one.0 == next.0) {
        let number = run.first()?.0 as usize;
        let groups: Vec<Group> = run.iter().map(|(_, group)| group.clone()).collect();
        *floor.entry(number)? = Some(Node::of(groups.as_slice())?);
    }
    Some(Arc::new(floor))
}
