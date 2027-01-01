use crate::lanes::{Kept, Tops, Write};
use crate::state::Error;
use crate::subtrie::{root_of_ref, MAX_DEPTH};
use crate::table::TrieState;
use coil::Frontier;
use roots::lanes::FrontierRead;
use roots::state::{swap_remove_at, Growth};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Old {
    pub trie: [u8; 32],
    pub level: u8,
    pub prefix: u32,
    pub tag: u8,
    pub bytes: [u8; 32],
}

pub struct Olds {
    pub version: u64,
    pub list: Vec<Old>,
}

pub fn is_kept(level: usize, depth: usize) -> bool {
    level % 2 == 1 && level < depth
}

pub struct Arena {
    pub frontier: Frontier,
    pub free: Vec<Vec<u32>>,
    pub growths: Vec<Growth>,
    pub olds: Option<Vec<Old>>,
    generations: Vec<u32>,
    notes: Vec<(u32, u8, usize)>,
}

impl Arena {
    pub fn new(frontier: Frontier) -> Arena {
        Arena { frontier, free: (0..=MAX_DEPTH).map(|_| Vec::new()).collect(), growths: Vec::new(), olds: None, generations: Vec::new(), notes: Vec::new() }
    }

    pub fn read(&self, id: u32, level: usize, index: usize) -> Write {
        let (tag, bytes) = self.tops(id).get(level, index);
        Write { level, index, tag, bytes }
    }

    pub fn put(&mut self, id: u32, write: &Write) {
        self.frontier.put(id, write.level, write.index, write.tag, write.bytes.as_slice());
    }

    pub fn put_all(&mut self, owner: &[u8; 32], state: TrieState, writes: &[Write]) {
        for write in writes.iter() {
            if self.olds.is_some() && is_kept(write.level, state.depth) {
                let old = self.read(state.id, write.level, write.index);
                if let Some(olds) = self.olds.as_mut() {
                    olds.push(Old { trie: *owner, level: old.level as u8, prefix: old.index as u32, tag: old.tag, bytes: old.bytes });
                }
            }
            self.put(state.id, write);
        }
    }

    pub fn tops(&self, id: u32) -> Tops<'_> {
        Tops::Arena(self.frontier.reader(id))
    }

    pub fn root_at(&self, id: u32) -> [u8; 32] {
        let top = self.read(id, 0, 0);
        root_of_ref(top.tag, &top.bytes)
    }

    pub fn kept(&self, id: u32) -> Kept {
        Kept::Cells { trie: id, generation: self.generations.get(id as usize).copied().unwrap_or_default() }
    }

    fn mirror(&mut self, from: u32, to: u32, level: usize, index: usize) {
        let write = self.read(from, level, index);
        self.put(to, &write);
    }

    pub fn copy_levels(&mut self, from: u32, to: u32, depth: usize) {
        for level in 0..=depth {
            for index in 0..1usize << (4 * level) as u32 {
                self.mirror(from, to, level, index);
            }
        }
    }

    pub fn fits(&self, depth: usize) -> bool {
        depth == 0 || self.free.get(depth).is_some_and(|list| !list.is_empty()) || self.frontier.room(depth)
    }

    pub fn reach(&self, wanted: usize, least: usize) -> usize {
        let mut depth = wanted;
        while depth > least && !self.fits(depth) {
            depth -= 1;
        }
        depth
    }

    pub fn alloc(&mut self, depth: usize) -> Result<u32, Error> {
        let id = match self.free.get_mut(depth).ok_or(Error::Corrupt)?.pop() {
            Some(id) => id,
            None => self.frontier.create(depth).map_err(Error::Store)?,
        };
        self.renew(id);
        Ok(id)
    }

    fn renew(&mut self, id: u32) {
        let at = id as usize;
        if self.generations.len() <= at {
            self.generations.resize(at + 1, 0);
        }
        if let Some(generation) = self.generations.get_mut(at) {
            *generation = generation.wrapping_add(1);
        }
    }

    fn give_back(&mut self, id: u32, depth: usize) {
        self.renew(id);
        match self.free.get_mut(depth) {
            Some(list) => list.push(id),
            None => self.frontier.trip_fault(),
        }
    }

    pub fn release(&mut self, state: TrieState) {
        if state.depth == 0 {
            return;
        }
        if let Some(growth) = self.growing(state.id).and_then(|at| swap_remove_at(&mut self.growths, at)) {
            self.drop_growth(&growth);
        }
        self.give_back(state.id, state.depth);
    }

    pub fn growing(&self, id: u32) -> Option<usize> {
        self.growths.iter().position(|growth| growth.from == id)
    }

    pub fn begin_growth(&mut self, owner: Option<[u8; 32]>, state: TrieState) -> Result<(), Error> {
        let to = self.alloc(state.depth + 1)?;
        self.growths.push(Growth::new(owner, state.id, to, state.depth).ok_or(Error::Corrupt)?);
        self.frontier.watch(state.id, true);
        Ok(())
    }

    pub fn drop_growth(&mut self, growth: &Growth) {
        self.frontier.watch(growth.from, false);
        self.give_back(growth.to, growth.depth + 1);
    }

    pub fn settle_notes(&mut self) {
        let mut notes = std::mem::take(&mut self.notes);
        self.frontier.take_notes(&mut notes);
        for &(trie, level, index) in notes.iter() {
            let Some(growth) = self.growths.iter_mut().find(|growth| growth.from == trie) else { continue };
            let level = level as usize;
            if level > growth.depth {
                continue;
            }
            let to = growth.to;
            if level == growth.depth && !growth.unmark(index) {
                self.frontier.trip_fault();
            }
            self.mirror(trie, to, level, index);
        }
        notes.clear();
        self.notes = notes;
    }

    pub fn copy_slice(&mut self, growth: &mut Growth, entries: usize) {
        for _ in 0..entries {
            if growth.copied() {
                return;
            }
            self.mirror(growth.from, growth.to, growth.level, growth.index);
            growth.index += 1;
            if growth.index == 1usize << (4 * growth.level) as u32 {
                growth.level += 1;
                growth.index = 0;
            }
        }
    }
}
