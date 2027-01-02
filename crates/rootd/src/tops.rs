use crate::lanes::{Kept, Tops, Write};
use crate::state::Error;
use crate::subtrie::{root_of_ref, MAX_DEPTH};
use crate::table::TrieState;
use coil::Frontier;
use roots::lanes::FrontierRead;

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

pub struct Arena {
    pub frontier: Frontier,
    pub free: Vec<Vec<u32>>,
    pub olds: Option<Vec<Old>>,
    generations: Vec<u32>,
}

impl Arena {
    pub fn new(frontier: Frontier) -> Arena {
        Arena { frontier, free: (0..=MAX_DEPTH).map(|_| Vec::new()).collect(), olds: None, generations: Vec::new() }
    }

    pub fn read(&self, id: u32, level: usize, index: usize) -> Write {
        let (tag, bytes) = self.tops(id).get(level, index);
        Write { level, index, tag, bytes }
    }

    pub fn put(&self, id: u32, write: &Write) {
        self.frontier.cells(id).put(write.level, write.index, write.tag, &write.bytes);
    }

    pub fn tops(&self, id: u32) -> Tops<'_> {
        Tops::Arena(self.frontier.cells(id))
    }

    pub fn root_at(&self, id: u32) -> [u8; 32] {
        let top = self.read(id, 0, 0);
        root_of_ref(top.tag, &top.bytes)
    }

    pub fn kept(&self, id: u32) -> Kept {
        Kept::Cells { trie: id, generation: self.generations.get(id as usize).copied().unwrap_or_default() }
    }

    pub fn fits(&self, depth: usize) -> bool {
        self.free.get(depth).is_some_and(|list| !list.is_empty()) || self.frontier.room(depth)
    }

    pub fn reach(&self, wanted: usize, least: usize) -> usize {
        (least + 1..=wanted).rev().find(|depth| self.fits(*depth)).unwrap_or(least)
    }

    pub fn alloc(&mut self, depth: usize, known: usize) -> Result<u32, Error> {
        let id = match self.free.get_mut(depth).ok_or(Error::Corrupt)?.pop() {
            Some(id) => id,
            None => self.frontier.create(depth).map_err(Error::Store)?,
        };
        self.renew(id);
        self.frontier.know(id, known);
        Ok(id)
    }

    pub fn reshaped(&mut self, state: TrieState, depth: usize) -> Result<u32, Error> {
        let known = self.frontier.known(state.id).min(depth);
        let id = self.alloc(depth, known)?;
        for level in 0..=known {
            for index in 0..1usize << (4 * level) as u32 {
                let write = self.read(state.id, level, index);
                self.put(id, &write);
            }
        }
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

    pub fn release(&mut self, state: TrieState) {
        if state.depth == 0 {
            return;
        }
        self.renew(state.id);
        match self.free.get_mut(state.depth) {
            Some(list) => list.push(state.id),
            None => self.frontier.trip_fault(),
        }
    }
}
