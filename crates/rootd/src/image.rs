use crate::fill::{held, Owner};
use crate::lanes::{Done, Lane};
use crate::state::{Config, Error, RootState};
use crate::table::TrieState;
use coil::codec::{get_u64, put_u64, wide_sum};
use coil::frontier::saved_bytes;
use coil::io::{io, read_full, sync_directory, write_all, File, DIRECT, READ, WRITE};
use coil::page::PAGE_SIZE;
use roots::image::{Entry, Head, ENTRY, HEAD, SUM};
use std::sync::Mutex;
use sysraw::memory::Mapping;

const FILES: [&[u8]; 2] = [b".tops0", b".tops1"];
const ACCOUNT_LEVELS_LEFT_OUT: usize = 1;
const STORAGE_LEVELS_LEFT_OUT: usize = 2;
pub const LEAST_SAVED: usize = STORAGE_LEVELS_LEFT_OUT + 1;
const PIECE: usize = if cfg!(test) { PAGE_SIZE } else { 1 << 20 };
pub const PIECES_AT_ONCE: usize = 8;
const ZERO_KEY: [u8; 32] = [0u8; 32];

pub struct Image {
    head: Head,
    bytes: Vec<u8>,
}

impl Image {
    pub fn block(&self) -> u64 {
        self.head.block
    }

    pub fn hash(&self) -> &[u8; 32] {
        &self.head.hash
    }

    pub fn arena_used(&self) -> u64 {
        self.head.arena
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    fn read(prefix: &[u8], suffix: &[u8]) -> Result<Option<Image>, Error> {
        let Some(file) = File::open(prefix, suffix, READ)? else { return Ok(None) };
        let mut bytes = vec![0u8; io(sysraw::file::size(file.0))? as usize];
        let read = read_full(file.0, &mut bytes, 0)?;
        let head = bytes.first_chunk::<HEAD>().and_then(Head::decode).filter(|_| read == bytes.len());
        Ok(head.filter(|_| Some(get_u64(&bytes, 0)) == bytes.get(SUM..).map(wide_sum)).map(|head| Image { head, bytes }))
    }

    fn seal(&mut self, number: u64) -> Result<(), Error> {
        self.head.number = number;
        *self.bytes.first_chunk_mut::<HEAD>().ok_or(Error::Corrupt)? = self.head.encode();
        let sum = wide_sum(self.bytes.get(SUM..).ok_or(Error::Corrupt)?);
        put_u64(&mut self.bytes, 0, sum);
        Ok(())
    }
}

pub struct Images {
    prefix: Vec<u8>,
    number: u64,
    next: usize,
}

impl Images {
    pub fn open(prefix: &[u8]) -> Result<(Images, Option<Image>), Error> {
        let mut newest: Option<(usize, Image)> = None;
        for (at, suffix) in FILES.iter().enumerate() {
            let held = newest.as_ref().map_or(0, |(_, image)| image.head.number);
            if let Some(image) = Image::read(prefix, suffix)?.filter(|image| image.head.number > held) {
                newest = Some((at, image));
            }
        }
        let (number, next) = newest.as_ref().map_or((0, 0), |(at, image)| (image.head.number, 1 - at));
        Ok((Images { prefix: prefix.to_vec(), number, next }, newest.map(|(_, image)| image)))
    }

    pub fn write(&mut self, mut image: Image, turn: &dyn Fn()) -> Result<(), Error> {
        image.seal(self.number + 1)?;
        let file = File::open(&self.prefix, FILES.get(self.next).ok_or(Error::Corrupt)?, WRITE | DIRECT)?.ok_or(Error::Corrupt)?;
        let mut staging = io(Mapping::anonymous(PIECE, 0))?;
        for (at, piece) in image.bytes.chunks(PIECE).enumerate() {
            if at % PIECES_AT_ONCE == 0 {
                turn();
            }
            let room = unsafe { staging.as_mut_slice() }.get_mut(..piece.len().next_multiple_of(PAGE_SIZE)).ok_or(Error::Corrupt)?;
            room.iter_mut().zip(piece.iter().chain(std::iter::repeat(&0))).for_each(|(room, byte)| *room = *byte);
            write_all(file.0, room, (at * PIECE) as u64)?;
        }
        turn();
        file.cut(image.bytes.len() as u64)?;
        sync_directory(&self.prefix)?;
        (self.number, self.next) = (self.number + 1, 1 - self.next);
        Ok(())
    }
}

impl RootState {
    fn entry_of(&self, owner: &Owner) -> Entry {
        let TrieState { depth, id, count } = self.state_of(owner);
        let left_out = if owner.is_some() { STORAGE_LEVELS_LEFT_OUT } else { ACCOUNT_LEVELS_LEFT_OUT };
        let levels = if depth == 0 { 0 } else { self.arena.frontier.known(id).min(depth.saturating_sub(left_out)) + 1 };
        Entry { owner: owner.unwrap_or(ZERO_KEY), depth, levels, count }
    }

    fn lay_out<'s>(&'s self, entries: &[Entry], mut room: &'s mut [u8]) -> Option<Vec<(&'s [u8], &'s mut [u8])>> {
        let mut pieces = Vec::new();
        for (entry, owner) in entries.iter().zip(self.saved_owners()) {
            let (head, mut rest) = room.split_first_chunk_mut::<ENTRY>()?;
            *head = entry.encode();
            if entry.levels > 0 {
                for from in self.arena.frontier.cells(self.state_of(&owner).id).saved(entry.levels) {
                    let (to, after) = rest.split_at_mut_checked(from?.len())?;
                    pieces.extend(from?.chunks(PIECE).zip(to.chunks_mut(PIECE)));
                    rest = after;
                }
            }
            room = rest;
        }
        Some(pieces)
    }

    fn saved_owners(&self) -> impl Iterator<Item = Owner> {
        std::iter::once(None).chain(self.deep.iter().map(|key| Some(*key)))
    }

    pub fn image(&mut self, hash: &[u8; 32]) -> Result<Image, Error> {
        self.begin()?;
        let head = Head { number: 0, block: self.block, hash: *hash, root: self.root, arena: self.arena.frontier.used() as u64 };
        let entries: Vec<Entry> = self.saved_owners().map(|owner| self.entry_of(&owner)).collect();
        let mut bytes = vec![0u8; HEAD + entries.iter().map(|entry| ENTRY + saved_bytes(entry.levels)).sum::<usize>()];
        let mut crew = self.workers.lend_crew()?;
        let pieces = bytes.get_mut(HEAD..).and_then(|room| self.lay_out(&entries, room)).ok_or(Error::Corrupt);
        let copied = pieces.and_then(|pieces| {
            let (count, next) = (pieces.len(), Mutex::new(pieces.into_iter()));
            crew.run(count, &|_: &mut Lane| {
                while let Some((from, to)) = { held(&next).next() } {
                    to.iter_mut().zip(from).for_each(|(to, from)| *to = *from);
                }
                Ok(Done::default())
            })
        });
        self.workers.give_back(crew);
        let _ = copied?;
        self.check_fault()?;
        Ok(Image { head, bytes })
    }

    pub fn save(&mut self, prefix: &[u8], hash: &[u8; 32]) -> Result<(), Error> {
        Images::open(prefix)?.0.write(self.image(hash)?, &|| ())
    }

    pub fn resume(image: &Image, config: Config) -> Result<RootState, Error> {
        let mut state = RootState::empty(config)?;
        let mut rest = image.bytes.get(HEAD..).ok_or(Error::Corrupt)?;
        let mut is_first = true;
        while let Some((entry, levels)) = rest.split_first_chunk::<ENTRY>() {
            let entry = Entry::decode(entry).ok_or(Error::Corrupt)?;
            let (levels, after) = levels.split_at_checked(saved_bytes(entry.levels)).ok_or(Error::Corrupt)?;
            state.restore(&Some(entry.owner).filter(|_| !is_first), &entry, levels)?;
            (rest, is_first) = (after, false);
        }
        state.arrive(image.head.root, image.head.block);
        state.check_fault()?;
        let held = state.accounts.depth == 0 || state.arena.root_at(state.accounts.id) == state.root;
        if rest.is_empty() && held { Ok(state) } else { Err(Error::Corrupt) }
    }

    fn restore(&mut self, owner: &Owner, entry: &Entry, levels: &[u8]) -> Result<(), Error> {
        let Entry { depth, count, .. } = *entry;
        let Some(known) = entry.levels.checked_sub(1) else {
            return self.keep_track(owner, TrieState { depth, id: 0, count });
        };
        if owner.is_some() && !self.arena.fits(depth) {
            return Ok(());
        }
        let id = self.arena.alloc(depth, known)?;
        self.arena.frontier.cells(id).load(entry.levels, levels)?;
        self.keep_track(owner, TrieState { depth, id, count })?;
        self.note_shape(owner);
        Ok(())
    }
}
