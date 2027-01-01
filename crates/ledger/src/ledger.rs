use std::sync::Arc;

use evm::B256;
use seglog::bytes::get_u64;
use seglog::file::File;
use seglog::{Dense, Error, Flaw, Gate, Key, Lock, Log, Loose, Pieces, Row, Segment, Settings, Slot, Tag, MARK};
use zstd::Dictionary;

use crate::dense::{self, Index, Shelf, Shelves};
use crate::posting::{candidates, tags_of, SearchError, Work};
use crate::record::{append_block, decode, hash_in, list_in, list_of, shape_of, Block, Depth, Draft, Extent, Receipt, MOST_SECTION, SUM};

const DICTIONARIES: usize = 32;

#[derive(Clone)]
pub struct BlockRow {
    extent: Extent,
    hash: B256,
}

pub fn tag_of(hash: &B256) -> Tag {
    Tag { high: get_u64(hash.as_slice(), 0), low: get_u64(hash.as_slice(), 8) }
}

fn keys_of(hash: &B256, tx_hashes: &[B256], receipts: &[Receipt]) -> Vec<(Tag, u32)> {
    let posts = tags_of(receipts);
    let mut keys = Vec::with_capacity(posts.len().saturating_add(tx_hashes.len()).saturating_add(1));
    keys.push((tag_of(hash), 0));
    let mut place = 0u32;
    for hash in tx_hashes {
        place = place.saturating_add(1);
        keys.push((tag_of(hash), place));
    }
    keys.extend(posts.into_iter().map(|high| (Tag { high, low: 0 }, MARK)));
    keys
}

impl Row for BlockRow {
    const LOOSE: &'static [u8] = b".blocks";
    const DENSE: &'static [u8] = b".chapter";
    type Index = Index;

    fn index(chain: u64, _offset: u64, payload: &[u8]) -> Option<(BlockRow, Vec<(Tag, u32)>)> {
        let (_, extent, _) = shape_of(payload)?;
        let block = decode(payload, chain, Depth::Logs)?;
        Some((BlockRow { extent, hash: hash_in(payload)? }, keys_of(&block.hash, block.tx_hashes.as_slice(), block.receipts.as_slice())))
    }

    fn press<G: Gate>(loose: &Loose<BlockRow>, pieces: &mut Pieces<'_, G>) -> Result<Vec<u8>, Error> {
        dense::press(loose, pieces)
    }

    fn load(index: &[u8]) -> Option<Index> {
        Index::read(index)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Spot {
    Loose { offset: u64, extent: Extent },
    Dense(Shelf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub number: u64,
    pub hash: B256,
    seq: u64,
    at: Spot,
}

impl Place {
    fn loose(seq: u64, number: u64, slot: &Slot<BlockRow>) -> Option<Place> {
        let row = slot.row.as_ref()?;
        Some(Place { number, hash: row.hash, seq, at: Spot::Loose { offset: slot.offset, extent: row.extent } })
    }

    fn dense(segment: &Segment<BlockRow>, (row, shelf): (u32, Shelf)) -> Place {
        Place { number: segment.first.saturating_add(row as u64), hash: shelf.hash, seq: segment.seq, at: Spot::Dense(shelf) }
    }

    pub fn transactions(&self) -> usize {
        match &self.at {
            Spot::Loose { extent, .. } => extent.transactions as usize,
            Spot::Dense(shelf) => shelf.transactions as usize,
        }
    }

    pub fn bytes(&self, depth: Depth) -> usize {
        match &self.at {
            Spot::Loose { extent, .. } => extent.upto(depth),
            Spot::Dense(shelf) => shelf.size as usize,
        }
    }
}

pub struct Ledger {
    log: Arc<Log<BlockRow>>,
    dictionaries: Lock<Vec<(u64, Arc<Dictionary>)>>,
    checked: Lock<Option<Block>>,
}

impl Ledger {
    fn dictionary(&self, dense: &Dense<BlockRow>, file: &File) -> Result<Arc<Dictionary>, Error> {
        if let Some((_, known)) = self.dictionaries.hold().iter().find(|known| known.0 == dense.seed) {
            return Ok(Arc::clone(known));
        }
        let read = Arc::new(dense.index.dictionary(file, dense.seed)?);
        let mut held = self.dictionaries.hold();
        if held.len() >= DICTIONARIES {
            held.remove(0);
        }
        held.push((dense.seed, Arc::clone(&read)));
        Ok(read)
    }

    fn places(&self, segment: &Segment<BlockRow>, numbers: &[u64]) -> Result<Vec<Place>, Error> {
        if let Some(dense) = &segment.dense {
            let rows: Vec<u32> = numbers.iter().map(|number| number.saturating_sub(segment.first) as u32).collect();
            let shelves = dense::shelves(dense, &self.log.dense_file(segment.seq)?, rows.as_slice())?;
            return Ok(shelves.into_iter().map(|shelf| Place::dense(segment, shelf)).collect());
        }
        let mut places = Vec::with_capacity(numbers.len());
        for number in numbers {
            places.extend(self.log.slot(segment, *number)?.and_then(|slot| Place::loose(segment.seq, *number, &slot)));
        }
        Ok(places)
    }

    pub fn by_number(&self, number: u64) -> Result<Option<Place>, Error> {
        self.log.steady(|| {
            for segment in self.log.segments(number, number) {
                if let Some(place) = self.places(&segment, &[number])?.pop() {
                    return Ok(Some(place));
                }
            }
            Ok(None)
        })
    }

    pub fn is_stored(&self, number: u64) -> bool {
        self.log.is_stored(number)
    }

    pub fn sync(&self) -> Result<(), Error> {
        self.log.sync()
    }

    fn position(&self, segment: &Segment<BlockRow>, place: &Place, hash: &B256) -> Result<Option<usize>, Error> {
        let block = self.read_in(segment, place, Depth::Whole)?;
        let at = block.tx_hashes.iter().position(|found| found == hash);
        if at.is_some() {
            *self.checked.hold() = Some(block);
        }
        Ok(at)
    }

    fn rows_named(&self, segment: &Segment<BlockRow>, hash: &B256) -> Result<Vec<u64>, Error> {
        let tag = tag_of(hash);
        let Some(dense) = &segment.dense else {
            let keys = self.log.keys_between(segment, Key { tag, row: 0, place: 0 }, &Key { tag, row: u32::MAX, place: MARK })?;
            return Ok(keys.iter().filter(|key| key.place != MARK).map(|key| segment.first.saturating_add(key.row as u64)).collect());
        };
        if !dense.index.may_name(hash) {
            return Ok(Vec::new());
        }
        let rows = dense.index.names.rows(&self.log.dense_file(segment.seq)?, dense.seed, crate::table::print_of(tag.high))?;
        Ok(rows.into_iter().map(|row| segment.first.saturating_add(row as u64)).collect())
    }

    fn search(&self, segment: &Segment<BlockRow>, hash: &B256, ceiling: u64) -> Result<Option<(Place, Option<usize>)>, Error> {
        let mut numbers = self.rows_named(segment, hash)?;
        numbers.retain(|number| *number < segment.end && *number <= ceiling);
        for place in self.places(segment, numbers.as_slice())? {
            if place.hash == *hash {
                return Ok(Some((place, None)));
            }
            if let Some(at) = self.position(segment, &place, hash)? {
                return Ok(Some((place, Some(at))));
            }
        }
        Ok(None)
    }

    pub fn by_hash(&self, hash: &B256, ceiling: u64) -> Result<Option<(Place, Option<usize>)>, Error> {
        self.log.steady(|| {
            let mut trouble = None;
            for segment in self.log.segments(0, ceiling).iter().rev() {
                match self.search(segment, hash, ceiling) {
                    Ok(Some(found)) => return Ok(Some(found)),
                    Ok(None) => {}
                    Err(error) => trouble = Some(error),
                }
            }
            trouble.map_or(Ok(None), Err)
        })
    }

    fn present(&self, segment: &Segment<BlockRow>, from: u64, to: u64) -> Result<u64, Error> {
        let (low, high) = (from.max(segment.first), to.saturating_add(1).min(segment.end));
        match &segment.dense {
            Some(dense) => Ok(dense.index.present(low.saturating_sub(segment.first) as u32, high.saturating_sub(segment.first) as u32)),
            None => self.log.count(segment, low, high),
        }
    }

    pub fn survey(&self, from: u64, to: u64) -> Result<(u64, Vec<Place>), Error> {
        self.log.steady(|| {
            let mut kept: Vec<Place> = Vec::new();
            for segment in self.log.segments(from, to) {
                let numbers: Vec<u64> = (from.max(segment.first)..to.saturating_add(1).min(segment.end)).collect();
                kept.append(&mut self.places(&segment, numbers.as_slice())?);
            }
            Ok((kept.len() as u64, kept))
        })
    }

    pub fn survey_logs(&self, from: u64, to: u64, groups: &[Vec<u64>], work: &mut Work) -> Result<(u64, Vec<Place>), SearchError> {
        if from > to || groups.is_empty() || groups.len() > 5 || groups.iter().any(|group| group.is_empty()) {
            return Ok((0, Vec::new()));
        }
        let mut present = 0u64;
        let mut kept: Vec<Place> = Vec::new();
        for segment in self.log.segments(from, to) {
            let (count, mut places) = self.log.steady(|| {
                let segment = self.log.again(&segment)?;
                let numbers = candidates(&self.log, &segment, from, to, groups)?;
                Ok((self.present(&segment, from, to)?, self.places(&segment, numbers.as_slice())?))
            })?;
            present = present.saturating_add(count);
            work.spend(to.min(segment.end).saturating_sub(from.max(segment.first)).saturating_add(4096))?;
            for place in places.iter() {
                work.spend(place.bytes(Depth::Logs) as u64)?;
            }
            kept.append(&mut places);
        }
        Ok((present, kept))
    }

    fn read_in(&self, segment: &Segment<BlockRow>, place: &Place, depth: Depth) -> Result<Block, Error> {
        let block = match (&place.at, &segment.dense) {
            (Spot::Loose { offset, extent }, None) => {
                if extent.upto(depth) > MOST_SECTION {
                    return Err(Error::Damaged);
                }
                let mut raw = Vec::new();
                raw.resize(extent.upto(depth), 0u8);
                self.log.read(&mut None, place.seq, *offset, raw.as_mut_slice())?;
                decode(raw.as_slice(), self.log.chain(), depth).ok_or(Error::Damaged)?
            }
            (Spot::Dense(shelf), Some(dense)) => {
                let file = self.log.dense_file(segment.seq)?;
                shelf.read(&Shelves { file: &file, seed: dense.seed, dictionary: self.dictionary(dense, &file)?.as_ref() }, place.number, depth)?
            }
            (Spot::Loose { .. }, Some(_)) | (Spot::Dense(_), None) => return Err(Error::Gone),
        };
        if block.number == place.number && block.hash == place.hash { Ok(block) } else { Err(Error::Damaged) }
    }

    fn with<T, F: Fn(&Segment<BlockRow>, &Place) -> Result<T, Error>>(&self, place: &Place, look: F) -> Result<T, Error> {
        self.log.steady(|| {
            let some = self.log.segments(place.number, place.number);
            let segment = some.iter().find(|segment| segment.seq == place.seq).ok_or(Error::Gone)?;
            if segment.dense.is_some() == matches!(place.at, Spot::Dense(_)) {
                return look(segment, place);
            }
            let now = self.places(segment, &[place.number])?.pop().filter(|now| now.hash == place.hash).ok_or(Error::Gone)?;
            look(segment, &now)
        })
    }

    pub fn read(&self, place: &Place, depth: Depth) -> Result<Block, Error> {
        let checked = self.checked.hold().take_if(|block| block.hash == place.hash);
        match checked {
            Some(block) => Ok(block),
            None => self.with(place, |segment, place| self.read_in(segment, place, depth)),
        }
    }

    pub fn access_list(&self, place: &Place) -> Result<Option<Vec<u8>>, Error> {
        self.with(place, |segment, place| match (&place.at, &segment.dense) {
            (Spot::Loose { offset, extent }, None) => self.loose_list(place, *offset, extent),
            (Spot::Dense(shelf), Some(dense)) => {
                let file = self.log.dense_file(segment.seq)?;
                shelf.access_list(&Shelves { file: &file, seed: dense.seed, dictionary: self.dictionary(dense, &file)?.as_ref() })
            }
            (Spot::Loose { .. }, Some(_)) | (Spot::Dense(_), None) => Err(Error::Gone),
        })
    }

    fn loose_list(&self, place: &Place, offset: u64, extent: &Extent) -> Result<Option<Vec<u8>>, Error> {
        if extent.upto(Depth::Header) > MOST_SECTION {
            return Err(Error::Damaged);
        }
        let mut file = None;
        let mut head = Vec::new();
        head.resize(extent.upto(Depth::Header), 0u8);
        self.log.read(&mut file, place.seq, offset, head.as_mut_slice())?;
        let Some((at, len)) = list_of(head.as_slice(), self.log.chain()) else { return Err(Error::Damaged) };
        if len == 0 {
            return Ok(None);
        }
        let mut section = Vec::new();
        section.resize(len.saturating_add(SUM), 0u8);
        self.log.read(&mut file, place.seq, offset.saturating_add(at as u64), section.as_mut_slice())?;
        list_in(section.as_slice(), &place.hash, self.log.chain()).map(Some).ok_or(Error::Damaged)
    }

    pub fn oldest(&self) -> Option<u64> {
        self.log.oldest()
    }

    pub fn reach(&self) -> u64 {
        self.log.reach()
    }

    pub fn presser(&self) -> Presser {
        Presser::new(Arc::clone(&self.log))
    }

    pub fn unpressed(&self) -> usize {
        self.log.unpressed()
    }

    pub fn waiting(&self) -> usize {
        self.log.waiting()
    }

    pub fn size(&self) -> u64 {
        self.log.size()
    }
}

pub type Presser = seglog::Presser<BlockRow>;

pub struct Opened {
    pub ledger: Arc<Ledger>,
    pub writer: Writer,
    pub refused: Vec<(u64, Flaw)>,
    pub torn: Vec<u64>,
    pub scanned: Vec<u64>,
}

pub struct Writer {
    log: Arc<Log<BlockRow>>,
    disk: seglog::Writer<BlockRow>,
}

pub fn open(settings: Settings, present: &[u64]) -> Opened {
    let seglog::Opened { log, writer: disk, refused, torn, scanned } = seglog::open::<BlockRow>(settings, present);
    let ledger = Arc::new(Ledger { log: Arc::clone(&log), dictionaries: Lock::new(Vec::new()), checked: Lock::new(None) });
    Opened { ledger, writer: Writer { log, disk }, refused, torn, scanned }
}

impl Writer {
    pub fn set_budget(&mut self, budget: u64) {
        self.disk.set_budget(budget);
    }

    pub fn put(&mut self, draft: &Draft) -> bool {
        if !draft.fits() || draft.number >= 1 << 62 {
            self.log.cut(draft.number);
            return false;
        }
        let mut payload = Vec::new();
        let extent = append_block(&mut payload, self.log.chain(), draft);
        let keys = keys_of(draft.hash, draft.tx_hashes, draft.receipts);
        self.log.reserve(draft.number, payload.len(), keys.len() as u64);
        self.log.put(draft.number, payload.as_slice(), BlockRow { extent, hash: *draft.hash }, keys.as_slice());
        true
    }

    pub fn cut(&mut self, from: u64) {
        self.log.cut(from);
    }

    pub fn flush<G: Gate>(&mut self, gate: &G) -> Result<(), Error> {
        self.disk.flush(gate)
    }
}
