use groups::cuts::{Entry, cut, even};
use groups::range::{below, between, middle};
use groups::words::Leaf;
use std::collections::BTreeSet;
use std::ops::Range;

use crate::alloc::Allocator;
use crate::codec::{ENTRY_MAX, Home, PAGE_SIZE, compare, decode_account, encode_entry, inline_blob};
use crate::filter::{self, Mark};
use crate::hands::{Edit, Placed, edit, is_thin};
use crate::io::{CORRUPT_SEGMENT, Error, copy_bytes};
use crate::map::FILL_UNIT;
use crate::page::{self, Coded, KIND_ACCOUNT, KIND_SLOT, size_width};
use crate::pool::{Kind, Pool};
use crate::roster::{ACCOUNTS, FLOOR, Group, MOST_LEAVES, Node, Roster, end_of, wrapped_end};
use crate::store::{blob_entry, unpack};
use crate::view::{head, kind_of};

const REACH: usize = 4;
const ROOMY: usize = page::CAPACITY * 97 / 100;
const FULL: u32 = page::CAPACITY as u32;
pub const PACKED: usize = page::CAPACITY * 95 / 100;
const MERGED: u32 = FULL * 90 / 100;
const KEY: usize = 32;
const MOST_SKIPPED: u32 = 5;

const DAMAGED: Error = Error::Corrupt(CORRUPT_SEGMENT);

#[derive(Clone, Copy)]
struct Item {
    key: [u8; 32],
    from: usize,
    len: usize,
}

#[derive(Default)]
pub struct Batch {
    items: Vec<Item>,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Part<'b> {
    items: &'b [Item],
    bytes: &'b [u8],
}

pub struct Site {
    pub storage: u32,
    pub leaf: Leaf,
    pub upper: Option<u64>,
    pub lsn: u64,
}

impl Batch {
    fn keep(&mut self, kind: u8, size: usize, stored: &[u8]) -> Range<usize> {
        let from = self.bytes.len();
        self.bytes.extend((size as u16).to_le_bytes().into_iter().take(size_width(kind)));
        self.bytes.extend_from_slice(stored);
        from..self.bytes.len()
    }

    fn take(&mut self, kind: u8, key: &[u8; 32], (size, stored): (usize, &[u8])) {
        let piece = self.keep(kind, size, stored);
        self.items.push(Item { key: *key, from: piece.start, len: piece.len() });
    }

    pub fn push(&mut self, kind: u8, key: &[u8; 32], value: &[u8]) -> Option<()> {
        let coded = Coded::of(kind, value)?;
        self.take(kind, key, (coded.size(), coded.stored()));
        Some(())
    }

    fn of(merged: &[u8]) -> Result<Batch, Error> {
        let (mut batch, mut at) = (Batch::default(), 0usize);
        while at < merged.len() {
            let (key, value, next) = blob_entry(merged, at).ok_or(DAMAGED)?;
            batch.push(KIND_SLOT, key.first_chunk().ok_or(DAMAGED)?, value).ok_or(DAMAGED)?;
            at = next;
        }
        Ok(batch)
    }

    pub fn whole(&self) -> Part<'_> {
        Part { items: self.items.as_slice(), bytes: self.bytes.as_slice() }
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.bytes.clear();
    }

    pub fn drop_first(&mut self, count: usize) -> Result<(), Error> {
        let gone = match self.items.get(count) {
            Some(item) => item.from,
            None if count == self.items.len() => self.bytes.len(),
            None => return Err(DAMAGED),
        };
        self.items.drain(..count);
        self.bytes.drain(..gone);
        self.items.iter_mut().for_each(|item| item.from -= gone);
        Ok(())
    }
}

impl<'b> Part<'b> {
    pub fn of(self, range: Range<usize>) -> Result<Part<'b>, Error> {
        Ok(Part { items: self.items.get(range).ok_or(DAMAGED)?, ..self })
    }

    pub fn split(self, border: u64) -> Option<(Part<'b>, Part<'b>)> {
        let (under, over) = self.items.split_at_checked(self.items.partition_point(|item| head(&item.key) < border))?;
        Some((Part { items: under, ..self }, Part { items: over, ..self }))
    }

    fn value(&self, kind: u8, item: &Item) -> Result<(&'b [u8], &'b [u8]), Error> {
        self.bytes.get(item.from..item.from + item.len).and_then(|piece| piece.split_at_checked(size_width(kind))).ok_or(DAMAGED)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn weight(&self) -> usize {
        match (self.items.first(), self.items.last()) {
            (Some(first), Some(last)) => last.from + last.len - first.from + self.items.len() * KEY,
            _ => 0,
        }
    }

    fn page(&self, limit: usize, from: usize, start: u64, end: Option<u64>) -> Option<(usize, u64, usize)> {
        let (mut bytes, mut page) = (0usize, None);
        for (at, item) in self.items.iter().enumerate().skip(from) {
            bytes += KEY + item.len;
            let upper = match self.items.get(at + 1) {
                Some(next) if head(&next.key) == head(&item.key) => continue,
                Some(next) => Some(between(head(&item.key), head(&next.key))),
                None => end,
            };
            let weight = bytes - shared_bytes(start, upper) * (at + 1 - from);
            if weight > limit {
                break;
            }
            page = Some((at + 1, wrapped_end(upper), weight));
        }
        page
    }

    fn cut(&self, limit: usize, start: u64, end: Option<u64>) -> Option<(Vec<usize>, usize)> {
        let (mut ends, mut from, mut start, mut total) = (Vec::new(), 0usize, start, 0usize);
        while from < self.items.len() {
            let (to, next, weight) = self.page(limit, from, start, end)?;
            (from, start, total) = (to, next, total + weight);
            ends.push(to);
        }
        Some((if ends.is_empty() { vec![0] } else { ends }, total))
    }

    pub fn packed(&self, start: u64, end: Option<u64>) -> Option<Vec<usize>> {
        let (loose, total) = self.cut(PACKED, start, end)?;
        let wanted = (total + PACKED / 2) / PACKED;
        let closer = (PACKED..=ROOMY).step_by(page::CAPACITY / 100).skip(1).filter_map(|limit| self.cut(limit, start, end)).map(|(ends, _)| ends);
        Some(closer.take_while(|_| wanted < loose.len()).find(|ends| ends.len() <= wanted).unwrap_or(loose))
    }

    pub fn borders(&self, start: u64, ends: &[usize]) -> Result<Vec<u64>, Error> {
        let head_at = |at: usize| self.items.get(at).map(|item| head(&item.key)).ok_or(DAMAGED);
        let border = |from: &usize| match from.checked_sub(1) {
            Some(last) => Ok(between(head_at(last)?, head_at(*from)?)),
            None => Ok(start),
        };
        [0].iter().chain(ends).take(ends.len()).map(border).collect()
    }

    pub fn fill(self, bytes: &mut [u8], site: &Site) -> Result<(), Error> {
        let skipped = shared_bytes(site.leaf.border, site.upper);
        let kind = kind_of(site.storage);
        page::init(bytes, kind, skipped, site.leaf.page as u64);
        page::set_lsn(bytes, site.lsn);
        let [mut keys, mut sizes, mut values] = [(); 3].map(|()| Vec::with_capacity(page::CAPACITY));
        for item in self.items {
            keys.extend_from_slice(item.key.get(skipped..).ok_or(DAMAGED)?);
            sizes.extend_from_slice(self.value(kind, item)?.0);
        }
        for item in self.items.iter().rev() {
            values.extend_from_slice(self.value(kind, item)?.1);
        }
        page::lay(bytes, self.items.len(), keys.as_slice(), sizes.as_slice(), values.as_slice()).then_some(()).ok_or(DAMAGED)
    }

    pub fn sift(self, bytes: &mut [u8], depth: u32, page: u32, lsn: u64) {
        filter::blank(bytes, page as u64);
        self.items.iter().for_each(|item| Mark::of(depth, &item.key).put(bytes));
        filter::done(bytes, lsn);
    }

    fn weigh(&self, skipped: usize) -> Vec<Entry> {
        self.items.iter().map(|item| Entry { head: head(&item.key), bytes: (KEY - skipped + item.len) as u32 }).collect()
    }
}

pub(crate) struct Shaper<'s> {
    pub pool: &'s mut Pool,
    pub alloc: &'s mut Allocator,
    pub roster: &'s mut Roster,
    pub vacant: &'s mut Vec<u32>,
    pub owed: &'s mut BTreeSet<(u32, u64)>,
    pub most: usize,
    pub filtered: usize,
    pub lsn: u64,
    pub evicted: &'s mut u64,
}

enum Plan {
    Even(Range<usize>),
    Spread(Range<usize>),
    Halve,
}

struct Spot {
    storage: u32,
    depth: u32,
    filter: u32,
    leaves: Vec<Leaf>,
    at: usize,
}

impl Spot {
    fn leaf(&self, at: usize) -> Result<&Leaf, Error> {
        self.leaves.get(at).ok_or(DAMAGED)
    }

    fn run(&self, run: &Range<usize>) -> Result<&[Leaf], Error> {
        self.leaves.get(run.clone()).ok_or(DAMAGED)
    }

    fn upper(&self, past: usize) -> Result<Option<u64>, Error> {
        match self.leaves.get(past) {
            Some(next) => Ok(Some(next.border)),
            None if past == self.leaves.len() => Ok(end_of(self.leaf(0)?.border, self.depth)),
            None => Err(DAMAGED),
        }
    }

    fn across(&self) -> Result<(u64, usize), Error> {
        let border = middle(self.leaf(0)?.border, self.depth).ok_or(Error::Full)?;
        let at = below(self.leaves.as_slice(), border).checked_sub(1).ok_or(DAMAGED)?;
        Ok((border, at))
    }

    fn shared(&self, run: &Range<usize>) -> Result<usize, Error> {
        Ok(shared_bytes(self.leaf(run.start)?.border, self.upper(run.end)?))
    }
}

fn shared_bytes(lower: u64, upper: Option<u64>) -> usize {
    let last = wrapped_end(upper).wrapping_sub(1);
    ((lower ^ last).leading_zeros() / 8).min(MOST_SKIPPED) as usize
}

fn need_of(storage: u32, value: &[u8]) -> Result<usize, Error> {
    let kind = kind_of(storage);
    let coded = Coded::of(kind, value).ok_or(DAMAGED)?;
    Ok(KEY + size_width(kind) + coded.stored().len())
}

pub(crate) fn used(pool: &Pool, page: u64) -> usize {
    match pool.standing(page) {
        Some(frame) => page::used_bytes(pool.page(frame)).next_multiple_of(FILL_UNIT),
        None => pool.shared().live.fill(page),
    }
}

impl Shaper<'_> {
    fn used(&self, leaf: &Leaf) -> usize {
        used(self.pool, leaf.page as u64)
    }

    fn spot(&self, storage: u32, head: u64) -> Result<Spot, Error> {
        let group = self.roster.group(storage, head).ok_or(DAMAGED)?;
        let leaves = group.leaves();
        let at = leaves.iter().rposition(|leaf| leaf.border <= head).ok_or(DAMAGED)?;
        Ok(Spot { storage, depth: group.depth(), filter: group.filter(), leaves, at })
    }

    fn plan(&self, spot: &Spot, need: usize) -> Result<Plan, Error> {
        let (at, count) = (spot.at, spot.leaves.len());
        for reach in 1..=REACH {
            for other in [at.checked_sub(reach), Some(at + reach).filter(|other| *other < count)].into_iter().flatten() {
                let run = at.min(other)..at.max(other) + 1;
                if self.used(spot.leaf(other)?) < ROOMY && spot.run(&run)?.iter().map(|leaf| self.used(leaf)).sum::<usize>() + need <= run.len() * page::CAPACITY {
                    return Ok(Plan::Even(run));
                }
            }
        }
        if count >= self.most {
            return Ok(Plan::Halve);
        }
        let first = at.saturating_sub(REACH / 2).min(count.saturating_sub(REACH + 1));
        Ok(Plan::Spread(first..(first + REACH + 1).min(count)))
    }

    fn partner(&self, spot: &Spot) -> Result<Option<Range<usize>>, Error> {
        let used = self.used(spot.leaf(spot.at)?);
        let sides = [spot.at.checked_sub(1), Some(spot.at + 1)].into_iter().flatten().filter_map(|at| Some((at, self.used(spot.leaves.get(at)?))));
        let emptier = sides.min_by_key(|(_, used)| *used).filter(|(_, more)| is_thin(used) && used + more <= MERGED as usize);
        Ok(emptier.map(|(other, _)| spot.at.min(other)..spot.at.max(other) + 1))
    }

    pub fn wanted(&self, edit: &Edit<'_>) -> Result<Vec<u64>, Error> {
        let spot = self.spot(edit.storage, head(edit.key))?;
        let plan = edit.value.map(|value| self.plan(&spot, need_of(edit.storage, value)?)).transpose()?;
        let run = match plan {
            Some(Plan::Even(run) | Plan::Spread(run)) => run,
            Some(Plan::Halve) => {
                let (_, at) = spot.across()?;
                at..at + 1
            }
            None => match self.partner(&spot)? {
                Some(run) => run,
                None => return Ok(Vec::new()),
            },
        };
        let filter = Some(spot.filter as u64).filter(|page| *page != 0 && edit.value.is_some());
        Ok(spot.run(&run)?.iter().map(|leaf| leaf.page as u64).chain(filter).filter(|page| self.pool.standing(*page).is_none()).collect())
    }

    fn gather(&mut self, spot: &Spot, run: Range<usize>, edits: &[Edit<'_>]) -> Result<Batch, Error> {
        let (mut batch, kind) = (Batch::default(), kind_of(spot.storage));
        let mut edits = edits.iter().filter_map(|edit| Some((edit.key, edit.value?))).peekable();
        for leaf in spot.run(&run)? {
            let frame = self.pool.fetch(leaf.page as u64)?;
            let bytes = self.pool.page(frame);
            if page::kind(bytes) != kind {
                return Err(DAMAGED);
            }
            let mut end = PAGE_SIZE;
            for index in 0..page::count(bytes) {
                let start = end.checked_sub(page::length_at(bytes, index)).ok_or(DAMAGED)?;
                let stored = bytes.get(start..end).ok_or(DAMAGED)?;
                end = start;
                let key = page::whole_key(bytes, index, leaf.border).ok_or(DAMAGED)?;
                while let Some((key, value)) = edits.next_if(|(before, _)| compare(before.as_slice(), key.as_slice()) < 0) {
                    batch.push(kind, key, value).ok_or(DAMAGED)?;
                }
                match edits.next_if(|(same, _)| **same == key) {
                    Some((_, value)) => batch.push(kind, &key, value).ok_or(DAMAGED)?,
                    None => batch.take(kind, &key, (page::size_at(bytes, index), stored)),
                }
            }
        }
        edits.try_for_each(|(key, value)| batch.push(kind, key, value)).ok_or(DAMAGED)?;
        Ok(batch)
    }

    fn write(&mut self, storage: u32, leaf: Leaf, upper: Option<u64>, part: Part<'_>) -> Result<(), Error> {
        let frame = self.pool.create(leaf.page as u64, Kind::Data)?;
        part.fill(self.pool.raw_mut(frame), &Site { storage, leaf, upper, lsn: self.lsn })
    }

    fn take(&mut self, border: u64) -> Result<Leaf, Error> {
        Ok(Leaf { border, page: self.alloc.take().ok_or(Error::Full)? })
    }

    fn drop_page(&mut self, page: u32) -> Result<(), Error> {
        self.pool.discard(page as u64)?;
        self.alloc.give(page).ok_or(DAMAGED)
    }

    fn lay(&mut self, spot: &mut Spot, run: Range<usize>, part: Part<'_>, ends: &[usize]) -> Result<(), Error> {
        let upper = spot.upper(run.end)?;
        let borders = part.borders(spot.leaf(run.start)?.border, ends)?.into_iter();
        let mut old = spot.run(&run)?.to_vec().into_iter();
        let laid = borders.map(|border| old.next().map_or_else(|| self.take(border), |leaf| Ok(Leaf { border, ..leaf }))).collect::<Result<Vec<Leaf>, Error>>()?;
        let mut from = 0usize;
        for (at, (leaf, end)) in laid.iter().zip(ends).enumerate() {
            let upper = laid.get(at + 1).map_or(upper, |next| Some(next.border));
            self.write(spot.storage, *leaf, upper, part.of(from..*end)?)?;
            from = *end;
        }
        for leaf in old {
            self.drop_page(leaf.page)?;
        }
        spot.leaves.splice(run, laid);
        Ok(())
    }

    fn note(&mut self, spot: &Spot) -> Result<(), Error> {
        if spot.filter == 0 && spot.storage != ACCOUNTS && spot.leaves.len() >= self.filtered {
            self.owed.insert((spot.storage, spot.leaf(0)?.border));
        }
        let group = Group::new(spot.depth, spot.filter, spot.leaves.as_slice()).ok_or(DAMAGED)?;
        self.roster.put(spot.storage, &group).ok_or(DAMAGED)
    }

    fn filter_frame(&mut self, page: u32) -> Result<usize, Error> {
        let frame = self.pool.fetch(page as u64)?;
        filter::whole(self.pool.page(frame)).ok_or(DAMAGED)?;
        Ok(frame)
    }

    fn admit(&mut self, spot: &Spot, edits: &[Edit<'_>]) -> Result<(), Error> {
        if spot.filter == 0 {
            return Ok(());
        }
        let frame = self.filter_frame(spot.filter)?;
        for mark in edits.iter().filter(|edit| edit.value.is_some()).map(|edit| Mark::of(spot.depth, edit.key)) {
            if !mark.is_in(self.pool.page(frame)) {
                let bytes = self.pool.page_mut(frame);
                mark.put(bytes);
                page::set_lsn(bytes, self.lsn);
            }
        }
        Ok(())
    }

    fn halve_filter(&mut self, low: &mut Spot, high: &mut Spot) -> Result<(), Error> {
        let old = std::mem::take(&mut low.filter);
        if old == 0 {
            return Ok(());
        }
        let frame = self.filter_frame(old)?;
        let (whole, mut number) = (self.pool.page(frame).to_vec(), Some(old));
        for (side, spot) in [low, high].into_iter().enumerate().filter(|(_, spot)| spot.leaves.len() >= self.filtered) {
            spot.filter = number.take().or_else(|| self.alloc.take()).ok_or(Error::Full)?;
            let frame = self.pool.create(spot.filter as u64, Kind::Filter)?;
            let bytes = self.pool.raw_mut(frame);
            filter::half(bytes, whole.as_slice(), side, spot.filter as u64);
            page::set_lsn(bytes, self.lsn);
        }
        if let Some(page) = number {
            self.drop_page(page)?;
        }
        Ok(())
    }

    fn sift(&mut self, depth: u32, part: Part<'_>) -> Result<u32, Error> {
        let page = self.alloc.take().ok_or(Error::Full)?;
        let frame = self.pool.create(page as u64, Kind::Filter)?;
        part.sift(self.pool.raw_mut(frame), depth, page, self.lsn);
        Ok(page)
    }

    pub fn build_filter(&mut self, storage: u32, group: &Group) -> Result<(), Error> {
        let (leaves, depth) = (group.leaves(), group.depth());
        let mut built = vec![0u8; PAGE_SIZE];
        filter::blank(built.as_mut_slice(), 0);
        for leaf in leaves.iter() {
            let data = self.pool.page(self.pool.standing(leaf.page as u64).ok_or(DAMAGED)?);
            if page::kind(data) != KIND_SLOT {
                return Err(DAMAGED);
            }
            filter::take_in(built.as_mut_slice(), depth, data, leaf.border);
        }
        let page = match group.filter() {
            0 => self.alloc.take().ok_or(Error::Full)?,
            page => page,
        };
        page::set_id(built.as_mut_slice(), page as u64);
        filter::done(built.as_mut_slice(), self.lsn);
        let frame = self.pool.create(page as u64, Kind::Filter)?;
        copy_bytes(self.pool.raw_mut(frame), built.as_slice()).ok_or(DAMAGED)?;
        self.pool.stats.filter_builds += 1;
        self.roster.put(storage, &Group::new(depth, page, leaves.as_slice()).ok_or(DAMAGED)?).ok_or(DAMAGED)
    }

    fn halve(&mut self, mut low: Spot) -> Result<(), Error> {
        let (border, last) = low.across()?;
        let upper = low.upper(last + 1)?;
        let leaves = low.leaves.iter().skip(last + 1).copied().collect();
        low.leaves.truncate(last + 1);
        let depth = low.depth + 1;
        let mut high = Spot { storage: low.storage, depth, filter: 0, leaves, at: 0 };
        if high.leaves.first().is_none_or(|leaf| leaf.border != border) {
            let batch = self.gather(&low, last..last + 1, &[])?;
            let (under, over) = batch.whole().split(border).ok_or(DAMAGED)?;
            let leaf = self.take(border)?;
            self.write(low.storage, leaf, upper, over)?;
            high.leaves.push(leaf);
            high.leaves.rotate_right(1);
            low.depth = depth;
            if !over.items.is_empty() {
                self.lay(&mut low, last..last + 1, under, &[under.items.len()])?;
            }
        }
        low.depth = depth;
        self.halve_filter(&mut low, &mut high)?;
        self.note(&low)?;
        self.note(&high)
    }

    fn cut(&mut self, storage: u32, batch: &mut Batch, skipped: usize) -> Result<Vec<usize>, Error> {
        loop {
            if let Some(ends) = cut(batch.whole().weigh(skipped).as_slice(), FULL) {
                return Ok(ends);
            }
            let same = |pair: &[Item]| matches!(pair, [one, next] if head(&one.key) == head(&next.key));
            let twins = batch.items.windows(2).enumerate().filter(|(_, pair)| same(pair)).flat_map(|(at, _)| [at, at + 1]);
            let largest = twins.filter(|_| storage == ACCOUNTS).max_by_key(|at| batch.items.get(*at).map(|item| item.len));
            self.evict(batch, largest.ok_or(Error::Full)?)?;
        }
    }

    fn evict(&mut self, batch: &mut Batch, at: usize) -> Result<(), Error> {
        let item = *batch.items.get(at).ok_or(DAMAGED)?;
        let (_, entry) = batch.whole().value(KIND_ACCOUNT, &item)?;
        let (value, _) = decode_account(entry).ok_or(DAMAGED)?;
        let mut merged = Vec::new();
        unpack(inline_blob(entry).ok_or(Error::Full)?, &mut merged).ok_or(DAMAGED)?;
        let home = Home::Stored(self.build(merged.as_slice())?);
        let mut entry = [0u8; ENTRY_MAX];
        let len = encode_entry(&value, home, &[], &mut entry).ok_or(DAMAGED)?;
        let piece = batch.keep(KIND_ACCOUNT, len, entry.get(..len).ok_or(DAMAGED)?);
        *batch.items.get_mut(at).ok_or(DAMAGED)? = Item { from: piece.start, len: piece.len(), ..item };
        *self.evicted += 1;
        Ok(())
    }

    fn make_room(&mut self, edits: &[Edit<'_>]) -> Result<usize, Error> {
        let first = edits.first().ok_or(DAMAGED)?;
        let mut spot = self.spot(first.storage, head(first.key))?;
        let upper = spot.upper(spot.at + 1)?;
        let (mut need, mut taken) = (0usize, 0usize);
        for edit in edits.iter().take_while(|edit| edit.storage == first.storage && upper.is_none_or(|upper| head(edit.key) < upper)) {
            let Some(value) = edit.value else { break };
            let more = need_of(edit.storage, value)?;
            if taken > 0 && need + more > page::CAPACITY {
                break;
            }
            (need, taken) = (need + more, taken + 1);
        }
        let edits = edits.get(..taken).filter(|edits| !edits.is_empty()).ok_or(DAMAGED)?;
        let (run, least) = match self.plan(&spot, need)? {
            Plan::Halve => return self.halve(spot).map(|()| 0),
            Plan::Even(run) => (run.clone(), run.len()),
            Plan::Spread(run) => (run.clone(), run.len() + 1),
        };
        let mut batch = self.gather(&spot, run.clone(), edits)?;
        let skipped = spot.shared(&run)?;
        let fewest = self.cut(spot.storage, &mut batch, skipped)?;
        let parts = least.max(fewest.len());
        if spot.leaves.len() + parts - run.len() > self.most {
            return self.halve(spot).map(|()| 0);
        }
        let ends = even(batch.whole().weigh(skipped).as_slice(), parts, FULL).unwrap_or(fewest);
        let stats = &mut self.pool.stats;
        *if parts > run.len() { &mut stats.page_splits } else { &mut stats.page_evens } += 1;
        self.admit(&spot, edits)?;
        self.lay(&mut spot, run, batch.whole(), ends.as_slice())?;
        self.note(&spot)?;
        Ok(taken)
    }

    pub fn fit(&mut self, mut edits: &[Edit<'_>]) -> Result<(), Error> {
        while let Some((first, rest)) = edits.split_first() {
            edits = match edit(self.pool.sole(), self.roster, first, self.lsn)? {
                Placed::Away(away) => {
                    if let Some(filter) = away.filter {
                        self.pool.prefetch(filter)?;
                    }
                    self.pool.fetch(away.page)?;
                    edits
                }
                Placed::Done(frame, filter) => {
                    [Some(frame), filter].into_iter().flatten().for_each(|frame| self.pool.mark_dirty(frame));
                    rest
                }
                Placed::Thin(frame) => {
                    self.pool.mark_dirty(frame);
                    self.join(first)?;
                    rest
                }
                Placed::Absent => rest,
                Placed::Crowded => {
                    let done = self.make_room(edits)?;
                    edits.get(done..).ok_or(DAMAGED)?
                }
            };
        }
        Ok(())
    }

    pub fn join(&mut self, edit: &Edit<'_>) -> Result<(), Error> {
        let mut spot = self.spot(edit.storage, head(edit.key))?;
        let Some(run) = self.partner(&spot)? else { return Ok(()) };
        let batch = self.gather(&spot, run.clone(), &[])?;
        if batch.whole().weigh(spot.shared(&run)?).iter().map(|entry| entry.bytes).sum::<u32>() > MERGED {
            return Ok(());
        }
        self.pool.stats.page_joins += 1;
        self.lay(&mut spot, run, batch.whole(), &[batch.items.len()])?;
        self.note(&spot)
    }

    pub fn start(&mut self, storage: u32) -> Result<(), Error> {
        let leaf = self.take(0)?;
        self.write(storage, leaf, None, Batch::default().whole())?;
        self.note(&Spot { storage, depth: 0, filter: 0, leaves: vec![leaf], at: 0 })
    }

    pub fn build(&mut self, merged: &[u8]) -> Result<u32, Error> {
        let batch = Batch::of(merged)?;
        if self.vacant.is_empty() {
            let numbers = self.roster.numbers();
            self.vacant.extend((numbers..numbers.checked_add(FLOOR as u32).ok_or(Error::Full)?).rev());
        }
        let storage = self.vacant.pop().ok_or(Error::Full)?;
        let mut groups = Vec::new();
        self.divide(Spot { storage, depth: 0, filter: 0, leaves: Vec::new(), at: 0 }, 0, batch.whole(), &mut groups)?;
        self.roster.install(storage, groups.as_slice()).ok_or(DAMAGED)?;
        Ok(storage)
    }

    fn divide(&mut self, mut spot: Spot, start: u64, part: Part<'_>, groups: &mut Vec<Group>) -> Result<(), Error> {
        let ends = part.packed(start, end_of(start, spot.depth)).ok_or(Error::Full)?;
        if ends.len() > self.most * 3 / 4 {
            let border = middle(start, spot.depth).ok_or(Error::Full)?;
            let (under, over) = part.split(border).ok_or(DAMAGED)?;
            spot.depth += 1;
            self.divide(Spot { leaves: Vec::new(), ..spot }, start, under, groups)?;
            return self.divide(spot, border, over, groups);
        }
        spot.leaves.push(self.take(start)?);
        self.lay(&mut spot, 0..1, part, ends.as_slice())?;
        if spot.leaves.len() >= self.filtered {
            spot.filter = self.sift(spot.depth, part)?;
        }
        groups.push(Group::new(spot.depth, spot.filter, spot.leaves.as_slice()).ok_or(DAMAGED)?);
        Ok(())
    }

    pub fn retire(&mut self, retired: &mut Vec<(Node, u64)>, mut most: usize) -> Result<(), Error> {
        while most > 0 {
            let Some((node, from)) = retired.last_mut() else { return Ok(()) };
            let group = node.group(*from).ok_or(DAMAGED)?.clone();
            match group.end() {
                Some(end) => *from = end,
                None => drop(retired.pop()),
            }
            for page in group.pages() {
                self.drop_page(page)?;
                most = most.saturating_sub(1);
            }
        }
        Ok(())
    }
}

const _: () = assert!(MOST_LEAVES >= REACH);
