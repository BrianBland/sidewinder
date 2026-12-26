use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use beacon::schema::TypeId;
use beaconchain::{Chain, Root};
use beaconjson::plan::NONE;
use beaconjson::text::{decimal, hex_into, put_quoted_decimal};
use beaconjson::Shape;
use beaconstate::place::{self, Place};
use beaconstate::BeaconState;
use gossiprules::epochs::NO_VALIDATOR;

use crate::beacon_chain::Disk;
use crate::beacon_door::{wants_bytes, Ask, Body, Reply, BYTES};
use crate::beacon_routes::{begin, flag, hex, key, number, pairs, refusal, root_of, shown, versioned, whole, Api};
use crate::beacon_view::{Hub, Job, Picture, Shapes, Step};

const PATIENCE: Duration = Duration::from_secs(10);
const SLICE: usize = 256 << 10;
const RECORD: usize = 121;
const FILE_HEAD: u64 = 80;
const FILE_MARK: u64 = 0x3130_6574_6174_7362;
const FAR: u64 = u64::MAX;
const MOST_WHOLE: usize = 4_096;
const PER_PIECE: usize = 2_048;
const PIECE: usize = 1 << 20;
const STATUSES: [&str; 9] = ["pending_initialized", "pending_queued", "active_ongoing", "active_exiting", "active_slashed", "exited_unslashed", "exited_slashed", "withdrawal_possible", "withdrawal_done"];

pub enum Want {
    Field(usize),
    Part(usize, usize, usize),
    Rows(usize),
}

#[derive(Default)]
pub struct Got {
    pub root: Root,
    pub slot: u64,
    pub parts: Vec<Vec<u8>>,
    pub rows: Vec<u32>,
    pub count: usize,
}

pub enum Lost {
    Late,
    Moved,
}

struct Wait {
    held: Mutex<Option<Result<Got, Lost>>>,
    ready: Condvar,
    left: AtomicBool,
}

struct Fetch {
    wants: Vec<Want>,
    indices: Vec<u32>,
    keys: Vec<[u8; 48]>,
    expect: Option<Root>,
    exact: bool,
    per_epoch: u64,
    deadline: Instant,
    wait: Arc<Wait>,
    stamp: Option<(Root, u64, u64)>,
    layout: Vec<Place>,
    keyed: usize,
    sorted: bool,
    part: usize,
    at: usize,
    got: Got,
}

pub struct Kept {
    file: File,
    pub slot: u64,
    pub root: Root,
    length: u64,
}

pub enum Source {
    Live(Option<Root>),
    Kept(Kept),
}

pub struct StateAt {
    pub source: Source,
    pub slot: u64,
}

fn record(state: &BeaconState, index: usize, out: &mut Vec<u8>) {
    let held = state.validator(index);
    out.extend_from_slice(&held.pubkey);
    out.extend_from_slice(&held.credentials);
    out.extend_from_slice(&held.effective_balance.to_le_bytes());
    out.push(held.slashed as u8);
    for epoch in held.epochs {
        out.extend_from_slice(&epoch.to_le_bytes());
    }
}

fn length(state: &BeaconState, place: Place) -> usize {
    match place {
        Place::Scalar(_) => 8,
        Place::Blob(id) => state.blob(id).len(),
        Place::Numbers(id) => state.numbers(id).len() * 8,
        Place::Flags(id) => state.flags(id).len(),
        Place::Roots(id) => state.roots(id).len() * 32,
        Place::Records(id) => state.record_bytes(id).len(),
        Place::Validators => state.validator_count() * RECORD,
    }
}

fn span(state: &BeaconState, place: Option<Place>, from: usize, wanted: usize, at: &mut usize, out: &mut Vec<u8>) -> bool {
    let Some(place) = place else { return true };
    let total = length(state, place);
    let start = from.min(total);
    let end = start + wanted.min(total - start);
    let here = start + *at;
    let mut take = end.saturating_sub(here).min(SLICE);
    match place {
        Place::Scalar(id) => out.extend_from_slice(&state.scalar(id).to_le_bytes()[here..here + take]),
        Place::Blob(id) => out.extend_from_slice(&state.blob(id)[here..here + take]),
        Place::Flags(id) => out.extend_from_slice(&state.flags(id)[here..here + take]),
        Place::Roots(id) => out.extend_from_slice(&state.roots(id).as_flattened()[here..here + take]),
        Place::Records(id) => out.extend_from_slice(&state.record_bytes(id)[here..here + take]),
        Place::Numbers(id) => {
            take -= take % 8;
            for value in &state.numbers(id)[here / 8..(here + take) / 8] {
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        Place::Validators => {
            take -= take % RECORD;
            for index in here / RECORD..(here + take) / RECORD {
                record(state, index, out);
            }
        }
    }
    *at += take;
    take == 0 || here + take >= end
}

fn row(state: &BeaconState, place: Place, index: usize, out: &mut Vec<u8>) {
    match place {
        Place::Validators if index < state.validator_count() => record(state, index, out),
        Place::Numbers(id) => out.extend_from_slice(&state.numbers(id).get(index).copied().unwrap_or(0).to_le_bytes()),
        Place::Flags(id) => out.push(state.flags(id).get(index).copied().unwrap_or(0)),
        _ => {}
    }
}

fn copy(state: &BeaconState, layout: &[Place], want: &Want, rows: &[u32], at: &mut usize, out: &mut Vec<u8>) -> bool {
    match *want {
        Want::Field(field) => span(state, layout.get(field).copied(), 0, usize::MAX, at, out),
        Want::Part(field, from, wanted) => span(state, layout.get(field).copied(), from, wanted, at, out),
        Want::Rows(field) => {
            let Some(place) = layout.get(field).copied() else { return true };
            let end = rows.len().min(*at + SLICE / 128);
            for index in &rows[*at..end] {
                row(state, place, *index as usize, out);
            }
            *at = end;
            end == rows.len()
        }
    }
}

impl Fetch {
    fn end(&mut self, outcome: Result<Got, Lost>) -> Step {
        if let Ok(mut held) = self.wait.held.lock() {
            *held = Some(outcome);
        }
        self.wait.ready.notify_all();
        Step::Done
    }
}

impl Job for Fetch {
    fn step(&mut self, chain: &mut Chain<Disk>, until: Instant) -> Step {
        if self.wait.left.load(Ordering::Acquire) {
            return Step::Done;
        }
        if Instant::now() >= self.deadline {
            return self.end(Err(Lost::Late));
        }
        let head = chain.facts().head;
        let Some(head_slot) = chain.facts().find(&head).map(|record| record.slot) else { return Step::Blocked };
        if self.expect.is_some_and(|root| root != head) {
            return self.end(Err(Lost::Moved));
        }
        let (root, slot, generation) = (chain.walker().root(), chain.walker().slot(), chain.walker().state().generation());
        if root != head || slot < head_slot || slot / self.per_epoch != head_slot / self.per_epoch || (self.exact && slot != head_slot) {
            return Step::Blocked;
        }
        if self.stamp != Some((root, slot, generation)) {
            let state = chain.walker().state();
            self.layout = place::layout(state.fork());
            self.got = Got { root, slot: head_slot, parts: self.wants.iter().map(|_| Vec::new()).collect(), rows: self.indices.clone(), count: state.validator_count() };
            (self.keyed, self.sorted, self.part, self.at) = (0, false, 0, 0);
            self.stamp = Some((root, slot, generation));
        }
        while self.keyed < self.keys.len() {
            if let Some(index) = chain.find_validator(&self.keys[self.keyed]) {
                self.got.rows.push(index as u32);
            }
            self.keyed += 1;
            if self.keyed % 64 == 0 && Instant::now() >= until {
                return Step::More;
            }
        }
        if !self.sorted {
            let count = self.got.count;
            self.got.rows.sort_unstable();
            self.got.rows.dedup();
            self.got.rows.retain(|index| (*index as usize) < count);
            self.sorted = true;
        }
        while self.part < self.wants.len() {
            let state = chain.walker().state();
            if copy(state, &self.layout, &self.wants[self.part], &self.got.rows, &mut self.at, &mut self.got.parts[self.part]) {
                self.part += 1;
                self.at = 0;
            }
            if self.part < self.wants.len() && Instant::now() >= until {
                return Step::More;
            }
        }
        let got = std::mem::take(&mut self.got);
        self.end(Ok(got))
    }
}

fn fields(shapes: &Shapes) -> &[beaconjson::plan::Field] {
    match shapes.plan.shape(shapes.forms.state) {
        Shape::Record { fields, .. } => fields,
        _ => &[],
    }
}

fn field(shapes: &Shapes, name: &str) -> Result<(usize, TypeId), Reply> {
    let found = fields(shapes).iter().position(|field| field.name == name);
    found.map(|at| (at, fields(shapes)[at].form)).ok_or_else(|| refusal(400, &format!("the state of {} has no {name}", shapes.name)))
}

impl Kept {
    fn open(folder: &str, slot: u64) -> Option<Kept> {
        let file = File::open(format!("{folder}/state-{slot:010}.state")).ok()?;
        let mut head = [0u8; FILE_HEAD as usize];
        file.read_exact_at(&mut head, 0).ok()?;
        let word = |at: usize| u64::from_le_bytes(head[at..at + 8].try_into().unwrap_or_default());
        if word(0) != FILE_MARK || word(8) != slot || word(48) + FILE_HEAD > file.metadata().ok()?.len() {
            return None;
        }
        Some(Kept { file, slot, root: head[16..48].try_into().ok()?, length: word(48) })
    }

    pub fn whole(self) -> Body {
        Body::File(self.file, FILE_HEAD, self.length)
    }

    fn bytes(&self, at: u64, wanted: u64) -> Option<Vec<u8>> {
        if at.checked_add(wanted)? > self.length || wanted > (1 << 32) {
            return None;
        }
        let mut out = vec![0u8; wanted as usize];
        self.file.read_exact_at(&mut out, FILE_HEAD + at).ok()?;
        Some(out)
    }

    fn offset(&self, at: usize) -> Option<u64> {
        Some(u32::from_le_bytes(self.bytes(at as u64, 4)?.try_into().ok()?) as u64)
    }

    fn range(&self, shapes: &Shapes, field: usize) -> Option<(u64, u64)> {
        let held = fields(shapes).get(field)?;
        if held.size != 0 {
            return Some((held.at as u64, (held.at + held.size) as u64));
        }
        let start = self.offset(held.at)?;
        let end = if held.next == NONE { self.length } else { self.offset(held.next)? };
        (start <= end && end <= self.length).then_some((start, end))
    }

    fn width(shapes: &Shapes, field: usize) -> Option<u64> {
        match shapes.plan.shape(fields(shapes).get(field)?.form) {
            Shape::Sequence { size, .. } if *size != 0 => Some(*size as u64),
            _ => None,
        }
    }

    fn read(&self, shapes: &Shapes, wants: &[Want], indices: Vec<u32>, keys: &[[u8; 48]]) -> Option<Got> {
        let (validators, _) = field(shapes, "validators").ok()?;
        let (start, end) = self.range(shapes, validators)?;
        let count = ((end - start) / RECORD as u64) as usize;
        let mut rows = indices;
        if !keys.is_empty() {
            let all = self.bytes(start, end - start)?;
            for (index, held) in all.chunks_exact(RECORD).enumerate() {
                if keys.iter().any(|key| key[..] == held[..48]) {
                    rows.push(index as u32);
                }
            }
        }
        rows.sort_unstable();
        rows.dedup();
        rows.retain(|index| (*index as usize) < count);
        let mut parts = Vec::with_capacity(wants.len());
        for want in wants {
            parts.push(match *want {
                Want::Field(field) => {
                    let (start, end) = self.range(shapes, field)?;
                    self.bytes(start, end - start)?
                }
                Want::Part(field, from, wanted) => {
                    let (start, end) = self.range(shapes, field)?;
                    let from = (start + from as u64).min(end);
                    self.bytes(from, (wanted as u64).min(end - from))?
                }
                Want::Rows(field) => {
                    let (start, end) = self.range(shapes, field)?;
                    let width = Kept::width(shapes, field)?;
                    let mut out = Vec::with_capacity(rows.len() * width as usize);
                    if rows.len() > MOST_WHOLE {
                        let all = self.bytes(start, end - start)?;
                        for index in &rows {
                            out.extend_from_slice(all.get(*index as usize * width as usize..(*index as usize + 1) * width as usize)?);
                        }
                    } else {
                        for index in &rows {
                            out.extend_from_slice(&self.bytes(start + *index as u64 * width, width)?);
                        }
                    }
                    out
                }
            });
        }
        Some(Got { root: self.root, slot: self.slot, parts, rows, count })
    }
}

struct Dump {
    hub: Arc<Hub>,
    got: Got,
    json: bool,
    first: Option<Vec<u8>>,
    field: usize,
    at: usize,
    failed: bool,
}

impl Dump {
    fn head(&self, shapes: &Shapes) -> Vec<u8> {
        let held = fields(shapes);
        let fixed: usize = held.iter().map(|field| if field.size == 0 { 4 } else { field.size }).sum();
        let mut out = Vec::with_capacity(fixed);
        let mut next = fixed;
        for (field, part) in held.iter().zip(&self.got.parts) {
            if field.size == 0 {
                out.extend_from_slice(&(next as u32).to_le_bytes());
                next += part.len();
            } else {
                out.extend_from_slice(part);
            }
        }
        out
    }

    fn bytes(&mut self, out: &mut Vec<u8>) -> bool {
        let shapes = self.hub.shapes_at(self.got.slot);
        if let Some(first) = self.first.take() {
            out.extend_from_slice(&first);
            out.extend_from_slice(&self.head(shapes));
            return true;
        }
        let held = fields(shapes);
        while self.field < held.len() && (held[self.field].size != 0 || self.at >= self.got.parts[self.field].len()) {
            self.field += 1;
            self.at = 0;
        }
        if self.field >= held.len() {
            return false;
        }
        let part = &self.got.parts[self.field];
        let end = part.len().min(self.at + PIECE);
        out.extend_from_slice(&part[self.at..end]);
        self.at = end;
        true
    }

    fn text(&mut self, out: &mut Vec<u8>) -> bool {
        let shapes = self.hub.shapes_at(self.got.slot);
        if let Some(first) = self.first.take() {
            out.extend_from_slice(&first);
            out.push(b'{');
        }
        let held = fields(shapes);
        if self.field >= held.len() || self.failed {
            out.extend_from_slice(b"}}");
            return false;
        }
        let (field, part) = (&held[self.field], &self.got.parts[self.field]);
        let each = match shapes.plan.shape(field.form) {
            Shape::Sequence { element, size, .. } if *size != 0 && part.len() > PIECE => Some((*element, *size)),
            _ => None,
        };
        if self.at == 0 {
            if self.field > 0 {
                out.push(b',');
            }
            out.extend_from_slice(&field.key);
        }
        let good = match each {
            None => {
                self.at = part.len();
                beaconjson::write(&shapes.plan, field.form, part, out)
            }
            Some((element, size)) => {
                let end = part.len().min(self.at + (PIECE / 4).next_multiple_of(size));
                let mut good = true;
                for (index, one) in part[self.at..end].chunks(size).enumerate() {
                    out.push(if self.at == 0 && index == 0 { b'[' } else { b',' });
                    good = good && beaconjson::write(&shapes.plan, element, one, out);
                }
                self.at = end;
                if end == part.len() {
                    out.push(b']');
                }
                good
            }
        };
        self.failed = !good;
        if self.at >= part.len() {
            self.field += 1;
            self.at = 0;
        }
        true
    }
}

enum Id {
    Index(u64),
    Key([u8; 48]),
}

fn validator_id(text: &[u8]) -> Option<Id> {
    if text.starts_with(b"0x") {
        let mut out = Vec::with_capacity(48);
        if text.len() != 98 || !hex_into(text, &mut out) {
            return None;
        }
        return Some(Id::Key(out.try_into().ok()?));
    }
    if text.is_empty() || !text.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    decimal(text).map(Id::Index)
}

fn status_mask(text: &[u8]) -> Option<u16> {
    match text {
        b"active" => Some(0b0_0001_1100),
        b"pending" => Some(0b0_0000_0011),
        b"exited" => Some(0b0_0110_0000),
        b"withdrawal" => Some(0b1_1000_0000),
        _ => STATUSES.iter().position(|name| name.as_bytes() == text).map(|at| 1 << at),
    }
}

fn word(bytes: &[u8], at: usize) -> u64 {
    bytes.get(at..at + 8).and_then(|held| held.try_into().ok()).map_or(0, u64::from_le_bytes)
}

fn status_of(held: &[u8], epoch: u64) -> usize {
    let (effective, slashed) = (word(held, 80), held[88] != 0);
    let (eligibility, activation, exit, withdrawable) = (word(held, 89), word(held, 97), word(held, 105), word(held, 113));
    if withdrawable <= epoch {
        if effective == 0 { 8 } else { 7 }
    } else if exit <= epoch {
        if slashed { 6 } else { 5 }
    } else if activation <= epoch {
        if exit == FAR {
            2
        } else if slashed {
            4
        } else {
            3
        }
    } else if eligibility == FAR {
        0
    } else {
        1
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Table {
    Validators,
    Balances,
    Identities,
}

struct Listing {
    hub: Arc<Hub>,
    got: Got,
    table: Table,
    listed: bool,
    mask: u16,
    epoch: u64,
    next: usize,
    wrote: bool,
}

impl Listing {
    fn total(&self) -> usize {
        if self.listed { self.got.rows.len() } else { self.got.count }
    }

    fn one(&mut self, at: usize, out: &mut Vec<u8>) -> bool {
        let index = if self.listed { self.got.rows[at] as u64 } else { at as u64 };
        let shapes = self.hub.shapes_at(self.got.slot);
        let start = out.len();
        if self.wrote {
            out.push(b',');
        }
        out.push(b'{');
        number(out, "index", index);
        match self.table {
            Table::Balances => number(out, "balance", word(&self.got.parts[0], at * 8)),
            Table::Identities => {
                let Some(held) = self.got.parts[0].get(at * RECORD..(at + 1) * RECORD) else { return false };
                hex(out, "pubkey", &held[..48]);
                number(out, "activation_epoch", word(held, 97));
            }
            Table::Validators => {
                let Some(held) = self.got.parts[0].get(at * RECORD..(at + 1) * RECORD) else { return false };
                let status = status_of(held, self.epoch);
                if self.mask & (1 << status) == 0 {
                    out.truncate(start);
                    return true;
                }
                number(out, "balance", word(&self.got.parts[1], at * 8));
                key(out, "status");
                out.push(b'"');
                out.extend_from_slice(STATUSES[status].as_bytes());
                out.push(b'"');
                key(out, "validator");
                if !beaconjson::write(&shapes.plan, shapes.forms.validator, held, out) {
                    return false;
                }
            }
        }
        out.push(b'}');
        self.wrote = true;
        true
    }

    fn more(&mut self, out: &mut Vec<u8>, most: usize) -> bool {
        let end = self.total().min(self.next + most);
        while self.next < end {
            if !self.one(self.next, out) {
                self.next = self.total();
                return false;
            }
            self.next += 1;
        }
        self.next < self.total()
    }
}

fn names(ask: &Ask, wanted: &[u8]) -> Result<Vec<Vec<u8>>, Reply> {
    let bad = || refusal(400, "invalid query: Invalid query string");
    let mut out = Vec::new();
    for (name, value) in pairs(ask.query).ok_or_else(bad)? {
        if name == wanted {
            out.extend(value.split(|byte| *byte == b',').map(|part| part.to_vec()));
        }
    }
    Ok(out)
}

fn listed(value: Option<json::Value>, out: &mut Vec<Vec<u8>>) -> bool {
    let Some(value) = value.filter(|value| !value.is_null()) else { return true };
    if value.kind() != json::Kind::Array {
        return false;
    }
    let mut items = value.iter_array();
    while let Some(item) = items.next() {
        match item.as_str_raw() {
            Some(text) => out.push(text.to_vec()),
            None => return false,
        }
    }
    true
}

impl Api {
    fn ask_state(&self, expect: Option<Root>, exact: bool, wants: Vec<Want>, indices: Vec<u32>, keys: Vec<[u8; 48]>) -> Result<Got, Reply> {
        let wait = Arc::new(Wait { held: Mutex::new(None), ready: Condvar::new(), left: AtomicBool::new(false) });
        let deadline = Instant::now() + PATIENCE;
        let job = Fetch { wants, indices, keys, expect, exact, per_epoch: self.hub.network.preset.slots_per_epoch, deadline, wait: Arc::clone(&wait), stamp: None, layout: Vec::new(), keyed: 0, sorted: false, part: 0, at: 0, got: Got::default() };
        let busy = || refusal(503, "the state of the head was not at rest in time: before the first block of an epoch it has already been moved over the boundary");
        if !self.hub.ask(Box::new(job)) {
            return Err(refusal(503, "the chain is not running"));
        }
        let Ok(mut held) = wait.held.lock() else { return Err(busy()) };
        loop {
            match held.take() {
                Some(Ok(got)) => return Ok(got),
                Some(Err(Lost::Moved)) => return Err(refusal(404, "beacon state: the head has moved on, and this node keeps the state of the head only")),
                Some(Err(Lost::Late)) => return Err(busy()),
                None => {}
            }
            let Some(left) = (deadline + Duration::from_millis(500)).checked_duration_since(Instant::now()) else {
                wait.left.store(true, Ordering::Release);
                return Err(busy());
            };
            held = match wait.ready.wait_timeout(held, left) {
                Ok((held, _)) => held,
                Err(_) => return Err(busy()),
            };
        }
    }

    fn gather(&self, at: &StateAt, exact: bool, wants: Vec<Want>, indices: Vec<u32>, keys: Vec<[u8; 48]>) -> Result<Got, Reply> {
        match &at.source {
            Source::Live(expect) => self.ask_state(*expect, exact, wants, indices, keys),
            Source::Kept(kept) => kept.read(self.hub.shapes_at(kept.slot), &wants, indices, &keys).ok_or_else(|| refusal(500, "a kept state could not be read")),
        }
    }

    fn first_slot(&self, epoch: u64) -> u64 {
        epoch.saturating_mul(self.hub.network.preset.slots_per_epoch)
    }

    fn standing(&self, slot: u64, root: Option<&Root>) -> (bool, bool) {
        let Some(picture) = self.hub.picture() else { return (true, false) };
        let link = root.and_then(|root| picture.link(root)).or_else(|| picture.before(slot)).or(picture.links.last());
        (link.map_or(picture.head.optimistic, |link| link.optimistic), slot <= self.first_slot(picture.head.finalized.epoch))
    }

    fn head_state_root(&self, picture: &Picture) -> Result<Root, Reply> {
        let found = self.block_id(picture, b"head")?;
        let held = self.held(&found)?;
        let message = held.message(self.hub.shapes_at(held.slot)).filter(|message| message.len() >= 80);
        message.and_then(|message| message[48..80].try_into().ok()).ok_or_else(|| refusal(500, "a stored block could not be read"))
    }

    fn state_at(&self, picture: &Picture, slot: u64) -> Result<StateAt, Reply> {
        if slot > picture.head.slot {
            return Err(refusal(404, &format!("beacon state at slot {slot}")));
        }
        if slot == picture.head.slot {
            return Ok(StateAt { source: Source::Live(Some(picture.head.node.root)), slot });
        }
        if let Some(kept) = Kept::open(&self.hub.folder, slot) {
            let other = self.at_slot(picture, slot).is_some_and(|found| found.root != kept.root);
            if !other && slot <= picture.final_slot() {
                return Ok(StateAt { source: Source::Kept(kept), slot });
            }
        }
        Err(refusal(404, &format!("beacon state at slot {slot}: this node keeps the state of the head and a finalized one now and then, and builds no other")))
    }

    fn slot_of_root(&self, picture: &Picture, root: &Root) -> Result<u64, Reply> {
        if self.head_state_root(picture)? == *root {
            return Ok(picture.head.slot);
        }
        let shapes = self.hub.shapes_at(picture.head.slot);
        let (roots, _) = field(shapes, "state_roots")?;
        let got = self.ask_state(Some(picture.head.node.root), false, vec![Want::Field(roots)], Vec::new(), Vec::new())?;
        let held = got.parts.first().map_or(&[][..], |part| part.as_slice());
        let span = (held.len() / 32) as u64;
        let at = held.chunks_exact(32).position(|held| held == root).ok_or_else(|| refusal(404, &format!("beacon state for state root {}", shown(root))))? as u64;
        let last = picture.head.slot.saturating_sub(1);
        let slot = last - (last + span - at) % span;
        Ok(slot)
    }

    fn state_slot(&self, picture: &Picture, id: &[u8]) -> Result<Option<u64>, Reply> {
        Ok(Some(match id {
            b"head" => return Ok(None),
            b"genesis" => 0,
            b"finalized" => self.first_slot(picture.head.finalized.epoch),
            b"justified" => self.first_slot(picture.head.justified.epoch),
            _ if id.starts_with(b"0x") => {
                let root = root_of(id).ok_or_else(|| refusal(400, "invalid state ID: a root is 32 bytes in hex"))?;
                self.slot_of_root(picture, &root)?
            }
            _ => {
                let slot = if id.first().is_some_and(|byte| byte.is_ascii_digit()) { decimal(id) } else { None };
                slot.ok_or_else(|| refusal(400, "invalid state ID: head, genesis, finalized, justified, a slot or a root"))?
            }
        }))
    }

    fn state_id(&self, picture: &Picture, id: &[u8]) -> Result<StateAt, Reply> {
        match self.state_slot(picture, id)? {
            None => Ok(StateAt { source: Source::Live(None), slot: picture.head.slot }),
            Some(slot) => self.state_at(picture, slot),
        }
    }

    fn root_at(&self, picture: &Picture, id: &[u8]) -> Result<Reply, Reply> {
        let slot = self.state_slot(picture, id)?.unwrap_or(picture.head.slot);
        if slot > picture.head.slot {
            return Err(refusal(404, &format!("beacon state at slot {slot}")));
        }
        let root: Root = if id.starts_with(b"0x") {
            root_of(id).unwrap_or_default()
        } else if slot == picture.head.slot {
            self.head_state_root(picture)?
        } else if let Some(held) = self.at_slot(picture, slot).and_then(|found| self.held(&found).ok()) {
            let message = held.message(self.hub.shapes_at(held.slot)).filter(|message| message.len() >= 80);
            message.and_then(|message| message[48..80].try_into().ok()).ok_or_else(|| refusal(500, "a stored block could not be read"))?
        } else {
            let shapes = self.hub.shapes_at(picture.head.slot);
            let span = self.hub.config.preset.slots_per_historical_root;
            if picture.head.slot - slot >= span || slot + 1 < picture.since {
                return Err(refusal(404, &format!("beacon state at slot {slot}")));
            }
            let (roots, _) = field(shapes, "state_roots")?;
            let got = self.ask_state(Some(picture.head.node.root), false, vec![Want::Part(roots, (slot % span) as usize * 32, 32)], Vec::new(), Vec::new())?;
            got.parts.first().and_then(|part| part.as_slice().try_into().ok()).ok_or_else(|| refusal(500, "the state root could not be read"))?
        };
        let (optimistic, finalized) = self.standing(slot, None);
        let mut out = Vec::new();
        begin(&mut out, None, optimistic, finalized);
        out.push(b'{');
        hex(&mut out, "root", &root);
        out.extend_from_slice(b"}}");
        Ok(whole(out))
    }

    fn fork_at(&self, picture: &Picture, id: &[u8]) -> Result<Reply, Reply> {
        let slot = self.state_slot(picture, id)?.unwrap_or(picture.head.slot);
        if slot > picture.head.slot {
            return Err(refusal(404, &format!("beacon state at slot {slot}")));
        }
        let network = &self.hub.network;
        let epoch = slot / network.preset.slots_per_epoch;
        let at = network.forks.iter().rposition(|scheduled| scheduled.epoch <= epoch).unwrap_or(0);
        let (now, before) = (network.forks[at], network.forks[at.saturating_sub(1)]);
        let (optimistic, finalized) = self.standing(slot, None);
        let mut out = Vec::new();
        begin(&mut out, None, optimistic, finalized);
        out.push(b'{');
        hex(&mut out, "previous_version", &before.version);
        hex(&mut out, "current_version", &now.version);
        number(&mut out, "epoch", now.epoch);
        out.extend_from_slice(b"}}");
        Ok(whole(out))
    }

    fn checkpoints(&self, at: &StateAt) -> Result<Reply, Reply> {
        let shapes = self.hub.shapes_at(at.slot);
        let names = ["previous_justified_checkpoint", "current_justified_checkpoint", "finalized_checkpoint"];
        let mut wants = Vec::new();
        for name in names {
            wants.push(Want::Field(field(shapes, name)?.0));
        }
        let got = self.gather(at, false, wants, Vec::new(), Vec::new())?;
        let (optimistic, finalized) = self.standing(got.slot, Some(&got.root));
        let mut out = Vec::new();
        begin(&mut out, None, optimistic, finalized);
        out.push(b'{');
        for (name, part) in ["previous_justified", "current_justified", "finalized"].iter().zip(&got.parts) {
            key(&mut out, name);
            if !beaconjson::write(&shapes.plan, shapes.forms.checkpoint, part, &mut out) {
                return Err(refusal(500, "the state could not be read"));
            }
        }
        out.extend_from_slice(b"}}");
        Ok(whole(out))
    }

    fn table(&self, ask: &Ask, at: &StateAt, table: Table, single: Option<&[u8]>) -> Result<Reply, Reply> {
        let (mut ids, mut statuses) = (Vec::new(), Vec::new());
        if let Some(id) = single {
            ids.push(id.to_vec());
        } else if ask.post {
            let document = json::Document::parse(ask.body).map_err(|_| refusal(400, "the body is not JSON"))?;
            let root = document.root();
            let read = match table {
                Table::Validators => root.kind() == json::Kind::Object && listed(root.get(b"ids"), &mut ids) && listed(root.get(b"statuses"), &mut statuses),
                _ => listed(Some(root), &mut ids),
            };
            if !read {
                return Err(refusal(400, "the body does not name validators as this route takes them"));
            }
        } else {
            ids = names(ask, b"id")?;
            statuses = names(ask, b"status")?;
        }
        let (mut indices, mut keys) = (Vec::new(), Vec::new());
        for id in &ids {
            let unread = if single.is_none() && !ask.post { "unable to parse query" } else { "invalid validator ID: an index or a public key of 48 bytes in hex" };
            match validator_id(id).ok_or_else(|| refusal(400, unread))? {
                Id::Index(index) if index <= u32::MAX as u64 => indices.push(index as u32),
                Id::Index(_) => {}
                Id::Key(key) => keys.push(key),
            }
        }
        let mut mask = 0u16;
        for status in &statuses {
            mask |= status_mask(status).ok_or_else(|| refusal(400, if ask.post { "invalid validator status" } else { "unable to parse query" }))?;
        }
        if statuses.is_empty() {
            mask = u16::MAX;
        }
        let shapes = self.hub.shapes_at(at.slot);
        let (validators, balances) = (field(shapes, "validators")?.0, field(shapes, "balances")?.0);
        let listed = !ids.is_empty();
        let want = |field: usize| if listed { Want::Rows(field) } else { Want::Field(field) };
        let wants = match table {
            Table::Validators => vec![want(validators), want(balances)],
            Table::Balances => vec![want(balances)],
            Table::Identities => vec![want(validators)],
        };
        let got = self.gather(at, false, wants, indices, keys)?;
        let (optimistic, finalized) = self.standing(got.slot, Some(&got.root));
        let epoch = got.slot / self.hub.network.preset.slots_per_epoch;
        let mut listing = Listing { hub: Arc::clone(&self.hub), got, table, listed, mask, epoch, next: 0, wrote: false };
        let mut out = Vec::new();
        begin(&mut out, None, optimistic, finalized);
        if single.is_some() {
            if listing.total() == 0 {
                return Err(refusal(404, &format!("unknown validator: {}", String::from_utf8_lossy(single.unwrap_or_default()))));
            }
            if !listing.one(0, &mut out) {
                return Err(refusal(500, "the state could not be read"));
            }
            out.push(b'}');
            return Ok(whole(out));
        }
        out.push(b'[');
        if listing.total() <= MOST_WHOLE {
            listing.more(&mut out, MOST_WHOLE);
            out.extend_from_slice(b"]}");
            return Ok(whole(out));
        }
        let mut first = Some(out);
        let pieces = move |out: &mut Vec<u8>| {
            if let Some(first) = first.take() {
                out.extend_from_slice(&first);
            }
            let more = listing.more(out, PER_PIECE);
            if !more {
                out.extend_from_slice(b"]}");
            }
            more
        };
        Ok(Reply { status: 200, kind: crate::beacon_door::JSON, headers: Vec::new(), body: Body::Pieces(Box::new(pieces)) })
    }

    fn wanted_number(ask: &Ask, name: &[u8]) -> Result<Option<u64>, Reply> {
        let bad = || refusal(400, "invalid query: Invalid query string");
        let mut found = None;
        for (held, value) in pairs(ask.query).ok_or_else(bad)? {
            if held == name {
                found = Some(decimal(&value).filter(|_| !value.is_empty() && value.iter().all(|byte| byte.is_ascii_digit())).ok_or_else(bad)?);
            }
        }
        Ok(found)
    }

    fn head_only(&self, picture: &Picture, at: &StateAt) -> Result<(), Reply> {
        let per_epoch = self.hub.network.preset.slots_per_epoch;
        match at.source {
            Source::Live(_) if picture.epochs.epoch == picture.head.slot / per_epoch => Ok(()),
            Source::Live(_) => Err(refusal(503, "the committees of the head's epoch are not ready")),
            Source::Kept(_) => Err(refusal(404, &format!("beacon state at slot {}: committees are kept for the state of the head only", at.slot))),
        }
    }

    fn committees(&self, ask: &Ask, picture: &Picture, at: &StateAt) -> Result<Reply, Reply> {
        self.head_only(picture, at)?;
        let per_epoch = self.hub.network.preset.slots_per_epoch;
        let (epoch, index, slot) = (Api::wanted_number(ask, b"epoch")?, Api::wanted_number(ask, b"index")?, Api::wanted_number(ask, b"slot")?);
        let now = at.slot / per_epoch;
        let epoch = epoch.unwrap_or(now);
        let Some(held) = picture.epochs.committees.iter().find(|held| held.epoch == epoch) else {
            if epoch < now {
                return Err(refusal(404, &format!("committees of epoch {epoch}: this node keeps those of the previous, the current and the next epoch of the head")));
            }
            return Err(refusal(400, &format!("epoch {epoch} out of bounds for state at {now}")));
        };
        if slot.is_some_and(|slot| slot / per_epoch != epoch) {
            return Err(refusal(400, &format!("{} is not in epoch {epoch}", slot.unwrap_or(0))));
        }
        if index.is_some_and(|index| index >= held.per_slot()) {
            return Err(refusal(400, &format!("committee index {} does not exist in epoch {epoch}", index.unwrap_or(0))));
        }
        let (optimistic, finalized) = self.standing(at.slot, Some(&picture.head.node.root));
        let mut out = Vec::with_capacity(held.shuffling.list.len() * 10 + 4096);
        begin(&mut out, None, optimistic, finalized);
        out.push(b'[');
        for slot in (epoch * per_epoch..(epoch + 1) * per_epoch).filter(|held| slot.is_none_or(|slot| slot == *held)) {
            for index in (0..held.per_slot()).filter(|held| index.is_none_or(|index| index == *held)) {
                let Some(members) = held.committee(per_epoch, slot, index) else { continue };
                if out.last() != Some(&b'[') {
                    out.push(b',');
                }
                out.push(b'{');
                number(&mut out, "index", index);
                number(&mut out, "slot", slot);
                key(&mut out, "validators");
                out.push(b'[');
                for (at, member) in members.iter().enumerate() {
                    if at > 0 {
                        out.push(b',');
                    }
                    put_quoted_decimal(&mut out, *member as u64);
                }
                out.extend_from_slice(b"]}");
            }
        }
        out.extend_from_slice(b"]}");
        Ok(whole(out))
    }

    fn sync_committees(&self, ask: &Ask, picture: &Picture, at: &StateAt) -> Result<Reply, Reply> {
        self.head_only(picture, at)?;
        let network = &self.hub.network;
        let period = network.preset.epochs_per_period;
        let now = at.slot / network.preset.slots_per_epoch;
        let epoch = Api::wanted_number(ask, b"epoch")?.unwrap_or(now);
        let members = match (epoch / period).checked_sub(now / period) {
            Some(0) => &picture.epochs.sync_current.members,
            Some(1) => &picture.epochs.sync_next.members,
            _ => return Err(refusal(400, &format!("state at epoch {now} has no sync committee for epoch {epoch}"))),
        };
        if members.is_empty() || members.contains(&NO_VALIDATOR) {
            return Err(refusal(500, "a member of the sync committee is not in the state"));
        }
        let (optimistic, finalized) = self.standing(at.slot, Some(&picture.head.node.root));
        let mut out = Vec::with_capacity(members.len() * 20 + 256);
        begin(&mut out, None, optimistic, finalized);
        let list = |out: &mut Vec<u8>, members: &[u32]| {
            out.push(b'[');
            for (at, member) in members.iter().enumerate() {
                if at > 0 {
                    out.push(b',');
                }
                put_quoted_decimal(out, *member as u64);
            }
            out.push(b']');
        };
        out.extend_from_slice(b"{\"validators\":");
        list(&mut out, members);
        out.extend_from_slice(b",\"validator_aggregates\":[");
        for (at, part) in members.chunks((members.len() / 4).max(1)).enumerate() {
            if at > 0 {
                out.push(b',');
            }
            list(&mut out, part);
        }
        out.extend_from_slice(b"]}}");
        Ok(whole(out))
    }

    fn randao(&self, ask: &Ask, at: &StateAt) -> Result<Reply, Reply> {
        let shapes = self.hub.shapes_at(at.slot);
        let span = self.hub.config.preset.epochs_per_historical_vector;
        let now = at.slot / self.hub.network.preset.slots_per_epoch;
        let epoch = Api::wanted_number(ask, b"epoch")?.unwrap_or(now);
        if epoch > now || epoch + span <= now {
            return Err(refusal(400, "epoch out of range: EpochOutOfBounds"));
        }
        let (mixes, _) = field(shapes, "randao_mixes")?;
        let got = self.gather(at, false, vec![Want::Part(mixes, (epoch % span) as usize * 32, 32)], Vec::new(), Vec::new())?;
        let (optimistic, finalized) = self.standing(got.slot, Some(&got.root));
        let mut out = Vec::new();
        begin(&mut out, None, optimistic, finalized);
        out.push(b'{');
        hex(&mut out, "randao", got.parts.first().map_or(&[][..], |part| part.as_slice()));
        out.extend_from_slice(b"}}");
        Ok(whole(out))
    }

    fn listed_field(&self, ask: &Ask, at: &StateAt, name: &str) -> Result<Reply, Reply> {
        let shapes = self.hub.shapes_at(at.slot);
        let (at_field, form) = field(shapes, name)?;
        let mut got = self.gather(at, false, vec![Want::Field(at_field)], Vec::new(), Vec::new())?;
        let shapes = self.hub.shapes_at(got.slot);
        let part = got.parts.pop().unwrap_or_default();
        if wants_bytes(ask.accept) {
            return Ok(versioned(Reply { status: 200, kind: BYTES, headers: Vec::new(), body: Body::Whole(part) }, shapes.name));
        }
        let (optimistic, finalized) = self.standing(got.slot, Some(&got.root));
        let mut out = Vec::with_capacity(part.len() * 3 + 256);
        begin(&mut out, Some(shapes.name), optimistic, finalized);
        if !beaconjson::write(&shapes.plan, form, &part, &mut out) {
            return Err(refusal(500, "the state could not be read"));
        }
        out.push(b'}');
        Ok(versioned(whole(out), shapes.name))
    }

    fn gloas_field(&self, ask: &Ask, at: &StateAt, name: &str, label: &str) -> Result<Reply, Reply> {
        if !self.hub.is_gloas(at.slot) {
            return Err(refusal(400, &format!("{label} are not available for pre-Gloas states")));
        }
        self.listed_field(ask, at, name)
    }

    fn ptc(&self, ask: &Ask, at: &StateAt) -> Result<Reply, Reply> {
        if !self.hub.is_gloas(at.slot) {
            return Err(refusal(400, &format!("state at slot {} is pre-Gloas", at.slot)));
        }
        let shapes = self.hub.shapes_at(at.slot);
        let per = self.hub.network.preset.slots_per_epoch;
        let slot = Api::wanted_number(ask, b"slot")?.unwrap_or(at.slot);
        let (now, epoch) = (at.slot / per, slot / per);
        if epoch + 1 < now || epoch > now + 1 || !self.hub.is_gloas(slot) {
            return Err(refusal(400, &format!("slot {slot} is pre-Gloas or outside the PTC window of the state at epoch {now}")));
        }
        let size = self.hub.config.preset.ptc_size as usize * 8;
        let (window, _) = field(shapes, "ptc_window")?;
        let row = ((epoch + 1 - now) * per + slot % per) as usize;
        let got = self.gather(at, false, vec![Want::Part(window, row * size, size)], Vec::new(), Vec::new())?;
        let members = got.parts.first().map_or(&[][..], |part| part.as_slice());
        if got.slot / per != now || members.len() != size {
            return Err(refusal(503, "the head moved into another epoch meanwhile, ask again"));
        }
        if wants_bytes(ask.accept) {
            let mut out = Vec::with_capacity(size + 8);
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(members);
            return Ok(Reply { status: 200, kind: BYTES, headers: Vec::new(), body: Body::Whole(out) });
        }
        let (optimistic, finalized) = self.standing(got.slot, Some(&got.root));
        let mut out = Vec::with_capacity(size * 2 + 256);
        begin(&mut out, None, optimistic, finalized);
        out.push(b'{');
        number(&mut out, "slot", slot);
        key(&mut out, "validators");
        out.push(b'[');
        for (at, member) in members.chunks_exact(8).enumerate() {
            if at > 0 {
                out.push(b',');
            }
            out.push(b'"');
            out.extend_from_slice(u64::from_le_bytes(member.try_into().unwrap_or_default()).to_string().as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"]}}");
        Ok(whole(out))
    }

    fn newest_kept(&self, picture: &Picture) -> Option<Kept> {
        let last = picture.final_slot();
        let mut slots: Vec<u64> = std::fs::read_dir(&self.hub.folder).ok()?.filter_map(|entry| entry.ok()?.file_name().to_str()?.strip_prefix("state-")?.strip_suffix(".state")?.parse().ok()).filter(|slot| *slot <= last).collect();
        slots.sort_unstable();
        slots.iter().rev().find_map(|slot| Kept::open(&self.hub.folder, *slot))
    }

    pub fn debug_state(&self, ask: &Ask, id: &[u8]) -> Result<Reply, Reply> {
        if ask.post {
            return Err(refusal(405, "this route takes GET"));
        }
        let picture = self.picture()?;
        let at = match self.state_id(&picture, id) {
            Ok(at) => at,
            Err(reply) if id == b"finalized" => match self.newest_kept(&picture) {
                Some(kept) => StateAt { slot: kept.slot, source: Source::Kept(kept) },
                None => return Err(reply),
            },
            Err(reply) => return Err(reply),
        };
        let json = !wants_bytes(ask.accept);
        let name = self.hub.shapes_at(at.slot).name;
        if let (false, Source::Kept(_)) = (json, &at.source) {
            let Source::Kept(kept) = at.source else { return Err(refusal(500, "a kept state could not be read")) };
            return Ok(versioned(Reply { status: 200, kind: BYTES, headers: Vec::new(), body: kept.whole() }, name));
        }
        let wants = (0..fields(self.hub.shapes_at(at.slot)).len()).map(Want::Field).collect();
        let got = self.gather(&at, true, wants, Vec::new(), Vec::new())?;
        let (optimistic, finalized) = self.standing(got.slot, Some(&got.root));
        let name = self.hub.shapes_at(got.slot).name;
        let mut first = Vec::new();
        if json {
            begin(&mut first, Some(name), optimistic, finalized);
        }
        let mut dump = Dump { hub: Arc::clone(&self.hub), got, json, first: Some(first), field: 0, at: 0, failed: false };
        let pieces = move |out: &mut Vec<u8>| if dump.json { dump.text(out) } else { dump.bytes(out) };
        Ok(versioned(Reply { status: 200, kind: if json { crate::beacon_door::JSON } else { BYTES }, headers: Vec::new(), body: Body::Pieces(Box::new(pieces)) }, name))
    }

    pub fn states(&self, ask: &Ask, id: &[u8], rest: &[&[u8]]) -> Result<Reply, Reply> {
        let picture = self.picture()?;
        let post = match rest {
            [b"validators" | b"validator_balances" | b"validator_identities"] => true,
            _ => false,
        };
        if ask.post && !post {
            return Err(refusal(405, "this route takes GET"));
        }
        match rest {
            [b"root"] => return self.root_at(&picture, id),
            [b"fork"] => return self.fork_at(&picture, id),
            _ => {}
        }
        let at = self.state_id(&picture, id)?;
        match rest {
            [b"finality_checkpoints"] => self.checkpoints(&at),
            [b"validators"] => self.table(ask, &at, Table::Validators, None),
            [b"validators", one] => self.table(ask, &at, Table::Validators, Some(one)),
            [b"validator_balances"] => self.table(ask, &at, Table::Balances, None),
            [b"validator_identities"] if ask.post => self.table(ask, &at, Table::Identities, None),
            [b"committees"] => self.committees(ask, &picture, &at),
            [b"sync_committees"] => self.sync_committees(ask, &picture, &at),
            [b"randao"] => self.randao(ask, &at),
            [b"pending_deposits"] => self.listed_field(ask, &at, "pending_deposits"),
            [b"pending_partial_withdrawals"] => self.listed_field(ask, &at, "pending_partial_withdrawals"),
            [b"pending_consolidations"] => self.listed_field(ask, &at, "pending_consolidations"),
            [b"proposer_lookahead"] => self.listed_field(ask, &at, "proposer_lookahead"),
            [b"builder_pending_payments"] => self.gloas_field(ask, &at, "builder_pending_payments", "Builder pending payments"),
            [b"builder_pending_withdrawals"] => self.gloas_field(ask, &at, "builder_pending_withdrawals", "Builder pending withdrawals"),
            [b"ptc"] => self.ptc(ask, &at),
            _ => Err(refusal(404, "no such route")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(effective: u64, slashed: bool, epochs: [u64; 4]) -> Vec<u8> {
        let mut out = vec![0u8; 80];
        out.extend_from_slice(&effective.to_le_bytes());
        out.push(slashed as u8);
        for epoch in epochs {
            out.extend_from_slice(&epoch.to_le_bytes());
        }
        assert_eq!(out.len(), 121);
        out
    }

    #[test]
    fn a_validator_has_the_status_the_api_specification_gives_it() {
        let full = 32_000_000_000;
        let cases: [(u64, bool, [u64; 4], u64, &str); 16] = [
            (full, false, [FAR, FAR, FAR, FAR], 100, "pending_initialized"),
            (full, false, [90, FAR, FAR, FAR], 100, "pending_queued"),
            (full, false, [90, 101, FAR, FAR], 100, "pending_queued"),
            (full, false, [90, 100, FAR, FAR], 100, "active_ongoing"),
            (full, false, [0, 0, FAR, FAR], 0, "active_ongoing"),
            (full, false, [90, 95, 101, 357], 100, "active_exiting"),
            (full, true, [90, 95, 101, 8292], 100, "active_slashed"),
            (full, false, [90, 95, 100, 356], 100, "exited_unslashed"),
            (full, false, [90, 95, 100, 356], 355, "exited_unslashed"),
            (full, true, [90, 95, 100, 8292], 100, "exited_slashed"),
            (full, true, [90, 95, 100, 8292], 8291, "exited_slashed"),
            (full, false, [90, 95, 100, 356], 356, "withdrawal_possible"),
            (full, true, [90, 95, 100, 8292], 8292, "withdrawal_possible"),
            (1, false, [90, 95, 100, 356], 400, "withdrawal_possible"),
            (0, false, [90, 95, 100, 356], 400, "withdrawal_done"),
            (0, false, [90, 95, 100, 356], 355, "exited_unslashed"),
        ];
        for (effective, slashed, epochs, now, wanted) in cases {
            assert_eq!(STATUSES[status_of(&record(effective, slashed, epochs), now)], wanted, "{epochs:?} at {now}");
        }
    }

    #[test]
    fn a_group_of_statuses_names_its_members_and_no_others() {
        let members = |group: &str| -> Vec<&str> { STATUSES.iter().enumerate().filter(|(at, _)| status_mask(group.as_bytes()).unwrap() & (1 << at) != 0).map(|(_, name)| *name).collect() };
        for group in ["pending", "active", "exited", "withdrawal"] {
            let wanted: Vec<&str> = STATUSES.iter().filter(|name| name.starts_with(group)).copied().collect();
            assert_eq!(members(group), wanted);
            assert!(wanted.len() >= 2);
        }
        for name in STATUSES {
            assert_eq!(members(name), vec![name]);
        }
        assert!(status_mask(b"nonsense").is_none() && status_mask(b"Active").is_none() && status_mask(b"").is_none());
    }
}
