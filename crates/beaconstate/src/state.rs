use std::sync::Arc;

use beacon::schema::Kind;
use beacon::schema::Schema;
use beacon::schema::TypeId;
use bls12_381::g1::G1Affine;
use hashtree::ByteColumn;
use hashtree::RootColumn;
use hashtree::Shape;
use hashtree::U64Column;

use crate::bytes::depth_for;
use crate::bytes::number_chunk;
use crate::bytes::root_at;
use crate::bytes::u64_at;
use crate::config::Fork;
use crate::forms::Forms;
use crate::forms::VALIDATOR_BYTES;
use crate::journal::Journal;
use crate::place;
use crate::place::Place;
use crate::records::Records;
use crate::validators::Validator;
use crate::validators::Validators;

const OFFSET_BYTES: usize = 4;
const INDEX_LIMIT: usize = (u32::MAX - 2) as usize;

struct Blob {
    form: TypeId,
    bytes: Vec<u8>,
    root: Option<[u8; 32]>,
}

struct Numbers {
    column: U64Column,
    listed: bool,
}

struct Flags {
    column: ByteColumn,
    listed: bool,
}

struct Roots {
    column: RootColumn,
    listed: bool,
}

struct FlagsBefore {
    indices: Vec<u32>,
    values: Vec<u8>,
}

enum Entry {
    Scalar(u8, u64),
    Side(u8, u64),
    Blob(u8, Box<[u8]>),
    Number(u8, u32, u64),
    NumberPush(u8),
    NumberSwap(u8, Box<Vec<u64>>),
    Flag(u8, u32, u8),
    Flags(u8, Box<FlagsBefore>),
    FlagPush(u8),
    Turnover(Box<ByteColumn>),
    Root(u8, u32, Box<[u8; 32]>),
    RootPush(u8),
    Record(u8, u32, Box<[u8]>),
    RecordPush(u8),
    RecordAll(u8, Box<[u8]>),
    ValidatorPush,
    ValidatorEpoch(u8, u32, u64),
    ValidatorEffective(u32, u64),
    ValidatorSlashed(u32, bool),
    ValidatorCredentials(u32, Box<[u8; 32]>),
    EffectiveSwap(Box<Vec<u64>>),
    Upgrade(Box<BeaconState>),
}

pub struct BeaconState {
    forms: Arc<Forms>,
    layout: Vec<Place>,
    scalars: [u64; place::scalar::COUNT],
    sides: [u64; place::side::COUNT],
    blobs: Vec<Blob>,
    numbers: Vec<Numbers>,
    flags: Vec<Flags>,
    roots: Vec<Roots>,
    records: Vec<Records>,
    validators: Validators,
    journal: Journal<Entry>,
    generation: u64,
    threads: usize,
}

struct Frame {
    shape: Shape,
    listed: bool,
    limit: u64,
    element: TypeId,
}

fn frame(schema: &Schema, form: TypeId, each: u64) -> Option<Frame> {
    match schema.kind(form) {
        Kind::List(element, limit) => {
            Some(Frame { shape: Shape::Fixed { depth: depth_for(limit.div_ceil(each)) }, listed: true, limit: *limit, element: *element })
        }
        Kind::ProgressiveList(element, limit) => Some(Frame { shape: Shape::Progressive, listed: true, limit: *limit, element: *element }),
        Kind::Vector(element, length) => Some(Frame {
            shape: Shape::Fixed { depth: depth_for((*length as u64).div_ceil(each)) },
            listed: false,
            limit: *length as u64,
            element: *element,
        }),
        Kind::BitVector(bits) => Some(Frame {
            shape: Shape::Fixed { depth: depth_for((*bits as u64).div_ceil(8).div_ceil(each)) },
            listed: false,
            limit: (*bits as u64).div_ceil(8),
            element: form,
        }),
        _ => None,
    }
}

fn fits(frame: &Frame, count: usize) -> bool {
    if frame.listed { count as u64 <= frame.limit && count < INDEX_LIMIT } else { count as u64 == frame.limit }
}

fn state_fields(forms: &Forms) -> Vec<TypeId> {
    match forms.schema.kind(forms.state) {
        Kind::Container(fields) => fields.clone(),
        Kind::ProgressiveContainer(fields) => fields.clone(),
        _ => Vec::new(),
    }
}

impl BeaconState {
    pub fn decode(forms: &Arc<Forms>, bytes: &[u8], threads: usize) -> Option<BeaconState> {
        let schema = &forms.schema;
        let layout = place::layout(forms.fork);
        let fields = state_fields(forms);
        if fields.len() != layout.len() {
            return None;
        }
        let spans = schema.fields(forms.state, bytes)?;
        let mut scalars = [0u64; place::scalar::COUNT];
        let mut blobs: Vec<Blob> = Vec::with_capacity(place::blob::COUNT);
        let mut numbers: Vec<Numbers> = Vec::with_capacity(place::numbers::COUNT);
        let mut flags: Vec<Flags> = Vec::with_capacity(place::flags::COUNT);
        let mut roots: Vec<Roots> = Vec::with_capacity(place::roots::COUNT);
        let mut records: Vec<Records> = Vec::with_capacity(place::records::COUNT);
        let plain = Shape::Fixed { depth: 0 };
        let mut index: usize = 0;
        while index < place::blob::COUNT {
            blobs.push(Blob { form: forms.root, bytes: Vec::new(), root: None });
            index += 1;
        }
        index = 0;
        while index < place::numbers::COUNT {
            numbers.push(Numbers { column: U64Column::new(plain, Vec::new()), listed: false });
            index += 1;
        }
        index = 0;
        while index < place::flags::COUNT {
            flags.push(Flags { column: ByteColumn::new(plain, Vec::new()), listed: false });
            index += 1;
        }
        index = 0;
        while index < place::roots::COUNT {
            roots.push(Roots { column: RootColumn::new(plain, Vec::new()), listed: false });
            index += 1;
        }
        index = 0;
        while index < place::records::COUNT {
            records.push(Records::new(1, forms.root, plain, false));
            index += 1;
        }
        let mut validators = Validators::new(plain);
        index = 0;
        while index < layout.len() {
            let form = fields[index];
            let part = spans[index].of(bytes);
            match layout[index] {
                Place::Scalar(id) => {
                    if part.len() != 8 {
                        return None;
                    }
                    scalars[id] = u64_at(part, 0);
                }
                Place::Blob(id) => {
                    let root = schema.root(form, part)?;
                    blobs[id] = Blob { form: form, bytes: part.to_vec(), root: Some(root) };
                }
                Place::Numbers(id) => {
                    let frame = frame(schema, form, 4)?;
                    if part.len() % 8 != 0 || !fits(&frame, part.len() / 8) {
                        return None;
                    }
                    let mut values: Vec<u64> = Vec::with_capacity(part.len() / 8);
                    let mut at: usize = 0;
                    while at < part.len() {
                        values.push(u64_at(part, at));
                        at += 8;
                    }
                    numbers[id] = Numbers { column: U64Column::new(frame.shape, values), listed: frame.listed };
                }
                Place::Flags(id) => {
                    let frame = frame(schema, form, 32)?;
                    if !fits(&frame, part.len()) {
                        return None;
                    }
                    if let Kind::BitVector(bits) = schema.kind(form) {
                        if *bits % 8 != 0 && !part.is_empty() && part[part.len() - 1] >> (*bits % 8) != 0 {
                            return None;
                        }
                    }
                    flags[id] = Flags { column: ByteColumn::new(frame.shape, part.to_vec()), listed: frame.listed };
                }
                Place::Roots(id) => {
                    let frame = frame(schema, form, 1)?;
                    if part.len() % 32 != 0 || !fits(&frame, part.len() / 32) {
                        return None;
                    }
                    let mut values: Vec<[u8; 32]> = Vec::with_capacity(part.len() / 32);
                    let mut at: usize = 0;
                    while at < part.len() {
                        values.push(root_at(part, at));
                        at += 32;
                    }
                    roots[id] = Roots { column: RootColumn::new(frame.shape, values), listed: frame.listed };
                }
                Place::Records(id) => {
                    let frame = frame(schema, form, 1)?;
                    let width = schema.fixed_size(frame.element)?;
                    if width == 0 || part.len() % width != 0 || !fits(&frame, part.len() / width) {
                        return None;
                    }
                    let mut held = Records::new(width, frame.element, frame.shape, frame.listed);
                    held.replace(part.to_vec());
                    if !held.settle(schema) {
                        return None;
                    }
                    records[id] = held;
                }
                Place::Validators => {
                    let frame = frame(schema, form, 1)?;
                    validators = Validators::decode(frame.shape, part, frame.limit, threads)?;
                }
            }
            index += 1;
        }
        Some(BeaconState {
            forms: forms.clone(),
            layout: layout,
            scalars: scalars,
            sides: [0u64; place::side::COUNT],
            blobs: blobs,
            numbers: numbers,
            flags: flags,
            roots: roots,
            records: records,
            validators: validators,
            journal: Journal::new(),
            generation: 0,
            threads: if threads == 0 { 1 } else { threads },
        })
    }

    fn field_len(&self, at: usize) -> usize {
        match self.layout[at] {
            Place::Scalar(_) => 8,
            Place::Blob(id) => self.blobs[id].bytes.len(),
            Place::Numbers(id) => self.numbers[id].column.len() * 8,
            Place::Flags(id) => self.flags[id].column.len(),
            Place::Roots(id) => self.roots[id].column.len() * 32,
            Place::Records(id) => self.records[id].as_bytes().len(),
            Place::Validators => self.validators.len() * VALIDATOR_BYTES,
        }
    }

    fn write_field(&self, at: usize, out: &mut Vec<u8>) {
        match self.layout[at] {
            Place::Scalar(id) => out.extend_from_slice(&self.scalars[id].to_le_bytes()),
            Place::Blob(id) => out.extend_from_slice(self.blobs[id].bytes.as_slice()),
            Place::Numbers(id) => self.numbers[id].column.write_ssz(out),
            Place::Flags(id) => self.flags[id].column.write_ssz(out),
            Place::Roots(id) => self.roots[id].column.write_ssz(out),
            Place::Records(id) => out.extend_from_slice(self.records[id].as_bytes()),
            Place::Validators => self.validators.write_ssz(out),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let fields = state_fields(self.forms.as_ref());
        let schema = &self.forms.schema;
        let mut head: usize = 0;
        let mut total: usize = 0;
        let mut at: usize = 0;
        while at < fields.len() {
            match schema.fixed_size(fields[at]) {
                Some(size) => {
                    head += size;
                    total += size;
                }
                None => {
                    head += OFFSET_BYTES;
                    total += OFFSET_BYTES + self.field_len(at);
                }
            }
            at += 1;
        }
        let mut out: Vec<u8> = Vec::with_capacity(total);
        let mut next = head;
        at = 0;
        while at < fields.len() {
            match schema.fixed_size(fields[at]) {
                Some(_) => self.write_field(at, &mut out),
                None => {
                    out.extend_from_slice(&(next as u32).to_le_bytes());
                    next += self.field_len(at);
                }
            }
            at += 1;
        }
        at = 0;
        while at < fields.len() {
            if schema.fixed_size(fields[at]).is_none() {
                self.write_field(at, &mut out);
            }
            at += 1;
        }
        out
    }

    pub fn place_root(&mut self, place: Place) -> [u8; 32] {
        let threads = self.threads;
        match place {
            Place::Scalar(id) => number_chunk(self.scalars[id]),
            Place::Blob(id) => self.blob_root(id),
            Place::Numbers(id) => {
                let held = &mut self.numbers[id];
                if held.listed { held.column.list_root(threads) } else { held.column.root(threads) }
            }
            Place::Flags(id) => {
                let held = &mut self.flags[id];
                if held.listed { held.column.list_root(threads) } else { held.column.root(threads) }
            }
            Place::Roots(id) => {
                let held = &mut self.roots[id];
                if held.listed { held.column.list_root(threads) } else { held.column.root(threads) }
            }
            Place::Records(id) => self.records[id].root(&self.forms.schema, threads),
            Place::Validators => self.validators.root(threads),
        }
    }

    fn field_root(&mut self, at: usize) -> [u8; 32] {
        let place = self.layout[at];
        self.place_root(place)
    }

    fn field_roots(&mut self) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::with_capacity(self.layout.len() + 1);
        let mut at: usize = 0;
        while at < self.layout.len() {
            let root = self.field_root(at);
            out.push(root);
            at += 1;
        }
        out
    }

    pub fn root(&mut self) -> [u8; 32] {
        let roots = self.field_roots();
        match self.forms.schema.joined(self.forms.state, roots) {
            Some(root) => root,
            None => [0u8; 32],
        }
    }

    pub fn prove(&mut self, path: &[usize]) -> Option<([u8; 32], Vec<[u8; 32]>)> {
        let field = *path.first()?;
        if field >= self.layout.len() {
            return None;
        }
        let roots = self.field_roots();
        let mut branch: Vec<[u8; 32]> = Vec::new();
        let leaf = if path.len() == 1 {
            roots[field]
        } else {
            match self.layout[field] {
                Place::Blob(id) => {
                    let blob = &self.blobs[id];
                    self.forms.schema.prove(blob.form, blob.bytes.as_slice(), &path[1..], &mut branch)?
                }
                _ => return None,
            }
        };
        if !self.forms.schema.push_field_siblings(self.forms.state, roots.as_slice(), field, &mut branch) {
            return None;
        }
        Some((leaf, branch))
    }

    pub fn proof_index(&self, path: &[usize]) -> Option<u64> {
        self.forms.schema.proof_index(self.forms.state, path)
    }

    pub fn forms(&self) -> &Arc<Forms> {
        &self.forms
    }

    pub fn fork(&self) -> Fork {
        self.forms.fork
    }

    pub fn threads(&self) -> usize {
        self.threads
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn consistent(&self) -> bool {
        let count = self.validators.len();
        self.numbers[place::numbers::BALANCES].column.len() == count
            && self.numbers[place::numbers::INACTIVITY_SCORES].column.len() == count
            && self.flags[place::flags::PREVIOUS_PARTICIPATION].column.len() == count
            && self.flags[place::flags::CURRENT_PARTICIPATION].column.len() == count
    }

    pub fn scalar(&self, id: usize) -> u64 {
        self.scalars[id]
    }

    pub fn set_scalar(&mut self, id: usize, value: u64) {
        let old = std::mem::replace(&mut self.scalars[id], value);
        if old != value {
            self.journal.push(Entry::Scalar(id as u8, old));
        }
    }

    pub fn blob(&self, id: usize) -> &[u8] {
        self.blobs[id].bytes.as_slice()
    }

    pub fn side(&self, id: usize) -> u64 {
        self.sides[id]
    }

    pub fn set_side(&mut self, id: usize, value: u64) {
        let old = std::mem::replace(&mut self.sides[id], value);
        if old != value {
            self.journal.push(Entry::Side(id as u8, old));
        }
    }

    pub fn set_blob(&mut self, id: usize, bytes: &[u8]) {
        let blob = &mut self.blobs[id];
        if blob.bytes.as_slice() == bytes {
            return;
        }
        let old = std::mem::replace(&mut blob.bytes, bytes.to_vec());
        blob.root = None;
        self.journal.push(Entry::Blob(id as u8, old.into_boxed_slice()));
    }

    pub fn blob_root(&mut self, id: usize) -> [u8; 32] {
        let blob = &mut self.blobs[id];
        match blob.root {
            Some(root) => root,
            None => {
                let root = match self.forms.schema.root(blob.form, blob.bytes.as_slice()) {
                    Some(root) => root,
                    None => [0u8; 32],
                };
                blob.root = Some(root);
                root
            }
        }
    }

    pub fn numbers(&self, id: usize) -> &[u64] {
        self.numbers[id].column.as_slice()
    }

    pub fn set_number(&mut self, id: usize, index: usize, value: u64) {
        let old = self.numbers[id].column.set(index, value);
        if old != value {
            self.journal.push(Entry::Number(id as u8, index as u32, old));
        }
    }

    pub fn push_number(&mut self, id: usize, value: u64) -> bool {
        if self.numbers[id].column.len() >= INDEX_LIMIT {
            return false;
        }
        self.numbers[id].column.push(value);
        self.journal.push(Entry::NumberPush(id as u8));
        true
    }

    pub fn swap_numbers(&mut self, id: usize, values: Vec<u64>) {
        let old = self.numbers[id].column.swap_all_on(values, self.threads);
        self.journal.push(Entry::NumberSwap(id as u8, Box::new(old)));
    }

    pub fn flags(&self, id: usize) -> &[u8] {
        self.flags[id].column.as_slice()
    }

    pub fn set_flag(&mut self, id: usize, index: usize, value: u8) {
        let old = self.flags[id].column.set(index, value);
        if old != value {
            self.journal.push(Entry::Flag(id as u8, index as u32, old));
        }
    }

    pub fn set_flags(&mut self, id: usize, indices: &[u32], values: &[u8]) -> bool {
        let column = &mut self.flags[id].column;
        if indices.len() != values.len() {
            return false;
        }
        let len = column.len();
        let mut at: usize = 0;
        while at < indices.len() {
            if indices[at] as usize >= len {
                return false;
            }
            at += 1;
        }
        let mut before = FlagsBefore { indices: Vec::with_capacity(indices.len()), values: Vec::with_capacity(indices.len()) };
        at = 0;
        while at < indices.len() {
            let old = column.set(indices[at] as usize, values[at]);
            if old != values[at] {
                before.indices.push(indices[at]);
                before.values.push(old);
            }
            at += 1;
        }
        if !before.indices.is_empty() {
            self.journal.push(Entry::Flags(id as u8, Box::new(before)));
        }
        true
    }

    pub fn push_flag(&mut self, id: usize, value: u8) -> bool {
        if self.flags[id].column.len() >= INDEX_LIMIT {
            return false;
        }
        self.flags[id].column.push(value);
        self.journal.push(Entry::FlagPush(id as u8));
        true
    }

    fn shape_of(&self, wanted: Place, each: u64) -> Shape {
        let fields = state_fields(self.forms.as_ref());
        let mut at: usize = 0;
        while at < self.layout.len() {
            if self.layout[at] == wanted {
                if let Some(frame) = frame(&self.forms.schema, fields[at], each) {
                    return frame.shape;
                }
            }
            at += 1;
        }
        Shape::Fixed { depth: 0 }
    }

    pub fn turn_participation_over(&mut self) {
        let shape = self.shape_of(Place::Flags(place::flags::CURRENT_PARTICIPATION), 32);
        let len = self.flags[place::flags::CURRENT_PARTICIPATION].column.len();
        let current = std::mem::replace(&mut self.flags[place::flags::CURRENT_PARTICIPATION].column, ByteColumn::zeroed(shape, len));
        let previous = std::mem::replace(&mut self.flags[place::flags::PREVIOUS_PARTICIPATION].column, current);
        self.journal.push(Entry::Turnover(Box::new(previous)));
    }

    pub fn roots(&self, id: usize) -> &[[u8; 32]] {
        self.roots[id].column.as_slice()
    }

    pub fn set_root(&mut self, id: usize, index: usize, value: [u8; 32]) {
        let old = self.roots[id].column.set(index, value);
        if old != value {
            self.journal.push(Entry::Root(id as u8, index as u32, Box::new(old)));
        }
    }

    pub fn push_root(&mut self, id: usize, value: [u8; 32]) -> bool {
        if self.roots[id].column.len() >= INDEX_LIMIT {
            return false;
        }
        self.roots[id].column.push(value);
        self.journal.push(Entry::RootPush(id as u8));
        true
    }

    pub fn record_count(&self, id: usize) -> usize {
        self.records[id].len()
    }

    pub fn record(&self, id: usize, index: usize) -> &[u8] {
        self.records[id].get(index)
    }

    pub fn record_bytes(&self, id: usize) -> &[u8] {
        self.records[id].as_bytes()
    }

    pub fn record_width(&self, id: usize) -> usize {
        self.records[id].width()
    }

    pub fn set_record(&mut self, id: usize, index: usize, record: &[u8]) {
        if self.records[id].get(index) == record {
            return;
        }
        let old = self.records[id].set(index, record);
        self.journal.push(Entry::Record(id as u8, index as u32, old.into_boxed_slice()));
    }

    pub fn push_record(&mut self, id: usize, record: &[u8]) -> bool {
        if self.records[id].len() >= INDEX_LIMIT || record.len() != self.records[id].width() {
            return false;
        }
        self.records[id].push(record);
        self.journal.push(Entry::RecordPush(id as u8));
        true
    }

    pub fn replace_records(&mut self, id: usize, bytes: Vec<u8>) -> bool {
        let width = self.records[id].width();
        if bytes.len() % width != 0 || bytes.len() / width >= INDEX_LIMIT {
            return false;
        }
        let old = self.records[id].replace(bytes);
        self.journal.push(Entry::RecordAll(id as u8, old.into_boxed_slice()));
        true
    }

    pub fn drop_front_records(&mut self, id: usize, count: usize, added: &[u8]) -> bool {
        let width = self.records[id].width();
        if added.len() % width != 0 {
            return false;
        }
        if count == 0 && added.is_empty() {
            return true;
        }
        let old = self.records[id].drop_front(&self.forms.schema, count, added);
        self.journal.push(Entry::RecordAll(id as u8, old.into_boxed_slice()));
        true
    }

    pub fn validator_count(&self) -> usize {
        self.validators.len()
    }

    pub fn validator(&self, index: usize) -> Validator {
        self.validators.get(index)
    }

    pub fn pubkeys(&self) -> &[[u8; 48]] {
        self.validators.pubkeys()
    }

    pub fn credentials(&self) -> &[[u8; 32]] {
        self.validators.credentials()
    }

    pub fn effective_balances(&self) -> &[u64] {
        self.validators.effective_balances()
    }

    pub fn slashed(&self) -> &[u8] {
        self.validators.slashed()
    }

    pub fn epoch_of(&self, column: usize, index: usize) -> u64 {
        self.validators.epoch(column, index)
    }

    pub fn find_validator(&mut self, key: &[u8; 48]) -> Option<usize> {
        self.validators.find(key)
    }

    pub fn point(&mut self, index: usize) -> Option<G1Affine> {
        self.validators.point(index)
    }

    pub fn held_point(&self, index: usize) -> Option<G1Affine> {
        self.validators.held_point(index)
    }

    pub fn warm_points(&mut self, wanted: &[u32]) {
        self.validators.warm_points(wanted, self.threads);
    }

    pub fn set_threads(&mut self, threads: usize) {
        self.threads = if threads == 0 { 1 } else { threads };
    }

    pub fn journal_len(&self) -> usize {
        self.journal.len()
    }

    pub fn set_epoch(&mut self, column: usize, index: usize, epoch: u64) {
        let old = self.validators.set_epoch(column, index, epoch);
        if old != epoch {
            self.journal.push(Entry::ValidatorEpoch(column as u8, index as u32, old));
        }
    }

    pub fn set_effective_balance(&mut self, index: usize, value: u64) {
        let old = self.validators.set_effective_balance(index, value);
        if old != value {
            self.journal.push(Entry::ValidatorEffective(index as u32, old));
        }
    }

    pub fn set_slashed(&mut self, index: usize, value: bool) {
        let old = self.validators.set_slashed(index, value);
        if old != value {
            self.journal.push(Entry::ValidatorSlashed(index as u32, old));
        }
    }

    pub fn set_credentials(&mut self, index: usize, value: [u8; 32]) {
        let old = self.validators.set_credentials(index, value);
        if old != value {
            self.journal.push(Entry::ValidatorCredentials(index as u32, Box::new(old)));
        }
    }

    pub fn swap_effective_balances(&mut self, values: Vec<u64>) -> bool {
        if values.len() != self.validators.len() {
            return false;
        }
        let old = self.validators.swap_effective_balances(values);
        self.journal.push(Entry::EffectiveSwap(Box::new(old)));
        true
    }

    pub fn push_validator(&mut self, validator: &Validator) -> bool {
        if !self.validators.push(validator) {
            return false;
        }
        self.journal.push(Entry::ValidatorPush);
        true
    }

    pub fn mark(&self) -> usize {
        self.journal.mark()
    }

    pub fn oldest_mark(&self) -> usize {
        self.journal.floor()
    }

    pub fn forget(&mut self) {
        let mark = self.journal.mark();
        self.journal.forget_before(mark);
    }

    pub fn forget_before(&mut self, mark: usize) {
        self.journal.forget_before(mark);
    }

    pub fn undo_to(&mut self, mark: usize) -> bool {
        if mark < self.journal.floor() {
            return false;
        }
        if self.journal.mark() <= mark {
            return true;
        }
        self.generation += 1;
        while self.journal.mark() > mark {
            let entry = match self.journal.pop() {
                Some(entry) => entry,
                None => return false,
            };
            match entry {
                Entry::Scalar(id, old) => self.scalars[id as usize] = old,
                Entry::Side(id, old) => self.sides[id as usize] = old,
                Entry::Blob(id, old) => {
                    let blob = &mut self.blobs[id as usize];
                    blob.bytes = old.into_vec();
                    blob.root = None;
                }
                Entry::Number(id, index, old) => {
                    self.numbers[id as usize].column.set(index as usize, old);
                }
                Entry::NumberPush(id) => {
                    let column = &mut self.numbers[id as usize].column;
                    let len = column.len();
                    column.truncate(len - 1);
                }
                Entry::NumberSwap(id, old) => {
                    self.numbers[id as usize].column.swap_all_on(*old, self.threads);
                }
                Entry::Flag(id, index, old) => {
                    self.flags[id as usize].column.set(index as usize, old);
                }
                Entry::Flags(id, before) => {
                    let column = &mut self.flags[id as usize].column;
                    let mut at = before.indices.len();
                    while at > 0 {
                        at -= 1;
                        column.set(before.indices[at] as usize, before.values[at]);
                    }
                }
                Entry::FlagPush(id) => {
                    let column = &mut self.flags[id as usize].column;
                    let len = column.len();
                    column.truncate(len - 1);
                }
                Entry::Turnover(old) => {
                    let current = std::mem::replace(&mut self.flags[place::flags::PREVIOUS_PARTICIPATION].column, *old);
                    self.flags[place::flags::CURRENT_PARTICIPATION].column = current;
                }
                Entry::Root(id, index, old) => {
                    self.roots[id as usize].column.set(index as usize, *old);
                }
                Entry::RootPush(id) => {
                    let column = &mut self.roots[id as usize].column;
                    let len = column.len();
                    column.truncate(len - 1);
                }
                Entry::Record(id, index, old) => {
                    self.records[id as usize].set(index as usize, &old);
                }
                Entry::RecordPush(id) => {
                    let held = &mut self.records[id as usize];
                    let len = held.len();
                    held.truncate(len - 1);
                }
                Entry::RecordAll(id, old) => {
                    self.records[id as usize].replace(old.into_vec());
                }
                Entry::ValidatorPush => self.validators.pop(),
                Entry::ValidatorEpoch(column, index, old) => {
                    self.validators.set_epoch(column as usize, index as usize, old);
                }
                Entry::ValidatorEffective(index, old) => {
                    self.validators.set_effective_balance(index as usize, old);
                }
                Entry::ValidatorSlashed(index, old) => {
                    self.validators.set_slashed(index as usize, old);
                }
                Entry::ValidatorCredentials(index, old) => {
                    self.validators.set_credentials(index as usize, *old);
                }
                Entry::EffectiveSwap(old) => {
                    self.validators.swap_effective_balances(*old);
                }
                Entry::Upgrade(old) => {
                    let mut earlier = *old;
                    std::mem::swap(self, &mut earlier);
                    self.journal = std::mem::replace(&mut earlier.journal, Journal::new());
                    self.generation = earlier.generation;
                }
            }
        }
        true
    }

    pub fn upgraded(&mut self, mut next: BeaconState) {
        next.journal = std::mem::replace(&mut self.journal, Journal::new());
        next.generation = self.generation + 1;
        std::mem::swap(self, &mut next);
        self.journal.push(Entry::Upgrade(Box::new(next)));
    }
}
