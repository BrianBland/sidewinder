use std::sync::Arc;

use beacon::config::Network;
use beacon::schema::Kind;
use beacon::schema::Schema;
use beacon::schema::TypeId;

use crate::blank::fields_of;
use crate::blank::zero;
use crate::bytes::put_u64;
use crate::bytes::u64_at;
use crate::config::Config;
use crate::config::Fork;
use crate::forms::Forms;
use crate::forms::VALIDATOR_BYTES;
use crate::journal::Journal;
use crate::place;
use crate::place::Place;
use crate::preset::MINIMAL;
use crate::state::BeaconState;
use crate::validators::FAR;
use crate::validators::Validator;

struct Dice {
    state: u64,
}

impl Dice {
    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 { 0 } else { (self.next() % bound as u64) as usize }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(len);
        while out.len() < len {
            out.push(self.next() as u8);
        }
        out
    }
}

fn container(schema: &Schema, id: TypeId, parts: &[Vec<u8>]) -> Vec<u8> {
    crate::blank::container(schema, id, parts).expect("as many parts as the container has fields")
}

struct Model {
    fields: Vec<Vec<u8>>,
    sides: [u64; place::side::COUNT],
}

impl Model {
    fn copy(&self) -> Model {
        Model { fields: self.fields.clone(), sides: self.sides }
    }
}

struct Bench {
    forms: Arc<Forms>,
    layout: Vec<Place>,
    kinds: Vec<TypeId>,
    state: BeaconState,
    model: Model,
    marks: Vec<(usize, Model)>,
    dice: Dice,
}

fn listed(schema: &Schema, id: TypeId) -> bool {
    matches!(schema.kind(id), Kind::List(_, _) | Kind::ProgressiveList(_, _))
}

impl Bench {
    fn new(fork: Fork, seed: u64) -> Bench {
        let forms = Arc::new(Forms::new(&MINIMAL, fork));
        let kinds = fields_of(&forms.schema, forms.state);
        let mut fields: Vec<Vec<u8>> = Vec::new();
        let mut at: usize = 0;
        while at < kinds.len() {
            fields.push(zero(&forms.schema, kinds[at]));
            at += 1;
        }
        let bytes = container(&forms.schema, forms.state, fields.as_slice());
        let state = BeaconState::decode(&forms, bytes.as_slice(), 2).expect("the empty state decodes");
        Bench {
            layout: place::layout(fork),
            kinds: kinds,
            forms: forms,
            state: state,
            model: Model { fields: fields, sides: [0u64; place::side::COUNT] },
            marks: Vec::new(),
            dice: Dice { state: seed },
        }
    }

    fn agree(&mut self) {
        let bytes = container(&self.forms.schema, self.forms.state, self.model.fields.as_slice());
        assert!(self.state.encode() == bytes, "the state does not encode to the bytes of the model");
        let root = self.forms.schema.root(self.forms.state, bytes.as_slice()).expect("the model has a root");
        assert_eq!(self.state.root(), root);
        let mut id: usize = 0;
        while id < place::side::COUNT {
            assert_eq!(self.state.side(id), self.model.sides[id]);
            id += 1;
        }
    }

    fn step(&mut self) {
        let field = self.dice.below(self.layout.len());
        let schema = &self.forms.schema;
        let is_list = listed(schema, self.kinds[field]);
        let choice = self.dice.below(8);
        match self.layout[field] {
            Place::Scalar(id) => {
                let value = self.dice.next();
                self.state.set_scalar(id, value);
                self.model.fields[field] = value.to_le_bytes().to_vec();
                let which = self.dice.below(place::side::COUNT);
                let beside = self.dice.next() % 3;
                self.state.set_side(which, beside);
                self.model.sides[which] = beside;
            }
            Place::Blob(id) => {
                let mut bytes = self.model.fields[field].clone();
                if id == place::blob::JUSTIFICATION_BITS {
                    bytes[0] = (self.dice.next() & 0x0f) as u8;
                } else if bytes.len() >= 16 {
                    let at = self.dice.below(16);
                    bytes[at] = self.dice.next() as u8;
                } else {
                    return;
                }
                self.state.set_blob(id, bytes.as_slice());
                self.model.fields[field] = bytes;
            }
            Place::Numbers(id) => {
                let count = self.model.fields[field].len() / 8;
                if choice == 0 {
                    let mut values: Vec<u64> = Vec::with_capacity(count);
                    let mut bytes: Vec<u8> = Vec::with_capacity(count * 8);
                    while values.len() < count {
                        let value = if self.dice.below(2) == 0 { self.dice.next() } else { self.state.numbers(id)[values.len()] };
                        values.push(value);
                        bytes.extend_from_slice(&value.to_le_bytes());
                    }
                    self.state.swap_numbers(id, values);
                    self.model.fields[field] = bytes;
                } else if is_list && (choice < 4 || count == 0) && count < 40 {
                    let value = self.dice.next();
                    assert!(self.state.push_number(id, value));
                    self.model.fields[field].extend_from_slice(&value.to_le_bytes());
                } else if count > 0 {
                    let at = self.dice.below(count);
                    let value = self.dice.next();
                    self.state.set_number(id, at, value);
                    put_u64(self.model.fields[field].as_mut_slice(), at * 8, value);
                }
            }
            Place::Flags(id) => {
                let count = self.model.fields[field].len();
                if choice == 0 && id != place::flags::PAYLOAD_AVAILABILITY {
                    let previous = self.layout.iter().position(|held| *held == Place::Flags(place::flags::PREVIOUS_PARTICIPATION)).expect("a field");
                    let current = self.layout.iter().position(|held| *held == Place::Flags(place::flags::CURRENT_PARTICIPATION)).expect("a field");
                    self.state.turn_participation_over();
                    let len = self.model.fields[current].len();
                    self.model.fields[previous] = std::mem::replace(&mut self.model.fields[current], vec![0u8; len]);
                } else if is_list && (choice < 4 || count == 0) && count < 100 {
                    let value = self.dice.next() as u8;
                    assert!(self.state.push_flag(id, value));
                    self.model.fields[field].push(value);
                } else if count > 0 && choice % 2 == 1 {
                    let many = 1 + self.dice.below(12);
                    let mut indices: Vec<u32> = Vec::new();
                    let mut values: Vec<u8> = Vec::new();
                    for _ in 0..many {
                        let at = self.dice.below(count);
                        let value = if self.dice.below(4) == 0 { self.model.fields[field][at] } else { self.dice.next() as u8 };
                        indices.push(at as u32);
                        values.push(value);
                    }
                    assert!(self.state.set_flags(id, indices.as_slice(), values.as_slice()));
                    for (at, value) in indices.iter().zip(values.iter()) {
                        self.model.fields[field][*at as usize] = *value;
                    }
                    indices.push(count as u32);
                    values.push(1);
                    assert!(!self.state.set_flags(id, indices.as_slice(), values.as_slice()));
                    assert!(!self.state.set_flags(id, &indices[..1], &values[..0]));
                } else if count > 0 {
                    let at = self.dice.below(count);
                    let value = self.dice.next() as u8;
                    self.state.set_flag(id, at, value);
                    self.model.fields[field][at] = value;
                }
            }
            Place::Roots(id) => {
                let count = self.model.fields[field].len() / 32;
                let mut value = [0u8; 32];
                value.copy_from_slice(self.dice.bytes(32).as_slice());
                if is_list && (choice < 4 || count == 0) && count < 40 {
                    assert!(self.state.push_root(id, value));
                    self.model.fields[field].extend_from_slice(&value);
                } else if count > 0 {
                    let at = self.dice.below(count);
                    self.state.set_root(id, at, value);
                    self.model.fields[field][at * 32..at * 32 + 32].copy_from_slice(&value);
                }
            }
            Place::Records(id) => {
                let width = self.state.record_width(id);
                let count = self.model.fields[field].len() / width;
                if choice == 0 {
                    let fresh = if is_list { self.dice.below(12) } else { count };
                    let bytes = self.dice.bytes(fresh * width);
                    assert!(self.state.replace_records(id, bytes.clone()));
                    self.model.fields[field] = bytes;
                } else if choice == 1 {
                    let dropped = self.dice.below(count + 1);
                    let added = if is_list { self.dice.below(3) } else { dropped };
                    let bytes = self.dice.bytes(added * width);
                    assert!(self.state.drop_front_records(id, dropped, bytes.as_slice()));
                    let mut next = self.model.fields[field][dropped * width..].to_vec();
                    next.extend_from_slice(bytes.as_slice());
                    self.model.fields[field] = next;
                } else if is_list && (choice < 5 || count == 0) && count < 12 {
                    let bytes = self.dice.bytes(width);
                    assert!(self.state.push_record(id, bytes.as_slice()));
                    self.model.fields[field].extend_from_slice(bytes.as_slice());
                } else if count > 0 {
                    let at = self.dice.below(count);
                    let bytes = self.dice.bytes(width);
                    self.state.set_record(id, at, bytes.as_slice());
                    self.model.fields[field][at * width..(at + 1) * width].copy_from_slice(bytes.as_slice());
                }
            }
            Place::Validators => self.validator_step(field, choice),
        }
    }

    fn epoch(&mut self) -> u64 {
        match self.dice.below(4) {
            0 => FAR,
            1 => self.dice.next(),
            2 => u32::MAX as u64 - self.dice.below(4) as u64,
            _ => self.dice.below(100_000) as u64,
        }
    }

    fn validator_step(&mut self, field: usize, choice: usize) {
        let count = self.model.fields[field].len() / VALIDATOR_BYTES;
        if (choice < 2 || count == 0) && count < 60 {
            let mut made = Validator { pubkey: [0u8; 48], credentials: [0u8; 32], effective_balance: self.dice.next(), slashed: self.dice.below(2) == 1, epochs: [0u64; 4] };
            made.pubkey.copy_from_slice(self.dice.bytes(48).as_slice());
            made.credentials.copy_from_slice(self.dice.bytes(32).as_slice());
            let mut column: usize = 0;
            while column < 4 {
                made.epochs[column] = self.epoch();
                column += 1;
            }
            assert!(self.state.push_validator(&made));
            let bytes = &mut self.model.fields[field];
            bytes.extend_from_slice(&made.pubkey);
            bytes.extend_from_slice(&made.credentials);
            bytes.extend_from_slice(&made.effective_balance.to_le_bytes());
            bytes.push(made.slashed as u8);
            column = 0;
            while column < 4 {
                bytes.extend_from_slice(&made.epochs[column].to_le_bytes());
                column += 1;
            }
            assert_eq!(self.state.find_validator(&made.pubkey), Some(count));
            return;
        }
        let at = self.dice.below(count);
        let base = at * VALIDATOR_BYTES;
        match choice {
            2 => {
                let column = self.dice.below(4);
                let value = self.epoch();
                self.state.set_epoch(column, at, value);
                put_u64(self.model.fields[field].as_mut_slice(), base + 89 + column * 8, value);
                assert_eq!(self.state.epoch_of(column, at), value);
            }
            3 => {
                let value = self.dice.next();
                self.state.set_effective_balance(at, value);
                put_u64(self.model.fields[field].as_mut_slice(), base + 80, value);
            }
            4 => {
                let value = self.dice.below(2) == 1;
                self.state.set_slashed(at, value);
                self.model.fields[field][base + 88] = value as u8;
            }
            5 => {
                let mut value = [0u8; 32];
                value.copy_from_slice(self.dice.bytes(32).as_slice());
                self.state.set_credentials(at, value);
                self.model.fields[field][base + 48..base + 80].copy_from_slice(&value);
            }
            6 => {
                let mut values: Vec<u64> = Vec::with_capacity(count);
                while values.len() < count {
                    let value = if self.dice.below(2) == 0 { self.dice.next() } else { u64_at(self.model.fields[field].as_slice(), values.len() * VALIDATOR_BYTES + 80) };
                    put_u64(self.model.fields[field].as_mut_slice(), values.len() * VALIDATOR_BYTES + 80, value);
                    values.push(value);
                }
                assert!(self.state.swap_effective_balances(values));
            }
            _ => {
                let mut key = [0u8; 48];
                key.copy_from_slice(&self.model.fields[field][base..base + 48]);
                assert_eq!(self.state.find_validator(&key), Some(at));
                assert_eq!(self.state.find_validator(&[7u8; 48]), None);
            }
        }
    }

    fn walk(&mut self, steps: usize) {
        let mut done: usize = 0;
        while done < steps {
            match self.dice.below(40) {
                0 => {
                    if self.marks.len() < 6 {
                        self.marks.push((self.state.mark(), self.model.copy()));
                    }
                }
                1 => {
                    if !self.marks.is_empty() {
                        let at = self.dice.below(self.marks.len());
                        self.marks.truncate(at + 1);
                        let (mark, held) = self.marks.pop().expect("a mark");
                        assert!(self.state.undo_to(mark));
                        self.model = held;
                        self.agree();
                    }
                }
                2 => {
                    if self.marks.len() > 1 {
                        let kept = self.dice.below(self.marks.len());
                        let floor = self.marks[kept].0;
                        let old = self.state.oldest_mark();
                        self.state.forget_before(floor);
                        assert_eq!(self.state.oldest_mark(), if floor > old { floor } else { old });
                        if kept > 0 && self.marks[0].0 < self.state.oldest_mark() {
                            let before = self.state.encode();
                            assert!(!self.state.undo_to(self.marks[0].0));
                            assert!(self.state.encode() == before);
                        }
                        self.marks.drain(..kept);
                    }
                }
                3 => self.agree(),
                _ => self.step(),
            }
            done += 1;
        }
        self.agree();
        while let Some((mark, held)) = self.marks.pop() {
            assert!(self.state.undo_to(mark));
            self.model = held;
            self.agree();
        }
    }
}

#[test]
fn columns_with_undo_agree_with_plain_vectors_in_fulu() {
    let mut bench = Bench::new(Fork::Fulu, 0x9e37_79b9_7f4a_7c15);
    bench.agree();
    bench.walk(6000);
}

#[test]
fn columns_with_undo_agree_with_plain_vectors_in_gloas() {
    let mut bench = Bench::new(Fork::Gloas, 0x2545_f491_4f6c_dd1d);
    bench.agree();
    bench.walk(6000);
}

#[test]
fn a_wrong_model_is_noticed() {
    let mut bench = Bench::new(Fork::Gloas, 5);
    bench.walk(200);
    let slot = bench.layout.iter().position(|held| *held == Place::Scalar(place::scalar::SLOT)).expect("a slot");
    bench.model.fields[slot][0] ^= 1;
    let bytes = container(&bench.forms.schema, bench.forms.state, bench.model.fields.as_slice());
    assert!(bench.state.encode() != bytes);
    assert_ne!(Some(bench.state.root()), bench.forms.schema.root(bench.forms.state, bytes.as_slice()));
}

#[test]
fn journal_keeps_marks_when_its_start_is_forgotten() {
    let mut dice = Dice { state: 77 };
    let mut journal: Journal<u64> = Journal::new();
    let mut model: Vec<u64> = Vec::new();
    let mut floor: usize = 0;
    let mut round: usize = 0;
    while round < 200_000 {
        match dice.below(16) {
            0 => {
                let mark = floor + dice.below(model.len() + 1);
                journal.forget_before(mark);
                model.drain(..mark - floor);
                floor = mark;
            }
            1 | 2 | 3 | 4 | 5 => {
                assert_eq!(journal.pop(), model.pop());
            }
            _ => {
                let value = dice.next();
                journal.push(value);
                model.push(value);
            }
        }
        assert_eq!(journal.len(), model.len());
        assert_eq!(journal.floor(), floor);
        assert_eq!(journal.mark(), floor + model.len());
        round += 1;
    }
    journal.forget_before(usize::MAX);
    assert!(journal.is_empty());
    assert_eq!(journal.mark(), floor + model.len());
    assert_eq!(journal.pop(), None);
}

#[test]
fn config_of_a_network_has_its_forks_and_the_same_preset() {
    let networks = [Network::mainnet(), Network::sepolia(), Network::hoodi()];
    let mut at: usize = 0;
    while at < networks.len() {
        let network = &networks[at];
        let config = Config::of(network).expect("a known preset");
        assert_eq!(config.preset.slots_per_epoch, network.preset.slots_per_epoch);
        assert_eq!(config.preset.epochs_per_sync_committee_period, network.preset.epochs_per_period);
        assert_eq!(config.preset.sync_committee_size, network.preset.committee_size as u64);
        assert_eq!(config.preset.max_committees_per_slot, network.preset.committees_per_slot as u64);
        assert_eq!(config.preset.max_withdrawals_per_payload, network.preset.withdrawals_per_payload);
        assert_eq!(config.preset.ptc_size, network.preset.timeliness_committee_size as u64);
        assert_eq!(config.genesis_fork_version, network.forks[0].version);
        assert_eq!(config.fulu_fork_epoch, network.forks[6].epoch);
        assert_eq!(config.gloas_fork_version, network.forks[7].version);
        assert_eq!(config.gloas_fork_epoch, network.forks[7].epoch);
        assert_eq!(config.slot_duration_ms, network.slot_ms);
        let mut entry: usize = 0;
        while entry < network.blob_schedule.len() {
            assert_eq!(config.max_blobs_per_block(network.blob_schedule[entry].epoch), network.blob_schedule[entry].blobs);
            entry += 1;
        }
        at += 1;
    }
    let mut minimal = Network::mainnet();
    minimal.preset = beacon::config::MINIMAL_PRESET;
    assert_eq!(Config::of(&minimal).expect("the minimal preset").preset, MINIMAL);
    let mut odd = Network::mainnet();
    odd.preset.slots_per_epoch = 16;
    assert!(Config::of(&odd).is_none());
    let mut short = Network::mainnet();
    short.forks.pop();
    assert!(Config::of(&short).is_none());
}

#[test]
fn the_testnets_have_their_own_fork_versions_epochs_and_blob_limits() {
    let sepolia = Config::of(&Network::sepolia()).expect("the mainnet preset");
    assert_eq!(sepolia.genesis_fork_version, [0x90, 0, 0, 0x69]);
    assert_eq!(sepolia.altair_fork_version, [0x90, 0, 0, 0x70]);
    assert_eq!(sepolia.bellatrix_fork_version, [0x90, 0, 0, 0x71]);
    assert_eq!(sepolia.capella_fork_version, [0x90, 0, 0, 0x72]);
    assert_eq!(sepolia.deneb_fork_version, [0x90, 0, 0, 0x73]);
    assert_eq!(sepolia.electra_fork_version, [0x90, 0, 0, 0x74]);
    assert_eq!(sepolia.fulu_fork_version, [0x90, 0, 0, 0x75]);
    assert_eq!(sepolia.gloas_fork_version, [0x90, 0, 0, 0x76]);
    assert_eq!(
        [sepolia.altair_fork_epoch, sepolia.bellatrix_fork_epoch, sepolia.capella_fork_epoch, sepolia.deneb_fork_epoch, sepolia.electra_fork_epoch, sepolia.fulu_fork_epoch, sepolia.gloas_fork_epoch],
        [50, 100, 56_832, 132_608, 222_464, 272_640, 353_024]
    );
    assert_eq!(sepolia.max_blobs_per_block(274_175), 9);
    assert_eq!(sepolia.max_blobs_per_block(274_176), 15);
    assert_eq!(sepolia.max_blobs_per_block(275_712), 21);
    let hoodi = Config::of(&Network::hoodi()).expect("the mainnet preset");
    assert_eq!(hoodi.genesis_fork_version, [0x10, 0, 0x09, 0x10]);
    assert_eq!(hoodi.altair_fork_version, [0x20, 0, 0x09, 0x10]);
    assert_eq!(hoodi.bellatrix_fork_version, [0x30, 0, 0x09, 0x10]);
    assert_eq!(hoodi.capella_fork_version, [0x40, 0, 0x09, 0x10]);
    assert_eq!(hoodi.deneb_fork_version, [0x50, 0, 0x09, 0x10]);
    assert_eq!(hoodi.electra_fork_version, [0x60, 0, 0x09, 0x10]);
    assert_eq!(hoodi.fulu_fork_version, [0x70, 0, 0x09, 0x10]);
    assert_eq!(hoodi.gloas_fork_version, [0x80, 0, 0x09, 0x10]);
    assert_eq!(
        [hoodi.altair_fork_epoch, hoodi.bellatrix_fork_epoch, hoodi.capella_fork_epoch, hoodi.deneb_fork_epoch, hoodi.electra_fork_epoch, hoodi.fulu_fork_epoch, hoodi.gloas_fork_epoch],
        [0, 0, 0, 0, 2_048, 50_688, 143_616]
    );
    assert_eq!(hoodi.max_blobs_per_block(52_479), 9);
    assert_eq!(hoodi.max_blobs_per_block(52_480), 15);
    assert_eq!(hoodi.max_blobs_per_block(54_016), 21);
    let mainnet = Config::mainnet();
    assert_eq!(sepolia.ejection_balance, mainnet.ejection_balance);
    assert_eq!(hoodi.inactivity_score_bias, mainnet.inactivity_score_bias);
    assert_eq!(hoodi.slot_duration_ms, mainnet.slot_duration_ms);
}

#[test]
fn a_blank_state_has_no_validators_and_the_root_of_its_zero_bytes() {
    for fork in [Fork::Fulu, Fork::Gloas] {
        let forms = Arc::new(Forms::new(&MINIMAL, fork));
        let mut state = crate::blank(&forms, 1).expect("a blank state");
        let bytes = zero(&forms.schema, forms.state);
        assert_eq!(state.validator_count(), 0);
        assert!(state.consistent());
        assert_eq!(state.encode(), bytes);
        assert_eq!(Some(state.root()), forms.schema.root(forms.state, bytes.as_slice()));
    }
}
