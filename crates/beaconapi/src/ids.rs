use beaconjson::text::decimal;
use beaconjson::text::hex_into;

use crate::ask::same;

pub const STATUSES: [&str; 9] = ["pending_initialized", "pending_queued", "active_ongoing", "active_exiting", "active_slashed", "exited_unslashed", "exited_slashed", "withdrawal_possible", "withdrawal_done"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Head,
    Genesis,
    Finalized,
    Justified,
    Root([u8; 32]),
    Slot(u64),
    BadRoot,
    Bad,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ValidatorId {
    Index(u64),
    Key([u8; 48]),
}

fn marked(text: &[u8]) -> bool {
    text.len() >= 2 && text[0] == b'0' && text[1] == b'x'
}

fn digits(text: &[u8]) -> bool {
    let mut at: usize = 0;
    while at < text.len() {
        if text[at] < b'0' || text[at] > b'9' {
            return false;
        }
        at += 1;
    }
    true
}

pub fn place(id: &[u8]) -> Place {
    if same(id, b"head") {
        return Place::Head;
    }
    if same(id, b"genesis") {
        return Place::Genesis;
    }
    if same(id, b"finalized") {
        return Place::Finalized;
    }
    if same(id, b"justified") {
        return Place::Justified;
    }
    if marked(id) {
        return match beaconjson::query::root_of(id) {
            Some(root) => Place::Root(root),
            None => Place::BadRoot,
        };
    }
    if id.is_empty() || id[0] < b'0' || id[0] > b'9' {
        return Place::Bad;
    }
    match decimal(id) {
        Some(slot) => Place::Slot(slot),
        None => Place::Bad,
    }
}

pub fn validator_id(text: &[u8]) -> Option<ValidatorId> {
    if marked(text) {
        if text.len() != 98 {
            return None;
        }
        let mut held: Vec<u8> = Vec::with_capacity(48);
        if !hex_into(text, &mut held) || held.len() != 48 {
            return None;
        }
        let mut key = [0u8; 48];
        key.copy_from_slice(held.as_slice());
        return Some(ValidatorId::Key(key));
    }
    if text.is_empty() || !digits(text) {
        return None;
    }
    match decimal(text) {
        Some(index) => Some(ValidatorId::Index(index)),
        None => None,
    }
}

pub fn status_mask(text: &[u8]) -> Option<u16> {
    if same(text, b"active") {
        return Some(0b0_0001_1100);
    }
    if same(text, b"pending") {
        return Some(0b0_0000_0011);
    }
    if same(text, b"exited") {
        return Some(0b0_0110_0000);
    }
    if same(text, b"withdrawal") {
        return Some(0b1_1000_0000);
    }
    let mut at: usize = 0;
    while at < STATUSES.len() {
        if same(STATUSES[at].as_bytes(), text) {
            return Some(1 << at);
        }
        at += 1;
    }
    None
}
