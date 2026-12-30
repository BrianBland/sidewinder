use evm::AccountInfo;
use evm::Address;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::AccountWrite;
use json::Writer;
use keyed::lawful::HashMap;
use sched::StateReader;
use u256::U256;

use crate::lookups::Lookups;
use crate::options::Prestate;
use crate::words::put_word;
use crate::words::quantity;

pub struct Outcome<'a> {
    pub writes: &'a [AccountWrite],
    pub codes: &'a [(B256, Vec<u8>)],
}

struct Missing;

struct After<'a, R> {
    reader: &'a R,
    outcome: &'a Outcome<'a>,
    places: HashMap<Address, usize>,
}

fn info_after(before: &AccountInfo, write: &AccountWrite) -> AccountInfo {
    AccountInfo {
        balance: write.balance.unwrap_or(before.balance),
        nonce: write.nonce.unwrap_or(before.nonce),
        code_hash: write.code.unwrap_or(before.code_hash),
    }
}

impl<'a, R: StateReader> After<'a, R> {
    fn new(reader: &'a R, outcome: &'a Outcome<'a>) -> After<'a, R> {
        let mut places = HashMap::default();
        for (at, write) in outcome.writes.iter().enumerate() {
            places.insert(write.address, at);
        }
        After { reader, outcome, places }
    }

    fn before(&self, address: &Address) -> Result<AccountInfo, Missing> {
        match self.reader.account(address) {
            Some(info) => Ok(info.unwrap_or(AccountInfo::EMPTY)),
            None => Err(Missing),
        }
    }

    fn write(&self, address: &Address) -> Option<&'a AccountWrite> {
        self.places.get(address).and_then(|at| self.outcome.writes.get(*at))
    }

    fn code(&self, hash: &B256) -> Result<Vec<u8>, Missing> {
        if *hash == KECCAK_EMPTY {
            return Ok(Vec::new());
        }
        for (held, code) in self.outcome.codes.iter() {
            if held == hash {
                return Ok(code.clone());
            }
        }
        self.reader.code(hash).ok_or(Missing)
    }

    fn slots(&self, address: &Address, keys: &[U256]) -> Result<Vec<(U256, U256)>, Missing> {
        let mut slots = Vec::with_capacity(keys.len());
        for key in keys.iter() {
            slots.push((*key, self.reader.storage(address, key).ok_or(Missing)?));
        }
        sort_slots(&mut slots);
        Ok(slots)
    }
}

fn sort_slots<T>(slots: &mut [(U256, T)]) {
    slots.sort_unstable_by(|left, right| left.0.to_be_bytes().cmp(&right.0.to_be_bytes()));
}

fn slot_after(write: Option<&AccountWrite>, key: &U256, before: U256) -> U256 {
    let Some(write) = write else {
        return before;
    };
    for slot in write.storage.iter() {
        if slot.key == *key {
            return slot.value;
        }
    }
    if write.cleared { U256::ZERO } else { before }
}

fn write_storage(writer: &mut Writer, slots: &[(U256, U256)]) {
    writer.key(b"storage");
    writer.begin_object();
    for (key, value) in slots.iter() {
        put_key(writer, key);
        crate::words::word(writer, value);
    }
    writer.end_object();
}

fn put_key(writer: &mut Writer, key: &U256) {
    let mut text = Vec::with_capacity(66);
    put_word(&mut text, key);
    if text.len() >= 2 {
        writer.key(&text[1..text.len() - 1]);
    }
}

fn put_address_key(writer: &mut Writer, address: &Address) {
    let mut text = Vec::with_capacity(42);
    hex::encode_prefixed(address, &mut text);
    writer.key(text.as_slice());
}

fn write_account(writer: &mut Writer, address: &Address, info: &AccountInfo, code: Option<&[u8]>, slots: &[(U256, U256)]) {
    put_address_key(writer, address);
    writer.begin_object();
    writer.key(b"balance");
    quantity(writer, &info.balance);
    if let Some(code) = code {
        writer.key(b"code");
        writer.hex_bytes(code);
    }
    if info.has_code() {
        writer.key(b"codeHash");
        writer.hex_bytes(&info.code_hash);
    }
    if info.nonce != 0 {
        writer.key(b"nonce");
        writer.number_u64(info.nonce);
    }
    if !slots.is_empty() {
        write_storage(writer, slots);
    }
    writer.end_object();
}

fn by_address(lookups: &Lookups) -> Vec<usize> {
    let mut order: Vec<usize> = (0..lookups.accounts.len()).collect();
    order.sort_unstable_by(|left, right| lookups.accounts.get(*left).map(|a| &a.0).cmp(&lookups.accounts.get(*right).map(|a| &a.0)));
    order
}

struct Change {
    address: Address,
    before: AccountInfo,
    after: AccountInfo,
    deleted: bool,
    pre: Vec<(U256, U256)>,
    post: Vec<(U256, U256)>,
}

fn change_of<R: StateReader>(after: &After<R>, lookups: &Lookups, place: usize, options: &Prestate) -> Result<Option<Change>, Missing> {
    let Some((address, keys)) = lookups.accounts.get(place) else {
        return Ok(None);
    };
    let before = after.before(address)?;
    let slots = if options.disable_storage { Vec::new() } else { after.slots(address, keys.as_slice())? };
    if lookups.deleted.contains(address) {
        return Ok(Some(Change { address: *address, before, after: before, deleted: true, pre: slots, post: Vec::new() }));
    }
    let write = after.write(address);
    let now = write.map_or(before, |write| info_after(&before, write));
    let mut pre = Vec::new();
    let mut post = Vec::new();
    let mut modified = now != before || now.is_empty();
    for (key, value) in slots.iter() {
        let new = slot_after(write, key, *value);
        if new == *value {
            continue;
        }
        modified = true;
        if !value.is_zero() {
            pre.push((*key, *value));
        }
        if !new.is_zero() {
            post.push((*key, new));
        }
    }
    Ok(if modified { Some(Change { address: *address, before, after: now, deleted: false, pre, post }) } else { None })
}

fn shown_code<R: StateReader>(after: &After<R>, info: &AccountInfo, options: &Prestate) -> Result<Option<Vec<u8>>, Missing> {
    if options.disable_code || !info.has_code() {
        return Ok(None);
    }
    Ok(Some(after.code(&info.code_hash)?))
}

fn prestate<R: StateReader>(writer: &mut Writer, after: &After<R>, lookups: &Lookups, options: &Prestate, most: usize) -> Result<(), Missing> {
    writer.begin_object();
    for place in by_address(lookups) {
        let Some((address, keys)) = lookups.accounts.get(place) else {
            continue;
        };
        let info = after.before(address)?;
        if info.is_empty() && !options.include_empty {
            continue;
        }
        let code = shown_code(after, &info, options)?;
        let slots = if options.disable_storage { Vec::new() } else { after.slots(address, keys.as_slice())? };
        write_account(writer, address, &info, code.as_deref(), slots.as_slice());
        if writer.buf.len() > most {
            break;
        }
    }
    writer.end_object();
    Ok(())
}

fn write_post<R: StateReader>(writer: &mut Writer, after: &After<R>, change: &Change, options: &Prestate) -> Result<(), Missing> {
    put_address_key(writer, &change.address);
    writer.begin_object();
    if change.after.balance != change.before.balance {
        writer.key(b"balance");
        quantity(writer, &change.after.balance);
    }
    if change.after.code_hash != change.before.code_hash {
        if !options.disable_code {
            writer.key(b"code");
            writer.hex_bytes(after.code(&change.after.code_hash)?.as_slice());
        }
        writer.key(b"codeHash");
        writer.hex_bytes(&change.after.code_hash);
    } else if change.after.is_empty() {
        writer.key(b"codeHash");
        writer.hex_bytes(&[0u8; 32]);
    }
    if change.after.nonce != change.before.nonce && change.after.nonce != 0 {
        writer.key(b"nonce");
        writer.number_u64(change.after.nonce);
    }
    if !change.post.is_empty() {
        write_storage(writer, change.post.as_slice());
    }
    writer.end_object();
    Ok(())
}

fn difference<R: StateReader>(writer: &mut Writer, after: &After<R>, lookups: &Lookups, options: &Prestate, most: usize) -> Result<(), Missing> {
    let mut changes = Vec::new();
    for place in by_address(lookups) {
        if let Some(change) = change_of(after, lookups, place, options)? {
            changes.push(change);
        }
    }
    writer.begin_object();
    writer.key(b"post");
    writer.begin_object();
    for change in changes.iter() {
        if !change.deleted {
            write_post(writer, after, change, options)?;
        }
        if writer.buf.len() > most {
            break;
        }
    }
    writer.end_object();
    writer.key(b"pre");
    writer.begin_object();
    for change in changes.iter() {
        if change.before.is_empty() {
            continue;
        }
        let code = shown_code(after, &change.before, options)?;
        write_account(writer, &change.address, &change.before, code.as_deref(), change.pre.as_slice());
        if writer.buf.len() > most {
            break;
        }
    }
    writer.end_object();
    writer.end_object();
    Ok(())
}

pub fn write_prestate<R: StateReader>(writer: &mut Writer, reader: &R, outcome: &Outcome, lookups: &Lookups, options: &Prestate, most: usize) -> bool {
    let after = After::new(reader, outcome);
    let done = if options.diff { difference(writer, &after, lookups, options, most) } else { prestate(writer, &after, lookups, options, most) };
    done.is_ok()
}

fn write_mark<F: Fn(&mut Writer, bool)>(writer: &mut Writer, was: bool, is: bool, equal: bool, put: F) {
    if was && is && equal {
        writer.string(b"=");
        return;
    }
    writer.begin_object();
    if !was {
        writer.key(b"+");
        put(writer, true);
    } else if !is {
        writer.key(b"-");
        put(writer, false);
    } else {
        writer.key(b"*");
        writer.begin_object();
        writer.key(b"from");
        put(writer, false);
        writer.key(b"to");
        put(writer, true);
        writer.end_object();
    }
    writer.end_object();
}

fn state_diff<R: StateReader>(writer: &mut Writer, after: &After<R>, most: usize) -> Result<(), Missing> {
    let mut order: Vec<usize> = (0..after.outcome.writes.len()).collect();
    order.sort_unstable_by(|left, right| after.outcome.writes.get(*left).map(|w| &w.address).cmp(&after.outcome.writes.get(*right).map(|w| &w.address)));
    writer.begin_object();
    for at in order {
        let Some(write) = after.outcome.writes.get(at) else {
            continue;
        };
        let old = after.before(&write.address)?;
        let new = info_after(&old, write);
        let (was, is) = (!old.is_empty(), !new.is_empty());
        if !was && !is {
            continue;
        }
        let mut slots: Vec<(U256, (U256, U256))> = Vec::new();
        if is {
            for slot in write.storage.iter() {
                let value = after.reader.storage(&write.address, &slot.key).ok_or(Missing)?;
                if value != slot.value {
                    slots.push((slot.key, (value, slot.value)));
                }
            }
        }
        if old == new && slots.is_empty() {
            continue;
        }
        sort_slots(&mut slots);
        put_address_key(writer, &write.address);
        writer.begin_object();
        writer.key(b"balance");
        write_mark(writer, was, is, old.balance == new.balance, |writer, now| quantity(writer, if now { &new.balance } else { &old.balance }));
        let same = old.code_hash == new.code_hash;
        let was_code = if was && !(same && is) { after.code(&old.code_hash)? } else { Vec::new() };
        let is_code = if is && !(same && was) { after.code(&new.code_hash)? } else { Vec::new() };
        writer.key(b"code");
        write_mark(writer, was, is, same, |writer, now| writer.hex_bytes(if now { is_code.as_slice() } else { was_code.as_slice() }));
        writer.key(b"nonce");
        write_mark(writer, was, is, old.nonce == new.nonce, |writer, now| writer.quantity_u64(if now { new.nonce } else { old.nonce }));
        writer.key(b"storage");
        writer.begin_object();
        for (key, (from, to)) in slots.iter() {
            put_key(writer, key);
            write_mark(writer, was, is, false, |writer, now| crate::words::word(writer, if now { to } else { from }));
        }
        writer.end_object();
        writer.end_object();
        if writer.buf.len() > most {
            break;
        }
    }
    writer.end_object();
    Ok(())
}

pub fn write_state_diff<R: StateReader>(writer: &mut Writer, reader: &R, outcome: &Outcome, most: usize) -> bool {
    state_diff(writer, &After::new(reader, outcome), most).is_ok()
}
