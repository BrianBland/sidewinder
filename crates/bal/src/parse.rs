use evm::Address;
use rlp::ListCursor;
use rlp::Rlp;
use u256::U256;

use crate::list::AccountEntry;
use crate::list::Bal;
use crate::list::Code;
use crate::list::Range;
use crate::list::SlotEntry;

pub const GAS_PER_ITEM: u64 = 2_000;
const GAS_PER_BYTE: u64 = 16;
const SPARE_BYTES: u64 = 1_048_576;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BalError {
    TooLong,
    TooManyItems,
    Encoding,
    AddressOrder,
    SlotOrder,
    IndexOrder,
    IndexRange,
    SlotReadAndChanged,
    SlotWithoutChange,
}

fn list_of<'a>(item: Option<Result<Rlp<'a>, rlp::Error>>) -> Result<ListCursor<'a>, BalError> {
    match item {
        Some(Ok(item)) => match item.items() {
            Ok(items) => Ok(items),
            Err(_) => Err(BalError::Encoding),
        },
        _ => Err(BalError::Encoding),
    }
}

fn number_of(item: Option<Result<Rlp, rlp::Error>>) -> Result<u64, BalError> {
    match item {
        Some(Ok(item)) => match item.as_u64() {
            Ok(number) => Ok(number),
            Err(_) => Err(BalError::Encoding),
        },
        _ => Err(BalError::Encoding),
    }
}

fn word_in(item: &Rlp) -> Result<U256, BalError> {
    match item.as_u256_bytes() {
        Ok(bytes) => Ok(U256::from_be_bytes(&bytes)),
        Err(_) => Err(BalError::Encoding),
    }
}

fn word_of(item: Option<Result<Rlp, rlp::Error>>) -> Result<U256, BalError> {
    match item {
        Some(Ok(item)) => word_in(&item),
        _ => Err(BalError::Encoding),
    }
}

fn finished(cursor: &ListCursor) -> Result<(), BalError> {
    if cursor.is_done() { Ok(()) } else { Err(BalError::Encoding) }
}

struct Steps {
    last: u32,
    before: Option<u32>,
}

impl Steps {
    fn new(last: u32) -> Steps {
        Steps { last, before: None }
    }

    fn take(&mut self, item: Option<Result<Rlp, rlp::Error>>) -> Result<u32, BalError> {
        let number = number_of(item)?;
        if number > self.last as u64 {
            return Err(BalError::IndexRange);
        }
        let index = number as u32;
        if self.before.is_some_and(|before| before >= index) {
            return Err(BalError::IndexOrder);
        }
        self.before = Some(index);
        Ok(index)
    }
}

fn read_only_and_changed(slots: &[SlotEntry], reads: &[U256]) -> bool {
    let mut slot: usize = 0;
    let mut read: usize = 0;
    while slot < slots.len() && read < reads.len() {
        if slots[slot].key == reads[read] {
            return true;
        }
        if slots[slot].key.lt(reads[read]) {
            slot += 1;
        } else {
            read += 1;
        }
    }
    false
}

pub(crate) fn parse<'a>(raw: &'a [u8], transactions: usize, gas_limit: u64) -> Result<Bal<'a>, BalError> {
    if raw.len() as u64 > (gas_limit / GAS_PER_BYTE).saturating_add(SPARE_BYTES) {
        return Err(BalError::TooLong);
    }
    if transactions >= (u32::MAX as usize) - 1 {
        return Err(BalError::IndexRange);
    }
    let last = transactions as u32 + 1;
    let most = gas_limit / GAS_PER_ITEM;
    let whole = match rlp::decode_exact(raw) {
        Ok(whole) => whole,
        Err(_) => return Err(BalError::Encoding),
    };
    let mut accounts = match whole.items() {
        Ok(accounts) => accounts,
        Err(_) => return Err(BalError::Encoding),
    };
    let mut bal = Bal::empty(last);
    let mut items: u64 = 0;
    loop {
        let entry = match accounts.next() {
            None => break,
            Some(entry) => entry,
        };
        let mut fields = list_of(Some(entry))?;
        let address: Address = match fields.next() {
            Some(Ok(item)) => match item.as_address() {
                Ok(address) => address,
                Err(_) => return Err(BalError::Encoding),
            },
            _ => return Err(BalError::Encoding),
        };
        if bal.accounts.last().is_some_and(|before| before.address >= address) {
            return Err(BalError::AddressOrder);
        }
        items += 1;
        let slots_from = bal.slots.len();
        let mut slots = list_of(fields.next())?;
        while !slots.is_done() {
            let mut pair = list_of(slots.next())?;
            let key = word_of(pair.next())?;
            if bal.slots.len() != slots_from && !bal.slots[bal.slots.len() - 1].key.lt(key) {
                return Err(BalError::SlotOrder);
            }
            let from = bal.values.len();
            let mut changes = list_of(pair.next())?;
            finished(&pair)?;
            let mut steps = Steps::new(last);
            while !changes.is_done() {
                let mut change = list_of(changes.next())?;
                let index = steps.take(change.next())?;
                let value = word_of(change.next())?;
                finished(&change)?;
                bal.values.push((index, value));
                bal.weights[index as usize] += 1;
            }
            if bal.values.len() == from {
                return Err(BalError::SlotWithoutChange);
            }
            bal.slots.push(SlotEntry { key, values: Range::of(from, bal.values.len()) });
            items += 1;
            if items > most {
                return Err(BalError::TooManyItems);
            }
        }
        let reads_from = bal.reads.len();
        let mut reads = list_of(fields.next())?;
        while !reads.is_done() {
            let key = word_of(reads.next())?;
            if bal.reads.len() != reads_from && !bal.reads[bal.reads.len() - 1].lt(key) {
                return Err(BalError::SlotOrder);
            }
            bal.reads.push(key);
            items += 1;
            if items > most {
                return Err(BalError::TooManyItems);
            }
        }
        if read_only_and_changed(&bal.slots[slots_from..], &bal.reads[reads_from..]) {
            return Err(BalError::SlotReadAndChanged);
        }
        let balances_from = bal.balances.len();
        let mut balances = list_of(fields.next())?;
        let mut steps = Steps::new(last);
        while !balances.is_done() {
            let mut change = list_of(balances.next())?;
            let index = steps.take(change.next())?;
            let value = word_of(change.next())?;
            finished(&change)?;
            bal.balances.push((index, value));
            bal.weights[index as usize] += 1;
        }
        let nonces_from = bal.nonces.len();
        let mut nonces = list_of(fields.next())?;
        let mut steps = Steps::new(last);
        while !nonces.is_done() {
            let mut change = list_of(nonces.next())?;
            let index = steps.take(change.next())?;
            let value = number_of(change.next())?;
            finished(&change)?;
            bal.nonces.push((index, value));
            bal.weights[index as usize] += 1;
        }
        let codes_from = bal.codes.len();
        let mut codes = list_of(fields.next())?;
        let mut steps = Steps::new(last);
        while !codes.is_done() {
            let mut change = list_of(codes.next())?;
            let index = steps.take(change.next())?;
            let code = match change.next() {
                Some(Ok(item)) => match item.as_bytes() {
                    Ok(code) => code,
                    Err(_) => return Err(BalError::Encoding),
                },
                _ => return Err(BalError::Encoding),
            };
            finished(&change)?;
            bal.codes.push(Code { index, hash: [0u8; 32], bytes: code });
            bal.weights[index as usize] += 1;
        }
        finished(&fields)?;
        if items > most {
            return Err(BalError::TooManyItems);
        }
        bal.accounts.push(AccountEntry {
            address,
            slots: Range::of(slots_from, bal.slots.len()),
            reads: Range::of(reads_from, bal.reads.len()),
            balances: Range::of(balances_from, bal.balances.len()),
            nonces: Range::of(nonces_from, bal.nonces.len()),
            codes: Range::of(codes_from, bal.codes.len()),
        });
    }
    bal.settle();
    Ok(bal)
}
