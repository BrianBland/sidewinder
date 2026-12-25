use u256::{
    slot::{get_be, whole},
    U256,
};

use crate::gas::{
    CODE_COPY, COLD_SLOAD, SSTORE_SENTRY, WARM_ACCESS, copy_cost, exp_cost, keccak_cost, log_cost, sstore_cost, sstore_refund,
};
use crate::host::{copy_padded, copy_padded_within, Frame};
use step::memory::{calldata_word, memory_region};
use crate::journal::Journal;
use crate::types::{word_to_address, Database, Env, Log};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Served {
    Done,
    Refused,
    Broke,
}

pub struct Desk<'a, D> {
    pub journal: &'a mut Journal<D>,
    pub frame: &'a mut Frame,
    pub memory: &'a mut Vec<u8>,
    pub return_data: &'a [u8],
    pub env: &'a Env,
    pub gas: u64,
    pub out: U256,
}

macro_rules! charge {
    ($desk:ident, $amount:expr) => {{
        let amount: u64 = $amount;
        if $desk.gas < amount {
            return Served::Broke;
        }
        $desk.gas -= amount;
    }};
}

macro_rules! region {
    ($desk:ident, $offset:expr, $len:expr) => {
        match memory_region($desk.memory, $desk.frame.memory_base, $desk.gas, $offset, $len) {
            Some((start, len, left)) => {
                $desk.gas = left;
                (start, len)
            }
            None => return Served::Broke,
        }
    };
}

impl<'a, D: Database> Desk<'a, D> {
    pub fn grow(&mut self, offset: u64, len: u64) -> Served {
        let _ = region!(self, U256::from_u64(offset), U256::from_u64(len));
        Served::Done
    }

    pub fn input_word(&mut self, index: U256) -> Served {
        self.out = calldata_word(self.memory.as_slice(), self.frame.input_offset, self.frame.input_len, index);
        Served::Done
    }

    pub fn power(&mut self, base: U256, exponent: U256) -> Served {
        charge!(self, exp_cost(exponent.bit_len()));
        self.out = base.exp(exponent);
        Served::Done
    }

    #[inline]
    pub fn keccak(&mut self, offset: U256, len: U256) -> Served {
        let (start, len) = region!(self, offset, len);
        charge!(self, keccak_cost(len as u64));
        self.out = crate::kcache::keccak_cached(&self.memory[start..start + len]);
        Served::Done
    }

    pub fn copy_input(&mut self, to: U256, from: U256, len: U256) -> Served {
        let (start, len) = region!(self, to, len);
        charge!(self, copy_cost(len as u64));
        copy_padded_within(self.memory, start, len, self.frame.input_offset, self.frame.input_len, from);
        Served::Done
    }

    pub fn copy_code(&mut self, to: U256, from: U256, len: U256) -> Served {
        let (start, len) = region!(self, to, len);
        charge!(self, copy_cost(len as u64));
        copy_padded(self.memory, start, len, self.frame.code.bytes(), from);
        Served::Done
    }

    pub fn copy_output(&mut self, to: U256, from: U256, len: U256) -> Served {
        let available = self.return_data.len() as u64;
        if !from.fits_u64() || !len.fits_u64() || from.low_u64() > available || len.low_u64() > available - from.low_u64() {
            return Served::Refused;
        }
        let (start, len) = region!(self, to, len);
        charge!(self, copy_cost(len as u64));
        copy_padded(self.memory, start, len, self.return_data, from);
        Served::Done
    }

    pub fn copy_memory(&mut self, to: U256, from: U256, len: U256) -> Served {
        let _ = region!(self, if to.gt(from) { to } else { from }, len);
        if !len.is_zero() {
            let count = len.low_u64() as usize;
            charge!(self, copy_cost(count as u64));
            let base = self.frame.memory_base;
            let start = base + (from.low_u64() as usize);
            self.memory.as_mut_slice().copy_within(start..start + count, base + (to.low_u64() as usize));
        }
        Served::Done
    }

    #[inline]
    pub fn load(&mut self, key: U256) -> Served {
        let account = self.frame.account;
        let slot = match self.journal.held_slot(account, key) {
            Some(slot) => slot,
            None if self.journal.slot_stalls(account, key) => return Served::Refused,
            None => self.journal.fetch_slot(account, key),
        };
        let (value, cold) = self.journal.sload_at(account, slot);
        charge!(self, if cold { COLD_SLOAD } else { WARM_ACCESS });
        self.out = value;
        Served::Done
    }

    #[inline]
    pub fn store(&mut self, key: U256, value: U256) -> Served {
        if self.frame.is_static {
            return Served::Refused;
        }
        if self.gas <= SSTORE_SENTRY {
            return Served::Broke;
        }
        let account = self.frame.account;
        let slot = match self.journal.held_slot(account, key) {
            Some(slot) => slot,
            None if self.journal.slot_stalls(account, key) => return Served::Refused,
            None => self.journal.fetch_slot(account, key),
        };
        let value = whole(value);
        let state = self.journal.sstore_at(account, slot, value);
        charge!(self, sstore_cost(&state, value));
        self.frame.refund += sstore_refund(&state, value);
        Served::Done
    }

    pub fn load_transient(&mut self, key: U256) -> Served {
        self.out = self.journal.tload(&self.frame.address, key);
        Served::Done
    }

    pub fn store_transient(&mut self, key: U256, value: U256) -> Served {
        if self.frame.is_static {
            return Served::Refused;
        }
        self.journal.tstore(&self.frame.address, key, value);
        Served::Done
    }

    pub fn own_balance(&mut self) -> Served {
        self.out = self.journal.balance(self.frame.account);
        Served::Done
    }

    fn warm(&mut self, address: U256) -> Option<usize> {
        let account = self.journal.held_account(&word_to_address(address))?;
        if self.gas < WARM_ACCESS || !self.journal.is_warm(account) {
            return None;
        }
        self.gas -= WARM_ACCESS;
        Some(account)
    }

    pub fn balance(&mut self, address: U256) -> Served {
        match self.warm(address) {
            Some(account) => {
                self.out = self.journal.balance(account);
                Served::Done
            }
            None => Served::Refused,
        }
    }

    pub fn code_size(&mut self, address: U256) -> Served {
        match self.warm(address) {
            Some(account) => {
                self.out = U256::from_u64(self.journal.code(account).len() as u64);
                Served::Done
            }
            None => Served::Refused,
        }
    }

    pub fn code_hash(&mut self, address: U256) -> Served {
        match self.warm(address) {
            Some(account) => {
                self.out = if self.journal.is_empty(account) { U256::ZERO } else { U256::from_be_bytes(&self.journal.code_hash(account)) };
                Served::Done
            }
            None => Served::Refused,
        }
    }

    #[inline]
    pub fn read_slot(&mut self, key: U256) -> Served {
        let account = self.frame.account;
        let slot = match self.journal.held_slot(account, key) {
            Some(slot) => slot,
            None if self.journal.slot_stalls(account, key) => return Served::Refused,
            None => self.journal.fetch_slot(account, key),
        };
        self.frame.gas = self.gas;
        match self.frame.read_slot(self.journal, slot, whole(key)) {
            Ok(value) => self.out = value,
            Err(_) => return Served::Broke,
        }
        self.gas = self.frame.gas;
        Served::Done
    }

    #[inline]
    pub fn write_slot(&mut self, key: U256, value: U256) -> Served {
        if self.frame.is_static {
            return Served::Refused;
        }
        if self.gas <= SSTORE_SENTRY {
            return Served::Broke;
        }
        let account = self.frame.account;
        let slot = match self.journal.held_slot(account, key) {
            Some(slot) => slot,
            None if self.journal.slot_stalls(account, key) => return Served::Refused,
            None => self.journal.fetch_slot(account, key),
        };
        self.frame.gas = self.gas;
        if self.frame.write_slot(self.journal, slot, whole(key), whole(value)).is_err() {
            return Served::Broke;
        }
        self.gas = self.frame.gas;
        Served::Done
    }

    pub fn look(&mut self, op: u8, address: U256) -> Served {
        let account = match self.warm(address) {
            Some(account) => account,
            None => return Served::Refused,
        };
        self.out = match op {
            0x31 => self.journal.balance(account),
            0x3b => {
                charge!(self, CODE_COPY);
                U256::from_u64(self.journal.code(account).len() as u64)
            }
            _ if self.journal.is_empty(account) => U256::ZERO,
            _ => U256::from_be_bytes(&self.journal.code_hash(account)),
        };
        self.journal.note_account(account);
        Served::Done
    }

    pub fn log(&mut self, topic_count: usize, offset: U256, len: U256, words: &[U256; 4]) -> Served {
        if self.frame.is_static || topic_count > 4 {
            return Served::Refused;
        }
        let (start, len) = region!(self, offset, len);
        charge!(self, log_cost(len as u64));
        let mut topics = [[0u8; 32]; 4];
        let mut at: usize = 0;
        while at < topic_count {
            get_be(&whole(words[at]), &mut topics[at]);
            at += 1;
        }
        let mut data: Vec<u8> = Vec::with_capacity(len);
        data.extend_from_slice(&self.memory[start..start + len]);
        self.journal.log(Log { address: self.frame.address, topics, topic_count, data });
        Served::Done
    }
}
