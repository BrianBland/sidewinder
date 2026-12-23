use chainspec::Feature;
use evm::Address;
use evm::Database;
use evm::Journal;
use evm::NativeSet;
use evm::PrecompileSet;
use evm::KECCAK_EMPTY;
use l1fee::Tariff;
use u256::U256;

use crate::roll::Prepared;
use crate::simulate::TRANSFER_GAS;
use crate::speculative::AccountWrite;
use crate::speculative::Changes;
use crate::transaction::credit_fees;
use crate::transaction::BlockContext;
use crate::transaction::FeeCredits;

const PRICE_LIMIT: u128 = 1 << 90;

#[derive(Clone, Copy)]
struct Fare {
    tariff: Tariff,
    base_fee: u128,
    operator: u128,
}

#[derive(Clone, Copy)]
struct Owed {
    tip: u128,
    l1: u128,
    base: u128,
    operator: u128,
}

const NOTHING: Owed = Owed { tip: 0, l1: 0, base: 0, operator: 0 };

pub(crate) struct Lane {
    fare: Option<Option<Fare>>,
    owed: Owed,
    trips: u32,
}

pub(crate) struct Ferried {
    pub type_byte: u8,
    pub da_footprint: u64,
    pub to: Address,
    pub nonce: u64,
    pub spent: U256,
    pub value: U256,
}

impl Ferried {
    pub fn changes(&self, sender: &Address) -> Changes {
        let nonce = AccountWrite { address: *sender, balance: None, nonce: Some(self.nonce + 1), code: None, cleared: false, storage: Vec::new() };
        Changes { writes: vec![nonce], codes: Vec::new(), credits: vec![(*sender, U256::ZERO.sub(self.spent)), (self.to, self.value)] }
    }
}

fn fare_of(context: &BlockContext) -> Option<Fare> {
    let info = context.l1_info.as_ref()?;
    let base_fee = context.block.basefee;
    if !base_fee.fits_u128() || base_fee.low_u128() >= PRICE_LIMIT {
        return None;
    }
    let operator = if context.fork.has(Feature::OperatorFee) { l1fee::operator_fee(info, TRANSFER_GAS, context.fork) } else { 0 };
    if operator >= PRICE_LIMIT {
        return None;
    }
    Some(Fare { tariff: Tariff::new(info, context.fork)?, base_fee: base_fee.low_u128(), operator })
}

impl Lane {
    pub fn new() -> Lane {
        Lane { fare: None, owed: NOTHING, trips: 0 }
    }

    #[cfg(test)]
    pub(crate) fn trips(&self) -> u32 {
        self.trips
    }

    pub fn ferry<D: Database, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        context: &BlockContext,
        natives: &N,
        gas_left: u64,
        da_left: u64,
        raw: &[u8],
        sender: &Address,
        prepared: Option<&Prepared>,
    ) -> Option<Ferried> {
        let tx = match prepared.and_then(|prepared| prepared.transfer) {
            Some(transfer) => transfer,
            None => types::transfer_of(raw)?,
        };
        let fare = (*self.fare.get_or_insert_with(|| fare_of(context)))?;
        let priced = tx.max_fee < PRICE_LIMIT && tx.max_tip <= tx.max_fee && tx.max_fee >= fare.base_fee;
        if tx.gas_limit != TRANSFER_GAS || gas_left < TRANSFER_GAS || !priced || tx.value == 0 || tx.to == *sender || self.trips == 1 << 24 {
            return None;
        }
        if tx.chain_id.is_some_and(|id| id != context.chain_id) || context.precompiles.contains(&tx.to) || natives.contains(&tx.to) {
            return None;
        }
        let toll = fare.tariff.toll(prepared.map_or_else(|| l1fee::fastlz_size(raw), |prepared| prepared.size));
        if toll.da_footprint > da_left {
            return None;
        }
        let from = journal.load_account(sender);
        let info = &journal.account(from).info;
        if info.nonce != tx.nonce || info.nonce == u64::MAX || info.code_hash != KECCAK_EMPTY {
            return None;
        }
        let price = tx.max_fee.min(fare.base_fee + tx.max_tip);
        let gas = TRANSFER_GAS as u128;
        let extra = toll.l1 + fare.operator;
        let value = U256::from_u128(tx.value);
        if info.balance.lt(U256::from_u128(extra + tx.max_fee * gas).add(value)) {
            return None;
        }
        let to = journal.load_account(&tx.to);
        if journal.account(to).info.code_hash != KECCAK_EMPTY {
            return None;
        }
        let spent = U256::from_u128(extra + price * gas).add(value);
        journal.ferry(from, to, spent, value);
        self.owed.tip += (price - fare.base_fee) * gas;
        self.owed.base += fare.base_fee * gas;
        self.owed.l1 += toll.l1;
        self.owed.operator += fare.operator;
        self.trips += 1;
        Some(Ferried { type_byte: tx.type_byte, da_footprint: toll.da_footprint, to: tx.to, nonce: tx.nonce, spent, value })
    }

    pub fn settle<D: Database>(&mut self, journal: &mut Journal<D>, context: &BlockContext) {
        if self.trips == 0 {
            return;
        }
        let Owed { tip, l1, base, operator } = std::mem::replace(&mut self.owed, NOTHING);
        self.trips = 0;
        let fees = FeeCredits { tip: U256::from_u128(tip), l1: U256::from_u128(l1), base: U256::from_u128(base), operator: U256::from_u128(operator) };
        credit_fees(journal, &context.block.coinbase, &fees);
        journal.end_tx();
    }
}
