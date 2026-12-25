use std::rc::Rc;

use evm::AccountInfo;
use chainspec::Fork;
use evm::Address;
use evm::Aside;
use evm::BlockEnv;
use evm::Bytecode;
use evm::Database;
use evm::Errand;
use evm::Journal;
use evm::Machine;
use evm::NativeSet;
use evm::Predicate;
use evm::ReadSet;
use evm::Spec;
use evm::B256;
use evm::ENV_BLOB_BASEFEE;
use evm::ENV_NUMBER;
use evm::ENV_PREVRANDAO;
use evm::ENV_TIMESTAMP;
use evm::KECCAK_EMPTY;
use l1fee::L1BlockInfo;
use types::Transaction;
use u256::U256;

use crate::ethereum::blob_gas_of;
use crate::ethereum::execute_ethereum;
use crate::ethereum::take_touched;
use gas::GasUse;
use crate::ethereum::Room;
use crate::ethereum::Touched;
use crate::folding::fold_symbols;
use crate::receipt::bloom_of;
use crate::receipt::encode_logs;
use crate::transaction::execute_with_fees;
use crate::transaction::recover_sender;
use crate::transaction::BlockContext;
use crate::transaction::FeeCredits;
use crate::transaction::TxError;
use crate::transaction::TxOutcome;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SlotWrite {
    pub key: U256,
    pub value: U256,
    pub start: Option<U256>,
    pub from_base: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountWrite {
    pub address: Address,
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<B256>,
    pub cleared: bool,
    pub storage: Vec<SlotWrite>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotGuard {
    pub address: Address,
    pub key: U256,
    pub predicate: Predicate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotDelta {
    pub address: Address,
    pub key: U256,
    pub delta: U256,
}

#[derive(Clone)]
pub struct Speculation {
    pub sender: Option<Address>,
    pub result: Result<TxOutcome, TxError>,
    pub fees: Option<FeeCredits>,
    pub type_byte: u8,
    pub gas_limit: u64,
    pub reads: ReadSet,
    pub writes: Vec<AccountWrite>,
    pub credits: Vec<(Address, U256)>,
    pub guards: Vec<SlotGuard>,
    pub deltas: Vec<SlotDelta>,
    pub codes: Vec<(B256, Vec<u8>)>,
    pub stamp: ContextStamp,
    pub bloom: Option<Box<[u8; 256]>>,
    pub encoded_logs: Vec<u8>,
    pub gas: GasUse,
    pub blob_gas: u64,
    pub touched: Touched,
}

#[derive(Clone)]
pub struct ContextStamp {
    pub reads: u8,
    pub chain_id: u64,
    pub fork: Fork,
    pub spec: Spec,
    pub block: BlockEnv,
    pub l1_info: Option<L1BlockInfo>,
}

impl ContextStamp {
    pub fn of(context: &BlockContext, reads: u8) -> ContextStamp {
        ContextStamp { reads, chain_id: context.chain_id, fork: context.fork, spec: context.spec, block: context.block.clone(), l1_info: context.l1_info }
    }

    pub fn admits(&self, context: &BlockContext) -> bool {
        let then = &self.block;
        let now = &context.block;
        let fees = match (&self.l1_info, &context.l1_info) {
            (Some(a), Some(b)) => a.same_fees(b),
            (None, None) => true,
            _ => false,
        };
        fees && self.chain_id == context.chain_id
            && self.fork == context.fork
            && self.spec == context.spec
            && then.basefee == now.basefee
            && then.coinbase == now.coinbase
            && then.gas_limit == now.gas_limit
            && then.slot_number == now.slot_number
            && self.field_holds(ENV_NUMBER, then.number == now.number)
            && self.field_holds(ENV_TIMESTAMP, then.timestamp == now.timestamp)
            && self.field_holds(ENV_PREVRANDAO, then.prevrandao == now.prevrandao)
            && self.field_holds(ENV_BLOB_BASEFEE, then.blob_basefee == now.blob_basefee)
    }

    fn field_holds(&self, field: u8, same: bool) -> bool {
        (self.reads & field) == 0 || same
    }
}

pub fn capture_writes<D: Database>(
    journal: &Journal<D>,
    codes: &mut Vec<(B256, Vec<u8>)>,
    credits: Option<&mut Vec<(Address, U256)>>,
) -> Vec<AccountWrite> {
    let mut credits = credits;
    let mut writes: Vec<AccountWrite> = Vec::new();
    let mut index: usize = 0;
    while index < journal.account_count() {
        let account = journal.account(index);
        let before = match &account.db_info {
            Some(info) => info,
            None => &AccountInfo::EMPTY,
        };
        let after = if account.exists { &account.info } else { &AccountInfo::EMPTY };
        let mut balance = if after.balance != before.balance { Some(after.balance) } else { None };
        if after.balance.gt(before.balance) || (after.balance.lt(before.balance) && account.exists && !journal.balance_observed(index)) {
            match &mut credits {
                Some(credits) => {
                    credits.push((account.address, after.balance.sub(before.balance)));
                    balance = None;
                }
                None => {}
            }
        }
        let nonce = if after.nonce != before.nonce { Some(after.nonce) } else { None };
        let mut code: Option<B256> = None;
        if after.code_hash != before.code_hash {
            code = Some(after.code_hash);
            if after.code_hash != KECCAK_EMPTY {
                match &account.code {
                    Some(bytecode) => {
                        let mut bytes: Vec<u8> = Vec::with_capacity(bytecode.len());
                        bytes.extend_from_slice(bytecode.bytes());
                        codes.push((after.code_hash, bytes));
                    }
                    None => {}
                }
            }
        }
        let mut storage: Vec<SlotWrite> = Vec::new();
        let mut at: usize = 0;
        while at < account.slots.len() {
            if account.slots[at].present != account.slots[at].db_value {
                storage.push(SlotWrite { key: account.slots[at].key, value: account.slots[at].present, start: Some(account.slots[at].db_value), from_base: account.slots[at].from_base });
            }
            at += 1;
        }
        let cleared = account.storage_cleared;
        let changed = match balance {
            Some(_) => true,
            None => false,
        } || match nonce {
            Some(_) => true,
            None => false,
        } || match code {
            Some(_) => true,
            None => false,
        };
        if changed || storage.len() != 0 || (cleared && !stays_absent(account)) {
            writes.push(AccountWrite { address: account.address, balance, nonce, code, cleared, storage });
        }
        index += 1;
    }
    writes
}

fn stays_absent(account: &evm::Account) -> bool {
    account.db_info.is_none() && !account.exists
}

pub struct Changes {
    pub writes: Vec<AccountWrite>,
    pub codes: Vec<(B256, Vec<u8>)>,
    pub credits: Vec<(Address, U256)>,
}

pub fn trail_changes<D: Database>(journal: &Journal<D>) -> Changes {
    let mut changes = Changes { writes: Vec::new(), codes: Vec::new(), credits: Vec::new() };
    for trailed in journal.trail().iter() {
        let account = journal.account(trailed.account);
        let now = if account.exists { &account.info } else { &AccountInfo::EMPTY };
        let mut balance = trailed.balance.filter(|before| *before != now.balance).map(|_| now.balance);
        if account.exists && !trailed.renewed {
            if let (Some(after), Some(before)) = (balance, trailed.balance) {
                changes.credits.push((account.address, after.sub(before)));
                balance = None;
            }
        }
        let nonce = trailed.nonce.filter(|before| *before != now.nonce).map(|_| now.nonce);
        let code = trailed.code_hash.filter(|before| *before != now.code_hash).map(|_| now.code_hash);
        if let (Some(hash), Some(bytecode)) = (code, &account.code) {
            if hash != KECCAK_EMPTY {
                changes.codes.push((hash, bytecode.bytes().to_vec()));
            }
        }
        let mut storage: Vec<SlotWrite> = Vec::with_capacity(trailed.slots.len());
        for (slot, before) in trailed.slots.iter() {
            let slot = &account.slots[*slot as usize];
            if slot.present != *before {
                storage.push(SlotWrite { key: slot.key, value: slot.present, start: Some(*before), from_base: false });
            }
        }
        let cleared = trailed.renewed && account.storage_cleared;
        if balance.is_some() || nonce.is_some() || code.is_some() || !storage.is_empty() || (cleared && !stays_absent(account)) {
            changes.writes.push(AccountWrite { address: account.address, balance, nonce, code, cleared, storage });
        }
    }
    changes
}

pub fn scout<D: Database, N: NativeSet>(
    machine: &mut Machine,
    context: &BlockContext,
    natives: &N,
    db: D,
    aside: &Aside,
    errand: &Errand,
) -> D {
    let mut journal = Journal::new(db);
    for (address, key, value) in aside.transient.iter() {
        journal.tstore(address, U256(*key), *value);
    }
    let _ = machine.scout(&mut journal, &aside.env, &context.precompiles, natives, errand);
    journal.into_db()
}

fn refused(context: &BlockContext, sender: Option<Address>, error: TxError, type_byte: u8, gas_limit: u64) -> Speculation {
    Speculation {
        sender,
        result: Err(error),
        fees: None,
        type_byte,
        gas_limit,
        reads: ReadSet { accounts: Vec::new(), storage: Vec::new() },
        writes: Vec::new(),
        credits: Vec::new(),
        guards: Vec::new(),
        deltas: Vec::new(),
        codes: Vec::new(),
        stamp: ContextStamp::of(context, 0),
        bloom: None,
        encoded_logs: Vec::new(),
        gas: GasUse::default(),
        blob_gas: 0,
        touched: Touched::default(),
    }
}

fn opened<'t>(context: &BlockContext, raw: &'t [u8], known_sender: Option<&Address>) -> Result<(Transaction<'t>, Address), Speculation> {
    let type_byte = if raw.len() != 0 && raw[0] < 0x80 { raw[0] } else { 0 };
    let tx = match types::decode(raw) {
        Ok(tx) => tx,
        Err(_) => return Err(refused(context, None, TxError::Malformed, type_byte, 0)),
    };
    match known_sender.copied().or_else(|| recover_sender(&tx)) {
        Some(sender) => Ok((tx, sender)),
        None => Err(refused(context, None, TxError::InvalidSignature, tx.tx_type.type_byte(), tx.gas_limit)),
    }
}

pub fn speculate_absolute<D: Database, N: NativeSet>(
    machine: &mut Machine,
    context: &BlockContext,
    natives: &N,
    db: D,
    raw: &[u8],
    known_sender: Option<&Address>,
) -> (Speculation, D) {
    let (tx, sender) = match opened(context, raw, known_sender) {
        Ok(opened) => opened,
        Err(refused) => return (refused, db),
    };
    let mut journal = Journal::new(db);
    journal.record_touches(context.spec.amsterdam);
    let executed = execute_ethereum(machine, &mut journal, context, natives, &tx, &sender, &Room::whole(context), true);
    let mut speculation = refused(context, Some(sender), TxError::Malformed, tx.tx_type.type_byte(), tx.gas_limit);
    speculation.blob_gas = blob_gas_of(&tx);
    speculation.result = executed.map(|(outcome, gas, _)| {
        speculation.gas = gas;
        speculation.writes = capture_writes(&journal, &mut speculation.codes, None);
        speculation.touched = take_touched(&mut journal);
        speculation.seal(&outcome);
        outcome
    });
    speculation.stamp = ContextStamp::of(context, journal.env_reads());
    (speculation, journal.into_db())
}

impl Speculation {
    fn seal(&mut self, outcome: &TxOutcome) {
        if !outcome.logs.is_empty() {
            self.bloom = Some(Box::new(bloom_of(outcome.logs.as_slice())));
            encode_logs(outcome.logs.as_slice(), &mut self.encoded_logs);
        }
    }
}

pub fn speculate<D: Database, N: NativeSet>(
    machine: &mut Machine,
    context: &BlockContext,
    natives: &N,
    db: D,
    raw: &[u8],
    known_sender: Option<&Address>,
) -> (Speculation, D) {
    let (tx, sender) = match opened(context, raw, known_sender) {
        Ok(opened) => opened,
        Err(refused) => return (refused, db),
    };
    let mut journal = Journal::new(db);
    journal.set_tracing(true);
    journal.record_touches(context.spec.amsterdam);
    let mut speculation = refused(context, Some(sender), TxError::Malformed, tx.tx_type.type_byte(), tx.gas_limit);
    let executed = if context.ethereum {
        speculation.blob_gas = blob_gas_of(&tx);
        execute_ethereum(machine, &mut journal, context, natives, &tx, &sender, &Room::whole(context), false).map(|(outcome, gas, tip)| {
            speculation.gas = gas;
            (outcome, None, Some((context.block.coinbase, tip)))
        })
    } else {
        let block_gas = context.block.gas_limit;
        execute_with_fees(machine, &mut journal, context, natives, &tx, &sender, block_gas, block_gas, true, None).map(|(outcome, deferred)| {
            speculation.gas = GasUse::plain(outcome.gas_used);
            (outcome, deferred, None)
        })
    };
    speculation.result = executed.map(|(outcome, deferred, tip)| {
        speculation.fees = deferred;
        speculation.writes = capture_writes(&journal, &mut speculation.codes, Some(&mut speculation.credits));
        speculation.credits.extend(tip);
        speculation.touched = take_touched(&mut journal);
        speculation.seal(&outcome);
        outcome
    });
    speculation.reads = journal.take_read_set();
    if speculation.result.is_ok() {
        (speculation.guards, speculation.deltas) = fold_symbols(&journal, &mut speculation.writes, &mut speculation.reads);
    }
    speculation.stamp = ContextStamp::of(context, journal.env_reads());
    (speculation, journal.into_db())
}
