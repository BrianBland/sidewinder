use evm::Side;
use evm::Test;
use evm::{Address, Database};
use u256::U256;

use crate::abi::{address_word, bool_word, u64_word, word_at, word_to_address, word_vec, Decoder, Word};
use crate::abi::{bytes_tail_len, encode_bytes, encode_strings, encode_word_array, push_bytes_tail, push_u64, push_word};
use crate::activation::{calldata_gas, contains_selector, selector_of};
use crate::ctx::{revert_selector, revert_with, revert_with_payload, Ctx, Fail, Res};
use crate::ctx::{PANIC_ENUM_CONVERSION, PANIC_UNDER_OVERFLOW};
use crate::policy;
use crate::sigs;
use crate::sigs::asset as asig;
use crate::sigs::ib20 as sig;
use crate::storage;
use crate::storage::{map_slot_address, map_slot_bytes, map_slot_word, root_slot};

pub const VARIANT_ASSET: u8 = 0;
pub const VARIANT_STABLECOIN: u8 = 1;
pub const STABLECOIN_DECIMALS: u8 = 6;
pub const MIN_DECIMALS: u8 = 6;
pub const MAX_DECIMALS: u8 = 18;
pub const WAD: u64 = 1_000_000_000_000_000_000;
pub const PERMIT_RECOVER_GAS: u64 = 3000;
pub const DEFAULT_ADMIN_ROLE: Word = [0u8; 32];

const FEATURE_TRANSFER: u8 = 0;
const FEATURE_MINT: u8 = 1;
const FEATURE_BURN: u8 = 2;
const FEATURE_SEIZE: u8 = 3;

const INTERFACE_IDS: [[u8; 4]; 5] = [
    [0x01, 0xff, 0xc9, 0xa7],
    [0xa6, 0x0b, 0xf1, 0x3d],
    [0x4b, 0xd2, 0x76, 0x48],
    [0xd8, 0x90, 0xfd, 0x71],
    [0x57, 0x85, 0x4f, 0xc3],
];

#[derive(Clone, Copy)]
pub struct Token {
    pub address: Address,
    pub asset: bool,
    pub version: u8,
}

pub fn has_b20_prefix(address: &Address) -> bool {
    if address[0] != 0xb2 {
        return false;
    }
    let mut index: usize = 1;
    while index < 10 {
        if address[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

pub fn variant_of(address: &Address) -> Option<u8> {
    if !has_b20_prefix(address) {
        return None;
    }
    if address[10] == VARIANT_ASSET || address[10] == VARIANT_STABLECOIN {
        return Some(address[10]);
    }
    None
}

pub fn max_supply_cap() -> U256 {
    U256([u64::MAX, u64::MAX, 0, 0])
}

fn wad() -> U256 {
    U256::from_u64(WAD)
}

fn bad(selector: u32) -> Fail {
    Fail::AbiDecode(selector.to_be_bytes())
}

fn core(offset: u64) -> U256 {
    root_slot(&sigs::B20_ROOT, offset)
}

fn asset_slot(offset: u64) -> U256 {
    root_slot(&sigs::ASSET_ROOT, offset)
}

fn balance_slot(account: &Address) -> U256 {
    map_slot_address(account, core(4))
}

fn allowance_slot(owner: &Address, spender: &Address) -> U256 {
    map_slot_address(spender, map_slot_address(owner, core(5)))
}

fn role_slot(role: &Word, account: &Address) -> U256 {
    map_slot_address(account, map_slot_word(role, core(6)))
}

fn role_admin_slot(role: &Word) -> U256 {
    map_slot_word(role, core(7))
}

fn nonce_slot(owner: &Address) -> U256 {
    map_slot_address(owner, core(13))
}

fn policy_location(scope: &Word) -> Option<(u64, u32)> {
    if *scope == sigs::TRANSFER_SENDER_POLICY {
        return Some((9, 0));
    }
    if *scope == sigs::TRANSFER_RECEIVER_POLICY {
        return Some((9, 8));
    }
    if *scope == sigs::TRANSFER_EXECUTOR_POLICY {
        return Some((9, 16));
    }
    if *scope == sigs::MINT_RECEIVER_POLICY {
        return Some((10, 0));
    }
    if *scope == sigs::SEIZE_EXEMPT_POLICY {
        return Some((14, 0));
    }
    if *scope == sigs::SEIZE_RECEIVER_POLICY {
        return Some((14, 8));
    }
    None
}

fn is_seize_scope(scope: &Word) -> bool {
    *scope == sigs::SEIZE_EXEMPT_POLICY || *scope == sigs::SEIZE_RECEIVER_POLICY
}

fn unsupported_policy(scope: &Word) -> Fail {
    revert_with(sig::E_UNSUPPORTED_POLICY_TYPE, &[*scope])
}

fn u256_word(value: U256) -> Word {
    value.to_be_bytes()
}

impl Token {
    fn load<D: Database>(&self, ctx: &mut Ctx<D>, slot: U256) -> Res<U256> {
        ctx.sload(&self.address, slot)
    }

    fn store<D: Database>(&self, ctx: &mut Ctx<D>, slot: U256, value: U256) -> Res<()> {
        ctx.sstore(&self.address, slot, value)
    }

    fn emit<D: Database>(&self, ctx: &mut Ctx<D>, topics: &[Word], data: Vec<u8>) -> Res<()> {
        ctx.emit(&self.address, topics, data)
    }

    fn keccak<D: Database>(&self, ctx: &mut Ctx<D>, data: &[u8]) -> Res<Word> {
        if self.version >= 2 {
            ctx.keccak(data)
        } else {
            Ok(keccak::keccak256(data))
        }
    }

    fn feature_count(&self) -> u8 {
        if self.version >= 2 {
            4
        } else {
            3
        }
    }

    fn common_abi_has(&self, selector: u32) -> bool {
        if self.version >= 2 {
            contains_selector(&sig::FUNCTIONS, selector)
        } else {
            contains_selector(&sigs::ib20_v1::FUNCTIONS, selector)
        }
    }

    fn asset_abi_has(&self, selector: u32) -> bool {
        if self.version >= 2 {
            contains_selector(&asig::FUNCTIONS, selector)
        } else {
            contains_selector(&sigs::asset_v1::FUNCTIONS, selector)
        }
    }

    fn policy_id<D: Database>(&self, ctx: &mut Ctx<D>, scope: &Word) -> Res<u64> {
        let (slot, offset) = match policy_location(scope) {
            Some(location) => location,
            None => return Err(unsupported_policy(scope)),
        };
        let word = self.load(ctx, core(slot))?;
        Ok(storage::extract_u64(word, offset))
    }

    fn set_policy_id<D: Database>(&self, ctx: &mut Ctx<D>, scope: &Word, policy_id: u64) -> Res<()> {
        let (slot, offset) = match policy_location(scope) {
            Some(location) => location,
            None => return Err(unsupported_policy(scope)),
        };
        let word = self.load(ctx, core(slot))?;
        let updated = storage::insert_bits(word, U256::from_u64(policy_id), offset, 8);
        self.store(ctx, core(slot), updated)
    }

    fn ensure_supported_scope(&self, scope: &Word) -> Res<()> {
        if policy_location(scope).is_none() {
            return Err(unsupported_policy(scope));
        }
        if self.version == 1 && is_seize_scope(scope) {
            return Err(unsupported_policy(scope));
        }
        Ok(())
    }

    fn has_role<D: Database>(&self, ctx: &mut Ctx<D>, role: &Word, account: &Address) -> Res<bool> {
        let word = self.load(ctx, role_slot(role, account))?;
        storage::word_to_bool(word)
    }

    fn ensure_role<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, role: &Word) -> Res<()> {
        if self.has_role(ctx, role, caller)? {
            return Ok(());
        }
        Err(revert_with(sig::E_ACCESS_CONTROL_UNAUTHORIZED_ACCOUNT, &[address_word(caller), *role]))
    }

    fn ensure_role_unless<D: Database>(&self, ctx: &mut Ctx<D>, privileged: bool, caller: &Address, role: &Word) -> Res<()> {
        if privileged {
            return Ok(());
        }
        self.ensure_role(ctx, caller, role)
    }

    fn ensure_not_paused<D: Database>(&self, ctx: &mut Ctx<D>, feature: u8) -> Res<()> {
        let paused = self.load(ctx, core(11))?;
        if paused.and(U256::ONE.shl_bits(feature as u32)).is_zero() {
            return Ok(());
        }
        Err(revert_with(sig::E_CONTRACT_PAUSED, &[u64_word(feature as u64)]))
    }

    fn ensure_authorized<D: Database>(&self, ctx: &mut Ctx<D>, scope: &Word, policy_id: u64, account: &Address) -> Res<()> {
        if policy::is_authorized(ctx, self.version, policy_id, account)? {
            return Ok(());
        }
        Err(revert_with(sig::E_POLICY_FORBIDS, &[*scope, u64_word(policy_id)]))
    }

    fn ensure_policy<D: Database>(&self, ctx: &mut Ctx<D>, scope: &Word, account: &Address) -> Res<()> {
        let policy_id = self.policy_id(ctx, scope)?;
        self.ensure_authorized(ctx, scope, policy_id, account)
    }

    fn valid_recipient(&self, to: &Address) -> bool {
        if *to == [0u8; 20] {
            return false;
        }
        if self.version >= 3 && *to == self.address {
            return false;
        }
        true
    }

    fn move_balance<D: Database>(&self, ctx: &mut Ctx<D>, from: &Address, to: &Address, amount: U256) -> Res<()> {
        let (from_balance, from_tag) = ctx.sload_traced(&self.address, balance_slot(from))?;
        let short = from_balance.lt(amount);
        ctx.journal.trace_test(from_tag, Test::Lt, from_balance, Side::Concrete(amount), short);
        if short {
            ctx.journal.trace_pin(from_tag);
            let words = [address_word(from), u256_word(from_balance), u256_word(amount)];
            return Err(revert_with(sig::E_INSUFFICIENT_BALANCE, &words));
        }
        ctx.sstore_traced(&self.address, balance_slot(from), from_balance.sub(amount), from_tag)?;
        let (to_balance, to_tag) = ctx.sload_traced(&self.address, balance_slot(to))?;
        let (new_to_balance, overflow) = to_balance.overflowing_add(amount);
        ctx.journal.trace_test(to_tag, Test::Gt, to_balance, Side::Concrete(U256::MAX.sub(amount)), overflow);
        if overflow {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        ctx.sstore_traced(&self.address, balance_slot(to), new_to_balance, to_tag)?;
        self.emit_transfer(ctx, from, to, amount)
    }

    fn emit_transfer<D: Database>(&self, ctx: &mut Ctx<D>, from: &Address, to: &Address, amount: U256) -> Res<()> {
        let topics = [sig::T_TRANSFER, address_word(from), address_word(to)];
        self.emit(ctx, &topics, word_vec(&u256_word(amount)))
    }

    fn transfer_checked<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, from: &Address, to: &Address, amount: U256, policies: Option<U256>) -> Res<()> {
        match policies {
            Some(word) => {
                let sender = storage::extract_u64(word, 0);
                let receiver = storage::extract_u64(word, 8);
                let executor = storage::extract_u64(word, 16);
                if self.version >= 3 {
                    self.ensure_authorized(ctx, &sigs::TRANSFER_EXECUTOR_POLICY, executor, caller)?;
                    if *caller != *from || executor != sender {
                        self.ensure_authorized(ctx, &sigs::TRANSFER_SENDER_POLICY, sender, from)?;
                    }
                } else {
                    self.ensure_authorized(ctx, &sigs::TRANSFER_SENDER_POLICY, sender, from)?;
                }
                self.ensure_authorized(ctx, &sigs::TRANSFER_RECEIVER_POLICY, receiver, to)?;
            }
            None => {}
        }
        self.move_balance(ctx, from, to, amount)
    }

    fn transfer_v1<D: Database>(&self, ctx: &mut Ctx<D>, from: &Address, to: &Address, amount: U256, privileged: bool) -> Res<()> {
        if *to == [0u8; 20] {
            return Err(revert_with(sig::E_INVALID_RECEIVER, &[address_word(to)]));
        }
        if *from == [0u8; 20] {
            return Err(revert_with(sig::E_INVALID_SENDER, &[address_word(from)]));
        }
        if !privileged {
            self.ensure_policy(ctx, &sigs::TRANSFER_SENDER_POLICY, from)?;
            self.ensure_policy(ctx, &sigs::TRANSFER_RECEIVER_POLICY, to)?;
        }
        self.move_balance(ctx, from, to, amount)
    }

    fn transfer<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, to: &Address, amount: U256, privileged: bool) -> Res<()> {
        self.ensure_not_paused(ctx, FEATURE_TRANSFER)?;
        if self.version == 1 {
            return self.transfer_v1(ctx, caller, to, amount, privileged);
        }
        if !self.valid_recipient(to) {
            return Err(revert_with(sig::E_INVALID_RECEIVER, &[address_word(to)]));
        }
        if *caller == [0u8; 20] {
            return Err(revert_with(sig::E_INVALID_SENDER, &[address_word(caller)]));
        }
        if privileged {
            return self.transfer_checked(ctx, caller, caller, to, amount, None);
        }
        let policies = self.load(ctx, core(9))?;
        self.transfer_checked(ctx, caller, caller, to, amount, Some(policies))
    }

    fn transfer_from<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, from: &Address, to: &Address, amount: U256, privileged: bool) -> Res<()> {
        self.ensure_not_paused(ctx, FEATURE_TRANSFER)?;
        if !self.valid_recipient(to) {
            return Err(revert_with(sig::E_INVALID_RECEIVER, &[address_word(to)]));
        }
        if *from == [0u8; 20] {
            return Err(revert_with(sig::E_INVALID_SENDER, &[address_word(from)]));
        }
        let allowance = self.load(ctx, allowance_slot(from, caller))?;
        let is_infinite = allowance == U256::MAX;
        if !is_infinite && allowance.lt(amount) {
            let words = [address_word(caller), u256_word(allowance), u256_word(amount)];
            return Err(revert_with(sig::E_INSUFFICIENT_ALLOWANCE, &words));
        }
        if self.version == 1 {
            if !privileged && *caller != *from {
                self.ensure_policy(ctx, &sigs::TRANSFER_EXECUTOR_POLICY, caller)?;
            }
            self.transfer_v1(ctx, from, to, amount, privileged)?;
        } else if privileged {
            self.transfer_checked(ctx, caller, from, to, amount, None)?;
        } else {
            let policies = self.load(ctx, core(9))?;
            if self.version == 2 && *caller != *from {
                let executor = storage::extract_u64(policies, 16);
                self.ensure_authorized(ctx, &sigs::TRANSFER_EXECUTOR_POLICY, executor, caller)?;
            }
            self.transfer_checked(ctx, caller, from, to, amount, Some(policies))?;
        }
        if is_infinite {
            return Ok(());
        }
        self.store(ctx, allowance_slot(from, caller), allowance.sub(amount))
    }

    fn approve<D: Database>(&self, ctx: &mut Ctx<D>, owner: &Address, spender: &Address, amount: U256) -> Res<()> {
        if *owner == [0u8; 20] {
            return Err(revert_with(sig::E_INVALID_APPROVER, &[address_word(owner)]));
        }
        if *spender == [0u8; 20] {
            return Err(revert_with(sig::E_INVALID_SPENDER, &[address_word(spender)]));
        }
        self.store(ctx, allowance_slot(owner, spender), amount)?;
        let topics = [sig::T_APPROVAL, address_word(owner), address_word(spender)];
        self.emit(ctx, &topics, word_vec(&u256_word(amount)))
    }

    fn emit_memo<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, memo: &Word) -> Res<()> {
        self.emit(ctx, &[sig::T_MEMO, address_word(caller), *memo], Vec::new())
    }

    fn mint<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, to: &Address, amount: U256, privileged: bool) -> Res<()> {
        self.ensure_not_paused(ctx, FEATURE_MINT)?;
        self.ensure_role_unless(ctx, privileged, caller, &sigs::MINT_ROLE)?;
        if !self.valid_recipient(to) {
            return Err(revert_with(sig::E_INVALID_RECEIVER, &[address_word(to)]));
        }
        self.ensure_policy(ctx, &sigs::MINT_RECEIVER_POLICY, to)?;
        let supply = self.load(ctx, core(3))?;
        let cap = self.load(ctx, core(12))?;
        let (new_supply, overflow) = supply.overflowing_add(amount);
        if overflow {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        if new_supply.gt(cap) {
            return Err(revert_with(sig::E_SUPPLY_CAP_EXCEEDED, &[u256_word(cap), u256_word(new_supply)]));
        }
        self.store(ctx, core(3), new_supply)?;
        let to_balance = self.load(ctx, balance_slot(to))?;
        let (new_balance, balance_overflow) = to_balance.overflowing_add(amount);
        if balance_overflow {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        self.store(ctx, balance_slot(to), new_balance)?;
        self.emit_transfer(ctx, &[0u8; 20], to, amount)
    }

    fn burn_inner<D: Database>(&self, ctx: &mut Ctx<D>, from: &Address, amount: U256) -> Res<()> {
        let balance = self.load(ctx, balance_slot(from))?;
        if balance.lt(amount) {
            let words = [address_word(from), u256_word(balance), u256_word(amount)];
            return Err(revert_with(sig::E_INSUFFICIENT_BALANCE, &words));
        }
        self.store(ctx, balance_slot(from), balance.sub(amount))?;
        let supply = self.load(ctx, core(3))?;
        let (new_supply, underflow) = supply.overflowing_sub(amount);
        if underflow {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        self.store(ctx, core(3), new_supply)?;
        self.emit_transfer(ctx, from, &[0u8; 20], amount)
    }

    fn burn<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, amount: U256) -> Res<()> {
        self.ensure_not_paused(ctx, FEATURE_BURN)?;
        self.ensure_role(ctx, caller, &sigs::BURN_ROLE)?;
        self.burn_inner(ctx, caller, amount)
    }

    fn burn_blocked<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, from: &Address, amount: U256, privileged: bool) -> Res<()> {
        self.ensure_not_paused(ctx, FEATURE_BURN)?;
        self.ensure_role_unless(ctx, privileged, caller, &sigs::BURN_BLOCKED_ROLE)?;
        let policy_id = self.policy_id(ctx, &sigs::TRANSFER_SENDER_POLICY)?;
        if policy::is_authorized(ctx, self.version, policy_id, from)? {
            return Err(revert_with(sig::E_ACCOUNT_NOT_BLOCKED, &[address_word(from)]));
        }
        self.burn_inner(ctx, from, amount)?;
        let topics = [sig::T_BURNED_BLOCKED, address_word(caller), address_word(from)];
        self.emit(ctx, &topics, word_vec(&u256_word(amount)))
    }

    fn seize_with_memo<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, from: &Address, to: &Address, amount: U256, memo: &Word) -> Res<()> {
        self.ensure_not_paused(ctx, FEATURE_SEIZE)?;
        self.ensure_role(ctx, caller, &sigs::SEIZE_ROLE)?;
        if !self.valid_recipient(to) {
            return Err(revert_with(sig::E_INVALID_RECEIVER, &[address_word(to)]));
        }
        if *from == [0u8; 20] {
            return Err(revert_with(sig::E_INVALID_SENDER, &[address_word(from)]));
        }
        if *from == *to {
            return Err(revert_with(sig::E_INVALID_RECEIVER, &[address_word(to)]));
        }
        let exempt_id = self.policy_id(ctx, &sigs::SEIZE_EXEMPT_POLICY)?;
        if policy::is_authorized(ctx, self.version, exempt_id, from)? {
            return Err(revert_with(sig::E_ACCOUNT_NOT_SEIZABLE, &[address_word(from)]));
        }
        self.ensure_policy(ctx, &sigs::SEIZE_RECEIVER_POLICY, to)?;
        self.move_balance(ctx, from, to, amount)?;
        self.emit_memo(ctx, caller, memo)?;
        let topics = [sig::T_SEIZED, address_word(caller), address_word(from), address_word(to)];
        self.emit(ctx, &topics, word_vec(&u256_word(amount)))
    }

    fn set_pause<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, features: &[u8], pause: bool, privileged: bool) -> Res<()> {
        let count = features.len() / 32;
        let mut index: usize = 0;
        while index < count {
            if features[index * 32 + 31] >= self.feature_count() {
                return Err(Fail::Panic(PANIC_ENUM_CONVERSION));
            }
            index += 1;
        }
        let role = if pause { sigs::PAUSE_ROLE } else { sigs::UNPAUSE_ROLE };
        self.ensure_role_unless(ctx, privileged, caller, &role)?;
        if count == 0 {
            return Err(revert_selector(sig::E_EMPTY_FEATURE_SET));
        }
        let mut next = self.load(ctx, core(11))?;
        index = 0;
        while index < count {
            let mask = U256::ONE.shl_bits(features[index * 32 + 31] as u32);
            if pause {
                next = next.or(mask);
            } else {
                next = next.and(mask.not());
            }
            index += 1;
        }
        self.store(ctx, core(11), next)?;
        let topic = if pause { sig::T_PAUSED } else { sig::T_UNPAUSED };
        self.emit(ctx, &[topic, address_word(caller)], encode_word_array(features))
    }

    fn update_supply_cap<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, new_cap: U256, privileged: bool) -> Res<()> {
        self.ensure_role_unless(ctx, privileged, caller, &DEFAULT_ADMIN_ROLE)?;
        let supply = self.load(ctx, core(3))?;
        if new_cap.lt(supply) || new_cap.gt(max_supply_cap()) {
            return Err(revert_with(sig::E_INVALID_SUPPLY_CAP, &[u256_word(supply), u256_word(new_cap)]));
        }
        let old = self.load(ctx, core(12))?;
        self.store(ctx, core(12), new_cap)?;
        let mut data: Vec<u8> = Vec::with_capacity(64);
        push_word(&mut data, &u256_word(old));
        push_word(&mut data, &u256_word(new_cap));
        self.emit(ctx, &[sig::T_SUPPLY_CAP_UPDATED, address_word(caller)], data)
    }

    fn update_name<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, name: &[u8], privileged: bool) -> Res<()> {
        self.ensure_role_unless(ctx, privileged, caller, &sigs::METADATA_ROLE)?;
        storage::write_bytes(ctx, &self.address, core(0), name)?;
        self.emit(ctx, &[sig::T_NAME_UPDATED, address_word(caller)], encode_bytes(name))?;
        self.emit(ctx, &[sig::T_EIP712_DOMAIN_CHANGED], Vec::new())
    }

    fn update_symbol<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, symbol: &[u8], privileged: bool) -> Res<()> {
        self.ensure_role_unless(ctx, privileged, caller, &sigs::METADATA_ROLE)?;
        storage::write_bytes(ctx, &self.address, core(1), symbol)?;
        self.emit(ctx, &[sig::T_SYMBOL_UPDATED, address_word(caller)], encode_bytes(symbol))
    }

    fn update_contract_uri<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, uri: &[u8], privileged: bool) -> Res<()> {
        self.ensure_role_unless(ctx, privileged, caller, &sigs::METADATA_ROLE)?;
        storage::write_bytes(ctx, &self.address, core(2), uri)?;
        self.emit(ctx, &[sig::T_CONTRACT_URI_UPDATED], Vec::new())
    }

    fn ensure_role_admin_mutations_available<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address) -> Res<()> {
        if self.load(ctx, core(8))?.is_zero() {
            let words = [address_word(caller), DEFAULT_ADMIN_ROLE];
            return Err(revert_with(sig::E_ACCESS_CONTROL_UNAUTHORIZED_ACCOUNT, &words));
        }
        Ok(())
    }

    pub fn grant_role_unchecked<D: Database>(&self, ctx: &mut Ctx<D>, role: &Word, account: &Address, sender: &Address) -> Res<()> {
        if self.has_role(ctx, role, account)? {
            return Ok(());
        }
        self.store(ctx, role_slot(role, account), U256::ONE)?;
        if *role == DEFAULT_ADMIN_ROLE {
            let current = self.load(ctx, core(8))?;
            let (next, overflow) = current.overflowing_add(U256::ONE);
            if overflow {
                return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
            }
            self.store(ctx, core(8), next)?;
        }
        let topics = [sig::T_ROLE_GRANTED, *role, address_word(account), address_word(sender)];
        self.emit(ctx, &topics, Vec::new())
    }

    fn revoke_role_unchecked<D: Database>(&self, ctx: &mut Ctx<D>, role: &Word, account: &Address, sender: &Address) -> Res<()> {
        if !self.has_role(ctx, role, account)? {
            return Ok(());
        }
        self.store(ctx, role_slot(role, account), U256::ZERO)?;
        if *role == DEFAULT_ADMIN_ROLE {
            let current = self.load(ctx, core(8))?;
            let (next, underflow) = current.overflowing_sub(U256::ONE);
            if underflow {
                return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
            }
            self.store(ctx, core(8), next)?;
        }
        let topics = [sig::T_ROLE_REVOKED, *role, address_word(account), address_word(sender)];
        self.emit(ctx, &topics, Vec::new())
    }

    fn grant_role<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, role: &Word, account: &Address, privileged: bool) -> Res<()> {
        if *role == DEFAULT_ADMIN_ROLE || !privileged {
            self.ensure_role_admin_mutations_available(ctx, caller)?;
        }
        if !privileged {
            let admin = u256_word(self.load(ctx, role_admin_slot(role))?);
            self.ensure_role(ctx, caller, &admin)?;
        }
        self.grant_role_unchecked(ctx, role, account, caller)
    }

    fn is_last_admin<D: Database>(&self, ctx: &mut Ctx<D>, role: &Word, account: &Address) -> Res<bool> {
        if *role != DEFAULT_ADMIN_ROLE {
            return Ok(false);
        }
        if !self.has_role(ctx, role, account)? {
            return Ok(false);
        }
        Ok(self.load(ctx, core(8))? == U256::ONE)
    }

    fn revoke_role<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, role: &Word, account: &Address, privileged: bool) -> Res<()> {
        if !privileged {
            self.ensure_role_admin_mutations_available(ctx, caller)?;
            let admin = u256_word(self.load(ctx, role_admin_slot(role))?);
            self.ensure_role(ctx, caller, &admin)?;
        }
        if self.is_last_admin(ctx, role, account)? {
            return Err(revert_selector(sig::E_LAST_ADMIN_CANNOT_RENOUNCE));
        }
        self.revoke_role_unchecked(ctx, role, account, caller)
    }

    fn renounce_role<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, role: &Word, confirmation: &Address) -> Res<()> {
        if *confirmation != *caller {
            return Err(revert_selector(sig::E_ACCESS_CONTROL_BAD_CONFIRMATION));
        }
        if self.is_last_admin(ctx, role, caller)? {
            return Err(revert_selector(sig::E_LAST_ADMIN_CANNOT_RENOUNCE));
        }
        self.revoke_role_unchecked(ctx, role, caller, caller)
    }

    fn renounce_last_admin<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address) -> Res<()> {
        self.ensure_role(ctx, caller, &DEFAULT_ADMIN_ROLE)?;
        if self.load(ctx, core(8))? != U256::ONE {
            return Err(revert_selector(sig::E_NOT_SOLE_ADMIN));
        }
        self.revoke_role_unchecked(ctx, &DEFAULT_ADMIN_ROLE, caller, caller)?;
        self.emit(ctx, &[sig::T_LAST_ADMIN_RENOUNCED, address_word(caller)], Vec::new())
    }

    fn set_role_admin<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, role: &Word, new_admin_role: &Word, privileged: bool) -> Res<()> {
        let previous = u256_word(self.load(ctx, role_admin_slot(role))?);
        if !privileged {
            self.ensure_role_admin_mutations_available(ctx, caller)?;
            self.ensure_role(ctx, caller, &previous)?;
        }
        self.store(ctx, role_admin_slot(role), U256::from_be_bytes(new_admin_role))?;
        self.emit(ctx, &[sig::T_ROLE_ADMIN_CHANGED, *role, previous, *new_admin_role], Vec::new())
    }

    fn update_policy<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, scope: &Word, new_policy_id: u64, privileged: bool) -> Res<()> {
        self.ensure_role_unless(ctx, privileged, caller, &DEFAULT_ADMIN_ROLE)?;
        self.ensure_supported_scope(scope)?;
        let reads_old_first = self.version == 1 && !self.asset;
        let mut old_policy_id: u64 = 0;
        if reads_old_first {
            old_policy_id = self.policy_id(ctx, scope)?;
        }
        if !policy::policy_exists(ctx, self.version, new_policy_id)? {
            return Err(revert_with(sig::E_POLICY_NOT_FOUND, &[u64_word(new_policy_id)]));
        }
        if !reads_old_first {
            old_policy_id = self.policy_id(ctx, scope)?;
        }
        self.set_policy_id(ctx, scope, new_policy_id)?;
        let mut data: Vec<u8> = Vec::with_capacity(64);
        push_u64(&mut data, old_policy_id);
        push_u64(&mut data, new_policy_id);
        self.emit(ctx, &[sig::T_POLICY_UPDATED, *scope], data)
    }

    fn domain_separator<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<Word> {
        let name = storage::read_string(ctx, &self.address, core(0))?;
        let name_hash = self.keccak(ctx, name.as_slice())?;
        let version_hash = self.keccak(ctx, &sigs::EIP712_VERSION_HASH_INPUT)?;
        let mut encoded: Vec<u8> = Vec::with_capacity(160);
        push_word(&mut encoded, &sigs::DOMAIN_TYPEHASH);
        push_word(&mut encoded, &name_hash);
        push_word(&mut encoded, &version_hash);
        push_u64(&mut encoded, ctx.env.chain_id);
        push_word(&mut encoded, &address_word(&self.address));
        self.keccak(ctx, encoded.as_slice())
    }

    fn permit<D: Database>(&self, ctx: &mut Ctx<D>, owner: &Address, spender: &Address, value: U256, deadline: U256, v: u8, r: &Word, s: &Word) -> Res<()> {
        let now = U256::from_u64(ctx.env.block.timestamp);
        if now.gt(deadline) {
            return Err(revert_with(sig::E_EXPIRED_SIGNATURE, &[u256_word(deadline)]));
        }
        let domain = self.domain_separator(ctx)?;
        let nonce = self.load(ctx, nonce_slot(owner))?;
        let mut encoded: Vec<u8> = Vec::with_capacity(192);
        push_word(&mut encoded, &sigs::TYPEHASH);
        push_word(&mut encoded, &address_word(owner));
        push_word(&mut encoded, &address_word(spender));
        push_word(&mut encoded, &u256_word(value));
        push_word(&mut encoded, &u256_word(nonce));
        push_word(&mut encoded, &u256_word(deadline));
        let struct_hash = self.keccak(ctx, encoded.as_slice())?;
        let mut buf = [0u8; 66];
        buf[0] = 0x19;
        buf[1] = 0x01;
        let mut index: usize = 0;
        while index < 32 {
            buf[2 + index] = domain[index];
            buf[34 + index] = struct_hash[index];
            index += 1;
        }
        let signing_hash = self.keccak(ctx, &buf)?;
        if self.version >= 2 {
            ctx.deduct_gas(PERMIT_RECOVER_GAS)?;
        }
        let invalid = revert_with(sig::E_INVALID_SIGNER, &[[0u8; 32], address_word(owner)]);
        if v != 27 && v != 28 {
            return Err(invalid);
        }
        let recovered = match secp256k1::recover_address(&signing_hash, r, s, v - 27) {
            Some(address) => address,
            None => return Err(invalid),
        };
        if recovered == [0u8; 20] || recovered != *owner {
            return Err(revert_with(sig::E_INVALID_SIGNER, &[address_word(&recovered), address_word(owner)]));
        }
        let current = self.load(ctx, nonce_slot(owner))?;
        let (next, overflow) = current.overflowing_add(U256::ONE);
        if overflow {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        self.store(ctx, nonce_slot(owner), next)?;
        self.approve(ctx, owner, spender, value)
    }

    fn paused_features<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<Vec<u8>> {
        let paused = self.load(ctx, core(11))?;
        let mut words: Vec<u8> = Vec::new();
        let mut feature: u8 = 0;
        while feature < self.feature_count() {
            if !paused.and(U256::ONE.shl_bits(feature as u32)).is_zero() {
                push_u64(&mut words, feature as u64);
            }
            feature += 1;
        }
        Ok(encode_word_array(words.as_slice()))
    }

    fn eip712_domain<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<Vec<u8>> {
        let name = storage::read_string(ctx, &self.address, core(0))?;
        let version: &[u8] = &sigs::EIP712_VERSION_HASH_INPUT;
        let mut out: Vec<u8> = Vec::new();
        let mut fields = [0u8; 32];
        fields[0] = 0x0f;
        let name_offset: usize = 7 * 32;
        let version_offset = name_offset + bytes_tail_len(name.as_slice());
        let extensions_offset = version_offset + bytes_tail_len(version);
        push_word(&mut out, &fields);
        push_u64(&mut out, name_offset as u64);
        push_u64(&mut out, version_offset as u64);
        push_u64(&mut out, ctx.env.chain_id);
        push_word(&mut out, &address_word(&self.address));
        push_word(&mut out, &[0u8; 32]);
        push_u64(&mut out, extensions_offset as u64);
        push_bytes_tail(&mut out, name.as_slice());
        push_bytes_tail(&mut out, version);
        push_u64(&mut out, 0);
        Ok(out)
    }

    fn decimals<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<u8> {
        if !self.asset {
            return Ok(STABLECOIN_DECIMALS);
        }
        let stored = storage::word_to_u8(self.load(ctx, asset_slot(0))?)?;
        if stored == 0 {
            return Ok(MIN_DECIMALS);
        }
        Ok(stored)
    }

    fn stored_multiplier<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<U256> {
        let multiplier = self.load(ctx, asset_slot(1))?;
        if multiplier.is_zero() {
            return Ok(wad());
        }
        Ok(multiplier)
    }

    fn pending_multiplier<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<U256> {
        let word = self.load(ctx, asset_slot(4))?;
        Ok(U256::from_u128(storage::extract_u128(word, 0)))
    }

    fn pending_effective_at<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<u64> {
        let word = self.load(ctx, asset_slot(4))?;
        Ok(storage::extract_u64(word, 16))
    }

    fn write_pending<D: Database>(&self, ctx: &mut Ctx<D>, multiplier: U256, effective_at: u64) -> Res<()> {
        let current = self.load(ctx, asset_slot(4))?;
        let word = storage::insert_bits(current, multiplier, 0, 16);
        let word = storage::insert_bits(word, U256::from_u64(effective_at), 16, 8);
        self.store(ctx, asset_slot(4), word)
    }

    fn effective_multiplier<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<U256> {
        if self.version == 1 {
            return self.stored_multiplier(ctx);
        }
        let now = ctx.env.block.timestamp;
        let effective_at = self.pending_effective_at(ctx)?;
        if effective_at != 0 && now >= effective_at {
            return self.pending_multiplier(ctx);
        }
        self.stored_multiplier(ctx)
    }

    fn scale_with<D: Database>(&self, ctx: &mut Ctx<D>, balance: U256) -> Res<U256> {
        let multiplier = self.effective_multiplier(ctx)?;
        let product = balance.mul_full(multiplier);
        if !product.fits_u256() {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        Ok(product.low_u256().div(wad()))
    }

    fn unscale_with<D: Database>(&self, ctx: &mut Ctx<D>, balance: U256) -> Res<U256> {
        let multiplier = self.effective_multiplier(ctx)?;
        let product = balance.mul_full(wad());
        if !product.fits_u256() {
            return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
        }
        Ok(product.low_u256().div(multiplier))
    }

    fn new_ui_multiplier<D: Database>(&self, ctx: &mut Ctx<D>) -> Res<U256> {
        let now = ctx.env.block.timestamp;
        let effective_at = self.pending_effective_at(ctx)?;
        if effective_at > now {
            return self.pending_multiplier(ctx);
        }
        self.effective_multiplier(ctx)
    }

    fn emit_ui_multiplier_updated<D: Database>(&self, ctx: &mut Ctx<D>, old: U256, new_multiplier: U256, effective_at: U256) -> Res<()> {
        let mut data: Vec<u8> = Vec::with_capacity(96);
        push_word(&mut data, &u256_word(old));
        push_word(&mut data, &u256_word(new_multiplier));
        push_word(&mut data, &u256_word(effective_at));
        self.emit(ctx, &[asig::T_UI_MULTIPLIER_UPDATED], data)
    }

    fn emit_update_cancelled<D: Database>(&self, ctx: &mut Ctx<D>, multiplier: U256, effective_at: u64) -> Res<()> {
        let mut data: Vec<u8> = Vec::with_capacity(64);
        push_word(&mut data, &u256_word(multiplier));
        push_u64(&mut data, effective_at);
        self.emit(ctx, &[asig::T_UI_MULTIPLIER_UPDATE_CANCELLED], data)
    }

    fn update_multiplier<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, new_multiplier: U256, privileged: bool) -> Res<()> {
        self.ensure_role_unless(ctx, privileged, caller, &sigs::OPERATOR_ROLE)?;
        if self.version == 1 {
            if new_multiplier.is_zero() {
                return Err(revert_selector(asig::E_INVALID_MULTIPLIER));
            }
            self.store(ctx, asset_slot(1), new_multiplier)?;
            return self.emit(ctx, &[asig::T_MULTIPLIER_UPDATED], word_vec(&u256_word(new_multiplier)));
        }
        let now = ctx.env.block.timestamp;
        if new_multiplier.is_zero() || new_multiplier.gt(max_supply_cap()) {
            return Err(revert_selector(asig::E_INVALID_MULTIPLIER));
        }
        let pending_multiplier = self.pending_multiplier(ctx)?;
        let pending_effective_at = self.pending_effective_at(ctx)?;
        let live_pending = pending_effective_at > now;
        let old = self.effective_multiplier(ctx)?;
        self.store(ctx, asset_slot(1), new_multiplier)?;
        if pending_effective_at != 0 {
            self.write_pending(ctx, U256::ZERO, 0)?;
        }
        if live_pending {
            self.emit_update_cancelled(ctx, pending_multiplier, pending_effective_at)?;
        }
        self.emit(ctx, &[asig::T_MULTIPLIER_UPDATED], word_vec(&u256_word(new_multiplier)))?;
        self.emit_ui_multiplier_updated(ctx, old, new_multiplier, U256::from_u64(now))
    }

    fn update_ui_multiplier<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, new_multiplier: U256, effective_at: U256, privileged: bool) -> Res<()> {
        let now = ctx.env.block.timestamp;
        self.ensure_role_unless(ctx, privileged, caller, &sigs::OPERATOR_ROLE)?;
        if new_multiplier.is_zero() || new_multiplier.gt(max_supply_cap()) {
            return Err(revert_selector(asig::E_INVALID_MULTIPLIER));
        }
        if !effective_at.gt(U256::from_u64(now)) {
            return Err(revert_with(asig::E_EFFECTIVE_AT_IN_PAST, &[u256_word(effective_at)]));
        }
        if !effective_at.fits_u64() {
            return Err(revert_with(asig::E_EFFECTIVE_AT_TOO_FAR, &[u256_word(effective_at)]));
        }
        let pending_effective_at = self.pending_effective_at(ctx)?;
        if pending_effective_at > now {
            return Err(revert_with(asig::E_UI_MULTIPLIER_UPDATE_EXISTS, &[u64_word(pending_effective_at)]));
        }
        if pending_effective_at != 0 {
            let matured = self.pending_multiplier(ctx)?;
            self.store(ctx, asset_slot(1), matured)?;
        }
        let old = self.stored_multiplier(ctx)?;
        self.write_pending(ctx, new_multiplier, effective_at.low_u64())?;
        self.emit_ui_multiplier_updated(ctx, old, new_multiplier, effective_at)
    }

    fn cancel_ui_multiplier_update<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, privileged: bool) -> Res<()> {
        let now = ctx.env.block.timestamp;
        self.ensure_role_unless(ctx, privileged, caller, &sigs::OPERATOR_ROLE)?;
        let pending_multiplier = self.pending_multiplier(ctx)?;
        let pending_effective_at = self.pending_effective_at(ctx)?;
        if pending_effective_at <= now {
            return Err(revert_selector(asig::E_UI_MULTIPLIER_UPDATE_DOES_NOT_EXIST));
        }
        self.write_pending(ctx, U256::ZERO, 0)?;
        self.emit_update_cancelled(ctx, pending_multiplier, pending_effective_at)
    }

    fn update_extra_metadata<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, key: &[u8], value: &[u8], privileged: bool) -> Res<()> {
        self.ensure_role_unless(ctx, privileged, caller, &sigs::METADATA_ROLE)?;
        if key.len() == 0 {
            return Err(revert_selector(asig::E_INVALID_METADATA_KEY));
        }
        let slot = map_slot_bytes(key, asset_slot(3));
        if value.len() == 0 {
            storage::delete_bytes(ctx, &self.address, slot)?;
        } else {
            storage::write_bytes(ctx, &self.address, slot, value)?;
        }
        self.emit(ctx, &[asig::T_EXTRA_METADATA_UPDATED], encode_strings(&[key, value]))
    }

    fn batch_mint<D: Database>(&self, ctx: &mut Ctx<D>, caller: &Address, recipients: &[u8], amounts: &[u8], privileged: bool) -> Res<()> {
        self.ensure_not_paused(ctx, FEATURE_MINT)?;
        self.ensure_role_unless(ctx, privileged, caller, &sigs::MINT_ROLE)?;
        let count = recipients.len() / 32;
        let amount_count = amounts.len() / 32;
        if count != amount_count {
            let words = [u64_word(count as u64), u64_word(amount_count as u64)];
            return Err(revert_with(asig::E_LENGTH_MISMATCH, &words));
        }
        if count == 0 {
            return Err(revert_selector(asig::E_EMPTY_BATCH));
        }
        let mut index: usize = 0;
        while index < count {
            let recipient = match word_to_address(&word_at(recipients, index)) {
                Some(address) => address,
                None => return Err(Fail::Fatal),
            };
            let amount = U256::from_be_bytes(&word_at(amounts, index));
            self.mint(ctx, caller, &recipient, amount, true)?;
            index += 1;
        }
        Ok(())
    }

    fn announce<D: Database>(&self, ctx: &mut Ctx<D>, calls: &[&[u8]], id: &[u8], description: &[u8], uri: &[u8], privileged: bool) -> Res<()> {
        let caller = ctx.caller;
        self.ensure_role_unless(ctx, privileged, &caller, &sigs::OPERATOR_ROLE)?;
        let used_slot = map_slot_bytes(id, asset_slot(2));
        if storage::word_to_bool(self.load(ctx, used_slot)?)? {
            return Err(revert_with_payload(asig::E_ANNOUNCEMENT_ID_ALREADY_USED, encode_bytes(id).as_slice()));
        }
        self.store(ctx, used_slot, U256::ONE)?;
        self.emit(ctx, &[asig::T_ANNOUNCEMENT, address_word(&caller)], encode_strings(&[id, description, uri]))?;
        let announce_selector = asig::F_ANNOUNCE.to_be_bytes();
        let mut index: usize = 0;
        while index < calls.len() {
            let call = calls[index];
            if call.len() < 4 {
                return Err(revert_with_payload(asig::E_INTERNAL_CALL_MALFORMED, encode_bytes(call).as_slice()));
            }
            if call[0] == announce_selector[0] && call[1] == announce_selector[1] && call[2] == announce_selector[2] && call[3] == announce_selector[3] {
                return Err(revert_selector(asig::E_ANNOUNCEMENT_IN_PROGRESS));
            }
            match self.route(ctx, call, privileged) {
                Ok(_) => {}
                Err(fail) => {
                    if fail.is_system_error() {
                        return Err(fail);
                    }
                    return Err(revert_with_payload(asig::E_INTERNAL_CALL_FAILED, encode_bytes(call).as_slice()));
                }
            }
            index += 1;
        }
        self.emit(ctx, &[asig::T_END_ANNOUNCEMENT], encode_bytes(id))
    }

    fn handle_asset<D: Database>(&self, ctx: &mut Ctx<D>, selector: u32, args: &[u8], privileged: bool) -> Res<Vec<u8>> {
        let mut decoder = Decoder::new(args);
        let caller = ctx.caller;
        if selector == asig::F_ANNOUNCE {
            let calls = decoder.bytes_array().ok_or(bad(selector))?;
            let id = decoder.string().ok_or(bad(selector))?;
            let description = decoder.string().ok_or(bad(selector))?;
            let uri = decoder.string().ok_or(bad(selector))?;
            self.announce(ctx, calls.as_slice(), id, description, uri, privileged)?;
            return Ok(Vec::new());
        }
        if selector == asig::F_OPERATOR_ROLE {
            return Ok(word_vec(&sigs::OPERATOR_ROLE));
        }
        if selector == asig::F_WAD_PRECISION {
            return Ok(word_vec(&u256_word(wad())));
        }
        if selector == asig::F_MAX_UI_MULTIPLIER {
            return Ok(word_vec(&u256_word(max_supply_cap())));
        }
        if selector == asig::F_MULTIPLIER || selector == asig::F_UI_MULTIPLIER {
            let multiplier = self.effective_multiplier(ctx)?;
            return Ok(word_vec(&u256_word(multiplier)));
        }
        if selector == asig::F_NEW_UI_MULTIPLIER {
            let multiplier = self.new_ui_multiplier(ctx)?;
            return Ok(word_vec(&u256_word(multiplier)));
        }
        if selector == asig::F_EFFECTIVE_AT {
            let effective_at = self.pending_effective_at(ctx)?;
            return Ok(word_vec(&u64_word(effective_at)));
        }
        if selector == asig::F_TO_SCALED_BALANCE || selector == asig::F_TO_UI_AMOUNT {
            let balance = decoder.uint256().ok_or(bad(selector))?;
            let scaled = self.scale_with(ctx, balance)?;
            return Ok(word_vec(&u256_word(scaled)));
        }
        if selector == asig::F_TO_RAW_BALANCE || selector == asig::F_FROM_UI_AMOUNT {
            let balance = decoder.uint256().ok_or(bad(selector))?;
            let raw = self.unscale_with(ctx, balance)?;
            return Ok(word_vec(&u256_word(raw)));
        }
        if selector == asig::F_SCALED_BALANCE_OF || selector == asig::F_BALANCE_OF_UI {
            let account = decoder.address().ok_or(bad(selector))?;
            let balance = self.load(ctx, balance_slot(&account))?;
            let scaled = self.scale_with(ctx, balance)?;
            return Ok(word_vec(&u256_word(scaled)));
        }
        if selector == asig::F_TOTAL_SUPPLY_UI {
            let multiplier = self.effective_multiplier(ctx)?;
            let supply = self.load(ctx, core(3))?;
            let product = supply.mul_full(multiplier);
            if !product.fits_u256() {
                return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
            }
            return Ok(word_vec(&u256_word(product.low_u256().div(wad()))));
        }
        if selector == asig::F_SUPPORTS_INTERFACE {
            let interface_id = decoder.bytes4().ok_or(bad(selector))?;
            let mut supported = false;
            let mut index: usize = 0;
            while index < INTERFACE_IDS.len() {
                if INTERFACE_IDS[index] == interface_id {
                    supported = true;
                }
                index += 1;
            }
            return Ok(word_vec(&bool_word(supported)));
        }
        if selector == asig::F_IS_ANNOUNCEMENT_ID_USED {
            let id = decoder.string().ok_or(bad(selector))?;
            let used = storage::word_to_bool(self.load(ctx, map_slot_bytes(id, asset_slot(2)))?)?;
            return Ok(word_vec(&bool_word(used)));
        }
        if selector == asig::F_EXTRA_METADATA {
            let key = decoder.string().ok_or(bad(selector))?;
            let value = storage::read_string(ctx, &self.address, map_slot_bytes(key, asset_slot(3)))?;
            return Ok(encode_bytes(value.as_slice()));
        }
        if selector == asig::F_UPDATE_MULTIPLIER {
            let new_multiplier = decoder.uint256().ok_or(bad(selector))?;
            self.update_multiplier(ctx, &caller, new_multiplier, privileged)?;
            return Ok(Vec::new());
        }
        if selector == asig::F_UPDATE_UI_MULTIPLIER {
            let new_multiplier = decoder.uint256().ok_or(bad(selector))?;
            let effective_at = decoder.uint256().ok_or(bad(selector))?;
            self.update_ui_multiplier(ctx, &caller, new_multiplier, effective_at, privileged)?;
            return Ok(Vec::new());
        }
        if selector == asig::F_CANCEL_UI_MULTIPLIER_UPDATE {
            self.cancel_ui_multiplier_update(ctx, &caller, privileged)?;
            return Ok(Vec::new());
        }
        if selector == asig::F_BATCH_MINT {
            let recipients = decoder.word_array().ok_or(bad(selector))?;
            let amounts = decoder.word_array().ok_or(bad(selector))?;
            let mut index: usize = 0;
            while index < recipients.len() / 32 {
                word_to_address(&word_at(recipients, index)).ok_or(bad(selector))?;
                index += 1;
            }
            self.batch_mint(ctx, &caller, recipients, amounts, privileged)?;
            return Ok(Vec::new());
        }
        if selector == asig::F_UPDATE_EXTRA_METADATA {
            let key = decoder.string().ok_or(bad(selector))?;
            let value = decoder.string().ok_or(bad(selector))?;
            self.update_extra_metadata(ctx, &caller, key, value, privileged)?;
            return Ok(Vec::new());
        }
        Err(Fail::UnknownSelector(selector.to_be_bytes()))
    }

    fn decode_features<'a>(&self, decoder: &mut Decoder<'a>) -> Option<&'a [u8]> {
        let words = decoder.word_array()?;
        let mut index: usize = 0;
        while index < words.len() / 32 {
            let mut item = Decoder::new(&words[index * 32..index * 32 + 32]);
            item.enumeration(self.feature_count())?;
            index += 1;
        }
        Some(words)
    }

    fn handle_common<D: Database>(&self, ctx: &mut Ctx<D>, selector: u32, args: &[u8], privileged: bool) -> Res<Vec<u8>> {
        let mut decoder = Decoder::new(args);
        let caller = ctx.caller;
        let truth = word_vec(&bool_word(true));
        if selector == sig::F_NAME {
            let name = storage::read_string(ctx, &self.address, core(0))?;
            return Ok(encode_bytes(name.as_slice()));
        }
        if selector == sig::F_SYMBOL {
            let symbol = storage::read_string(ctx, &self.address, core(1))?;
            return Ok(encode_bytes(symbol.as_slice()));
        }
        if selector == sig::F_DECIMALS {
            let decimals = self.decimals(ctx)?;
            return Ok(word_vec(&u64_word(decimals as u64)));
        }
        if selector == sig::F_TOTAL_SUPPLY {
            return Ok(word_vec(&u256_word(self.load(ctx, core(3))?)));
        }
        if selector == sig::F_BALANCE_OF {
            let account = decoder.address().ok_or(bad(selector))?;
            return Ok(word_vec(&u256_word(self.load(ctx, balance_slot(&account))?)));
        }
        if selector == sig::F_ALLOWANCE {
            let owner = decoder.address().ok_or(bad(selector))?;
            let spender = decoder.address().ok_or(bad(selector))?;
            return Ok(word_vec(&u256_word(self.load(ctx, allowance_slot(&owner, &spender))?)));
        }
        if selector == sig::F_SUPPLY_CAP {
            return Ok(word_vec(&u256_word(self.load(ctx, core(12))?)));
        }
        if selector == sig::F_NONCES {
            let owner = decoder.address().ok_or(bad(selector))?;
            return Ok(word_vec(&u256_word(self.load(ctx, nonce_slot(&owner))?)));
        }
        if selector == sig::F_CONTRACT_URI {
            let uri = storage::read_string(ctx, &self.address, core(2))?;
            return Ok(encode_bytes(uri.as_slice()));
        }
        if selector == sig::F_DEFAULT_ADMIN_ROLE {
            return Ok(word_vec(&DEFAULT_ADMIN_ROLE));
        }
        if selector == sig::F_MINT_ROLE {
            return Ok(word_vec(&sigs::MINT_ROLE));
        }
        if selector == sig::F_BURN_ROLE {
            return Ok(word_vec(&sigs::BURN_ROLE));
        }
        if selector == sig::F_BURN_BLOCKED_ROLE {
            return Ok(word_vec(&sigs::BURN_BLOCKED_ROLE));
        }
        if selector == sig::F_SEIZE_ROLE {
            return Ok(word_vec(&sigs::SEIZE_ROLE));
        }
        if selector == sig::F_PAUSE_ROLE {
            return Ok(word_vec(&sigs::PAUSE_ROLE));
        }
        if selector == sig::F_UNPAUSE_ROLE {
            return Ok(word_vec(&sigs::UNPAUSE_ROLE));
        }
        if selector == sig::F_METADATA_ROLE {
            return Ok(word_vec(&sigs::METADATA_ROLE));
        }
        if selector == sig::F_TRANSFER_SENDER_POLICY {
            return Ok(word_vec(&sigs::TRANSFER_SENDER_POLICY));
        }
        if selector == sig::F_TRANSFER_RECEIVER_POLICY {
            return Ok(word_vec(&sigs::TRANSFER_RECEIVER_POLICY));
        }
        if selector == sig::F_TRANSFER_EXECUTOR_POLICY {
            return Ok(word_vec(&sigs::TRANSFER_EXECUTOR_POLICY));
        }
        if selector == sig::F_MINT_RECEIVER_POLICY {
            return Ok(word_vec(&sigs::MINT_RECEIVER_POLICY));
        }
        if selector == sig::F_SEIZE_EXEMPT_POLICY {
            return Ok(word_vec(&sigs::SEIZE_EXEMPT_POLICY));
        }
        if selector == sig::F_SEIZE_RECEIVER_POLICY {
            return Ok(word_vec(&sigs::SEIZE_RECEIVER_POLICY));
        }
        if selector == sig::F_HAS_ROLE {
            let role = decoder.word().ok_or(bad(selector))?;
            let account = decoder.address().ok_or(bad(selector))?;
            let held = self.has_role(ctx, &role, &account)?;
            return Ok(word_vec(&bool_word(held)));
        }
        if selector == sig::F_GET_ROLE_ADMIN {
            let role = decoder.word().ok_or(bad(selector))?;
            return Ok(word_vec(&u256_word(self.load(ctx, role_admin_slot(&role))?)));
        }
        if selector == sig::F_PAUSED_FEATURES {
            return self.paused_features(ctx);
        }
        if selector == sig::F_IS_PAUSED {
            let feature = decoder.enumeration(self.feature_count()).ok_or(bad(selector))?;
            let paused = self.load(ctx, core(11))?;
            let is_paused = !paused.and(U256::ONE.shl_bits(feature as u32)).is_zero();
            return Ok(word_vec(&bool_word(is_paused)));
        }
        if selector == sig::F_POLICY_ID {
            let scope = decoder.word().ok_or(bad(selector))?;
            self.ensure_supported_scope(&scope)?;
            let policy_id = self.policy_id(ctx, &scope)?;
            return Ok(word_vec(&u64_word(policy_id)));
        }
        if selector == sig::F_DOMAIN_SEPARATOR {
            let separator = self.domain_separator(ctx)?;
            return Ok(word_vec(&separator));
        }
        if selector == sig::F_EIP712_DOMAIN {
            return self.eip712_domain(ctx);
        }
        if selector == sig::F_TRANSFER || selector == sig::F_TRANSFER_WITH_MEMO {
            let to = decoder.address().ok_or(bad(selector))?;
            let amount = decoder.uint256().ok_or(bad(selector))?;
            if selector == sig::F_TRANSFER {
                self.transfer(ctx, &caller, &to, amount, privileged)?;
            } else {
                let memo = decoder.word().ok_or(bad(selector))?;
                self.transfer(ctx, &caller, &to, amount, privileged)?;
                self.emit_memo(ctx, &caller, &memo)?;
            }
            return Ok(truth);
        }
        if selector == sig::F_TRANSFER_FROM || selector == sig::F_TRANSFER_FROM_WITH_MEMO {
            let from = decoder.address().ok_or(bad(selector))?;
            let to = decoder.address().ok_or(bad(selector))?;
            let amount = decoder.uint256().ok_or(bad(selector))?;
            if selector == sig::F_TRANSFER_FROM {
                self.transfer_from(ctx, &caller, &from, &to, amount, privileged)?;
            } else {
                let memo = decoder.word().ok_or(bad(selector))?;
                self.transfer_from(ctx, &caller, &from, &to, amount, privileged)?;
                self.emit_memo(ctx, &caller, &memo)?;
            }
            return Ok(truth);
        }
        if selector == sig::F_APPROVE {
            let spender = decoder.address().ok_or(bad(selector))?;
            let amount = decoder.uint256().ok_or(bad(selector))?;
            self.approve(ctx, &caller, &spender, amount)?;
            return Ok(truth);
        }
        if selector == sig::F_MINT || selector == sig::F_MINT_WITH_MEMO {
            let to = decoder.address().ok_or(bad(selector))?;
            let amount = decoder.uint256().ok_or(bad(selector))?;
            if selector == sig::F_MINT {
                self.mint(ctx, &caller, &to, amount, privileged)?;
            } else {
                let memo = decoder.word().ok_or(bad(selector))?;
                self.mint(ctx, &caller, &to, amount, privileged)?;
                self.emit_memo(ctx, &caller, &memo)?;
            }
            return Ok(Vec::new());
        }
        if selector == sig::F_BURN || selector == sig::F_BURN_WITH_MEMO {
            let amount = decoder.uint256().ok_or(bad(selector))?;
            if selector == sig::F_BURN {
                self.burn(ctx, &caller, amount)?;
            } else {
                let memo = decoder.word().ok_or(bad(selector))?;
                self.burn(ctx, &caller, amount)?;
                self.emit_memo(ctx, &caller, &memo)?;
            }
            return Ok(Vec::new());
        }
        if selector == sig::F_BURN_BLOCKED {
            let from = decoder.address().ok_or(bad(selector))?;
            let amount = decoder.uint256().ok_or(bad(selector))?;
            self.burn_blocked(ctx, &caller, &from, amount, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_SEIZE_WITH_MEMO {
            let from = decoder.address().ok_or(bad(selector))?;
            let to = decoder.address().ok_or(bad(selector))?;
            let amount = decoder.uint256().ok_or(bad(selector))?;
            let memo = decoder.word().ok_or(bad(selector))?;
            self.seize_with_memo(ctx, &caller, &from, &to, amount, &memo)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_PAUSE || selector == sig::F_UNPAUSE {
            let features = self.decode_features(&mut decoder).ok_or(bad(selector))?;
            self.set_pause(ctx, &caller, features, selector == sig::F_PAUSE, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_UPDATE_SUPPLY_CAP {
            let new_cap = decoder.uint256().ok_or(bad(selector))?;
            self.update_supply_cap(ctx, &caller, new_cap, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_UPDATE_NAME {
            let name = decoder.string().ok_or(bad(selector))?;
            self.update_name(ctx, &caller, name, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_UPDATE_SYMBOL {
            let symbol = decoder.string().ok_or(bad(selector))?;
            self.update_symbol(ctx, &caller, symbol, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_UPDATE_CONTRACT_URI {
            let uri = decoder.string().ok_or(bad(selector))?;
            self.update_contract_uri(ctx, &caller, uri, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_GRANT_ROLE || selector == sig::F_REVOKE_ROLE || selector == sig::F_RENOUNCE_ROLE {
            let role = decoder.word().ok_or(bad(selector))?;
            let account = decoder.address().ok_or(bad(selector))?;
            if selector == sig::F_GRANT_ROLE {
                self.grant_role(ctx, &caller, &role, &account, privileged)?;
            } else if selector == sig::F_REVOKE_ROLE {
                self.revoke_role(ctx, &caller, &role, &account, privileged)?;
            } else {
                self.renounce_role(ctx, &caller, &role, &account)?;
            }
            return Ok(Vec::new());
        }
        if selector == sig::F_RENOUNCE_LAST_ADMIN {
            self.renounce_last_admin(ctx, &caller)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_SET_ROLE_ADMIN {
            let role = decoder.word().ok_or(bad(selector))?;
            let new_admin_role = decoder.word().ok_or(bad(selector))?;
            self.set_role_admin(ctx, &caller, &role, &new_admin_role, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_UPDATE_POLICY {
            let scope = decoder.word().ok_or(bad(selector))?;
            let new_policy_id = decoder.uint64().ok_or(bad(selector))?;
            self.update_policy(ctx, &caller, &scope, new_policy_id, privileged)?;
            return Ok(Vec::new());
        }
        if selector == sig::F_PERMIT {
            let owner = decoder.address().ok_or(bad(selector))?;
            let spender = decoder.address().ok_or(bad(selector))?;
            let value = decoder.uint256().ok_or(bad(selector))?;
            let deadline = decoder.uint256().ok_or(bad(selector))?;
            let v = decoder.uint8().ok_or(bad(selector))?;
            let r = decoder.word().ok_or(bad(selector))?;
            let s = decoder.word().ok_or(bad(selector))?;
            self.permit(ctx, &owner, &spender, value, deadline, v, &r, &s)?;
            return Ok(Vec::new());
        }
        Err(Fail::UnknownSelector(selector.to_be_bytes()))
    }

    pub fn route<D: Database>(&self, ctx: &mut Ctx<D>, calldata: &[u8], privileged: bool) -> Res<Vec<u8>> {
        let selector = match selector_of(calldata) {
            Some(selector) => selector,
            None => return Err(Fail::UnknownSelector([0u8; 4])),
        };
        let args = &calldata[4..];
        if self.asset {
            if self.asset_abi_has(selector) {
                return self.handle_asset(ctx, selector, args, privileged);
            }
        } else if selector == sigs::stablecoin::F_CURRENCY {
            let currency = storage::read_string(ctx, &self.address, root_slot(&sigs::STABLECOIN_ROOT, 0))?;
            return Ok(encode_bytes(currency.as_slice()));
        }
        if self.common_abi_has(selector) {
            return self.handle_common(ctx, selector, args, privileged);
        }
        Err(Fail::UnknownSelector(selector.to_be_bytes()))
    }

    pub fn initialize_stablecoin<D: Database>(&self, ctx: &mut Ctx<D>, name: &[u8], symbol: &[u8], currency: &[u8]) -> Res<()> {
        if currency.len() == 0 {
            let field: &[u8] = b"currency";
            return Err(revert_with_payload(sigs::factory::E_MISSING_REQUIRED_FIELD, encode_bytes(field).as_slice()));
        }
        let mut index: usize = 0;
        while index < currency.len() {
            if currency[index] < b'A' || currency[index] > b'Z' {
                return Err(revert_with_payload(sigs::factory::E_INVALID_CURRENCY, encode_bytes(currency).as_slice()));
            }
            index += 1;
        }
        storage::write_bytes(ctx, &self.address, core(0), name)?;
        storage::write_bytes(ctx, &self.address, core(1), symbol)?;
        self.store(ctx, core(12), max_supply_cap())?;
        storage::write_bytes(ctx, &self.address, root_slot(&sigs::STABLECOIN_ROOT, 0), currency)
    }

    pub fn initialize_asset<D: Database>(&self, ctx: &mut Ctx<D>, name: &[u8], symbol: &[u8], decimals: u8) -> Res<()> {
        storage::write_bytes(ctx, &self.address, core(0), name)?;
        storage::write_bytes(ctx, &self.address, core(1), symbol)?;
        self.store(ctx, core(12), max_supply_cap())?;
        self.store(ctx, asset_slot(0), U256::from_u64(decimals as u64))?;
        self.store(ctx, asset_slot(1), U256::ZERO)
    }
}

pub fn dispatch<D: Database>(ctx: &mut Ctx<D>, address: &Address, variant: u8, version: u8, calldata: &[u8]) -> Res<Vec<u8>> {
    if !ctx.value.is_zero() {
        return Err(revert_selector(sig::E_NON_PAYABLE));
    }
    ctx.deduct_gas(calldata_gas(calldata))?;
    if version == 0 {
        return Err(Fail::Revert(Vec::new()));
    }
    if !ctx.has_code(address)? {
        return Err(Fail::Revert(Vec::new()));
    }
    let token = Token { address: *address, asset: variant == VARIANT_ASSET, version };
    token.route(ctx, calldata, false)
}
