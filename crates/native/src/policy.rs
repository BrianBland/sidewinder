use evm::{Address, Database};
use u256::U256;

use crate::abi::{address_word, bool_word, u64_word, word_at, word_to_address, word_to_u64, word_vec, Decoder};
use crate::abi::{encode_word_array, push_u64, push_word};
use crate::activation::{calldata_gas, contains_selector, ensure_activated, selector_of};
use crate::ctx::{revert_selector, revert_with, Ctx, Fail, Res, PANIC_ENUM_CONVERSION, PANIC_UNDER_OVERFLOW};
use crate::sigs;
use crate::sigs::policy as sig;
use crate::storage;
use crate::storage::{map_slot_address, map_slot_u64, root_slot};

pub const ADDRESS: Address = [0x84, 0x53, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];

pub const ALWAYS_ALLOW_ID: u64 = 0;
pub const ALWAYS_BLOCK_ID: u64 = (1u64 << 56) | 1;
pub const BUILTIN_POLICY_COUNT: u64 = 2;
pub const COUNTER_MASK: u64 = (1u64 << 56) - 1;
pub const INVERTED_POLICY_BIT: u64 = 1u64 << 63;
pub const MAX_ACCOUNTS_PER_BATCH: usize = 64;
pub const MIN_CHILD_POLICIES: usize = 2;
pub const MAX_CHILD_POLICIES: usize = 4;
pub const BLOCKLIST_TYPE: u8 = 0;
pub const ALLOWLIST_TYPE: u8 = 1;
pub const UNION_TYPE: u8 = 2;
pub const INTERSECT_TYPE: u8 = 3;

fn policy_id_type(policy_id: u64) -> u8 {
    (policy_id >> 56) as u8
}

pub fn make_id(policy_type: u8, counter: u64) -> u64 {
    ((policy_type as u64) << 56) | (counter & COUNTER_MASK)
}

fn base_policy_id(version: u8, policy_id: u64) -> u64 {
    if version >= 3 {
        policy_id & !INVERTED_POLICY_BIT
    } else {
        policy_id
    }
}

fn max_type(version: u8) -> u8 {
    if version >= 2 {
        INTERSECT_TYPE
    } else {
        ALLOWLIST_TYPE
    }
}

fn is_well_formed(version: u8, policy_id: u64) -> bool {
    policy_id_type(policy_id) <= max_type(version)
}

fn is_composite(policy_id: u64) -> bool {
    let policy_type = policy_id_type(policy_id);
    policy_type == UNION_TYPE || policy_type == INTERSECT_TYPE
}

fn is_builtin(policy_id: u64) -> bool {
    policy_id == ALWAYS_ALLOW_ID || policy_id == ALWAYS_BLOCK_ID
}

fn policy_slot(policy_id: u64) -> U256 {
    map_slot_u64(policy_id, root_slot(&sigs::POLICY_ROOT, 0))
}

fn member_slot(policy_id: u64, account: &Address) -> U256 {
    map_slot_address(account, map_slot_u64(policy_id, root_slot(&sigs::POLICY_ROOT, 1)))
}

fn pending_slot(policy_id: u64) -> U256 {
    map_slot_u64(policy_id, root_slot(&sigs::POLICY_ROOT, 2))
}

fn counter_slot() -> U256 {
    root_slot(&sigs::POLICY_ROOT, 3)
}

fn children_slot(policy_id: u64) -> U256 {
    map_slot_u64(policy_id, root_slot(&sigs::POLICY_ROOT, 4))
}

fn exists_bit() -> U256 {
    U256::ONE.shl_bits(255)
}

fn packed_policy(admin: &Address) -> U256 {
    storage::address_to_word(admin).or(exists_bit())
}

fn packed_exists(word: U256) -> bool {
    !word.and(exists_bit()).is_zero()
}

fn packed_admin(word: U256) -> Address {
    storage::word_to_address(word)
}

fn read_member<D: Database>(ctx: &mut Ctx<D>, policy_id: u64, account: &Address) -> Res<bool> {
    let word = ctx.sload(&ADDRESS, member_slot(policy_id, account))?;
    storage::word_to_bool(word)
}

fn read_children<D: Database>(ctx: &mut Ctx<D>, policy_id: u64) -> Res<Vec<u64>> {
    storage::read_u64_vec(ctx, &ADDRESS, children_slot(policy_id))
}

fn read_pending<D: Database>(ctx: &mut Ctx<D>, policy_id: u64) -> Res<Address> {
    Ok(storage::word_to_address(ctx.sload(&ADDRESS, pending_slot(policy_id))?))
}

fn require_existing<D: Database>(ctx: &mut Ctx<D>, policy_id: u64) -> Res<U256> {
    let word = ctx.sload(&ADDRESS, policy_slot(policy_id))?;
    if !packed_exists(word) {
        return Err(revert_selector(sig::E_POLICY_NOT_FOUND));
    }
    Ok(word)
}

fn require_admin<D: Database>(ctx: &mut Ctx<D>, policy_id: u64) -> Res<Address> {
    let word = require_existing(ctx, policy_id)?;
    let caller = ctx.caller;
    if packed_admin(word) != caller {
        return Err(revert_selector(sig::E_UNAUTHORIZED));
    }
    Ok(caller)
}

fn require_batch_size(count: usize) -> Res<()> {
    if count > MAX_ACCOUNTS_PER_BATCH {
        return Err(revert_with(sig::E_BATCH_SIZE_TOO_LARGE, &[u64_word(MAX_ACCOUNTS_PER_BATCH as u64)]));
    }
    Ok(())
}

pub fn policy_exists<D: Database>(ctx: &mut Ctx<D>, version: u8, policy_id: u64) -> Res<bool> {
    let policy_id = base_policy_id(version, policy_id);
    if version == 1 && !is_well_formed(version, policy_id) {
        return Ok(false);
    }
    if is_builtin(policy_id) {
        return Ok(true);
    }
    if !is_well_formed(version, policy_id) {
        return Ok(false);
    }
    let word = ctx.sload(&ADDRESS, policy_slot(policy_id))?;
    Ok(packed_exists(word))
}

pub fn is_authorized<D: Database>(ctx: &mut Ctx<D>, version: u8, policy_id: u64, account: &Address) -> Res<bool> {
    if version == 1 {
        if !is_well_formed(version, policy_id) {
            return Ok(false);
        }
        if policy_id == ALWAYS_ALLOW_ID {
            return Ok(true);
        }
        if policy_id == ALWAYS_BLOCK_ID {
            return Ok(false);
        }
        let member = read_member(ctx, policy_id, account)?;
        if policy_id_type(policy_id) == ALLOWLIST_TYPE {
            return Ok(member);
        }
        return Ok(!member);
    }
    if policy_id == ALWAYS_ALLOW_ID {
        return Ok(true);
    }
    if policy_id == ALWAYS_BLOCK_ID {
        return Ok(false);
    }
    if version >= 3 && (policy_id & INVERTED_POLICY_BIT) != 0 {
        let base = policy_id & !INVERTED_POLICY_BIT;
        if !policy_exists(ctx, version, base)? {
            return Ok(false);
        }
        let authorized = is_authorized(ctx, version, base, account)?;
        return Ok(!authorized);
    }
    if !is_well_formed(version, policy_id) {
        return Ok(false);
    }
    let policy_type = policy_id_type(policy_id);
    if policy_type == UNION_TYPE {
        let children = read_children(ctx, policy_id)?;
        let mut index: usize = 0;
        while index < children.len() {
            if is_authorized(ctx, version, children[index], account)? {
                return Ok(true);
            }
            index += 1;
        }
        return Ok(false);
    }
    if policy_type == INTERSECT_TYPE {
        let children = read_children(ctx, policy_id)?;
        let mut index: usize = 0;
        while index < children.len() {
            if !is_authorized(ctx, version, children[index], account)? {
                return Ok(false);
            }
            index += 1;
        }
        return Ok(true);
    }
    let member = read_member(ctx, policy_id, account)?;
    if policy_type == ALLOWLIST_TYPE {
        Ok(member)
    } else {
        Ok(!member)
    }
}

fn policy_admin<D: Database>(ctx: &mut Ctx<D>, version: u8, policy_id: u64) -> Res<Address> {
    let policy_id = base_policy_id(version, policy_id);
    if !is_well_formed(version, policy_id) {
        return Ok([0u8; 20]);
    }
    let word = ctx.sload(&ADDRESS, policy_slot(policy_id))?;
    if !packed_exists(word) {
        return Ok([0u8; 20]);
    }
    Ok(packed_admin(word))
}

fn pending_policy_admin<D: Database>(ctx: &mut Ctx<D>, version: u8, policy_id: u64) -> Res<Address> {
    let policy_id = base_policy_id(version, policy_id);
    if !is_well_formed(version, policy_id) || is_builtin(policy_id) {
        return Ok([0u8; 20]);
    }
    read_pending(ctx, policy_id)
}

fn composite_child_ids<D: Database>(ctx: &mut Ctx<D>, version: u8, policy_id: u64) -> Res<Vec<u64>> {
    let policy_id = base_policy_id(version, policy_id);
    if !is_well_formed(version, policy_id) || !is_composite(policy_id) {
        return Ok(Vec::new());
    }
    read_children(ctx, policy_id)
}

fn validate_create_inputs(version: u8, admin: &Address, policy_type: u8) -> Res<()> {
    let simple = policy_type == BLOCKLIST_TYPE || policy_type == ALLOWLIST_TYPE;
    if version == 1 {
        if !simple {
            return Err(Fail::Panic(PANIC_ENUM_CONVERSION));
        }
        if *admin == [0u8; 20] {
            return Err(revert_selector(sig::E_ZERO_ADDRESS));
        }
        return Ok(());
    }
    if *admin == [0u8; 20] {
        return Err(revert_selector(sig::E_ZERO_ADDRESS));
    }
    if !simple {
        return Err(revert_selector(sig::E_INCOMPATIBLE_POLICY_TYPE));
    }
    Ok(())
}

fn ensure_initialized_and_get_counter<D: Database>(ctx: &mut Ctx<D>) -> Res<u64> {
    let counter = storage::word_to_u64(ctx.sload(&ADDRESS, counter_slot())?)?;
    if counter >= BUILTIN_POLICY_COUNT {
        return Ok(counter);
    }
    ctx.install_marker_code(&ADDRESS)?;
    let builtin = packed_policy(&[0u8; 20]);
    ctx.sstore(&ADDRESS, policy_slot(ALWAYS_ALLOW_ID), builtin)?;
    ctx.sstore(&ADDRESS, policy_slot(ALWAYS_BLOCK_ID), builtin)?;
    ctx.sstore(&ADDRESS, counter_slot(), U256::from_u64(BUILTIN_POLICY_COUNT))?;
    Ok(BUILTIN_POLICY_COUNT)
}

fn emit_admin_updated<D: Database>(ctx: &mut Ctx<D>, policy_id: u64, previous: &Address, new_admin: &Address) -> Res<()> {
    let topics = [sig::T_POLICY_ADMIN_UPDATED, u64_word(policy_id), address_word(previous), address_word(new_admin)];
    ctx.emit(&ADDRESS, &topics, Vec::new())
}

fn create_policy_inner<D: Database>(ctx: &mut Ctx<D>, admin: &Address, policy_type: u8) -> Res<u64> {
    let counter = ensure_initialized_and_get_counter(ctx)?;
    if counter >= COUNTER_MASK {
        return Err(Fail::Panic(PANIC_UNDER_OVERFLOW));
    }
    ctx.sstore(&ADDRESS, counter_slot(), U256::from_u64(counter + 1))?;
    let policy_id = make_id(policy_type, counter);
    ctx.sstore(&ADDRESS, policy_slot(policy_id), packed_policy(admin))?;
    let caller = ctx.caller;
    let topics = [sig::T_POLICY_CREATED, u64_word(policy_id), address_word(&caller)];
    ctx.emit(&ADDRESS, &topics, word_vec(&u64_word(policy_type as u64)))?;
    emit_admin_updated(ctx, policy_id, &[0u8; 20], admin)?;
    Ok(policy_id)
}

fn emit_membership<D: Database>(ctx: &mut Ctx<D>, allowlist: bool, policy_id: u64, updater: &Address, flag: bool, accounts: &[u8]) -> Res<()> {
    let topic = if allowlist { sig::T_ALLOWLIST_UPDATED } else { sig::T_BLOCKLIST_UPDATED };
    let mut data: Vec<u8> = Vec::with_capacity(96 + accounts.len());
    push_word(&mut data, &bool_word(flag));
    push_u64(&mut data, 64);
    push_u64(&mut data, (accounts.len() / 32) as u64);
    data.extend_from_slice(accounts);
    ctx.emit(&ADDRESS, &[topic, u64_word(policy_id), address_word(updater)], data)
}

fn account_at(accounts: &[u8], index: usize) -> Address {
    let mut out = [0u8; 20];
    let mut at: usize = 0;
    while at < 20 {
        out[at] = accounts[index * 32 + 12 + at];
        at += 1;
    }
    out
}

fn create_policy_with_accounts<D: Database>(ctx: &mut Ctx<D>, version: u8, admin: &Address, policy_type: u8, accounts: &[u8]) -> Res<u64> {
    validate_create_inputs(version, admin, policy_type)?;
    let count = accounts.len() / 32;
    require_batch_size(count)?;
    let policy_id = create_policy_inner(ctx, admin, policy_type)?;
    let caller = ctx.caller;
    let mut index: usize = 0;
    while index < count {
        let account = account_at(accounts, index);
        ctx.sstore(&ADDRESS, member_slot(policy_id, &account), U256::ONE)?;
        index += 1;
    }
    emit_membership(ctx, policy_type == ALLOWLIST_TYPE, policy_id, &caller, true, accounts)?;
    Ok(policy_id)
}

fn require_child_range(count: usize) -> Res<()> {
    if count < MIN_CHILD_POLICIES || count > MAX_CHILD_POLICIES {
        return Err(revert_selector(sig::E_CHILD_POLICIES_OUTSIDE_OF_RANGE));
    }
    Ok(())
}

fn validate_children<D: Database>(ctx: &mut Ctx<D>, version: u8, children: &[u64]) -> Res<()> {
    let mut index: usize = 0;
    while index < children.len() {
        require_existing(ctx, base_policy_id(version, children[index]))?;
        index += 1;
    }
    index = 0;
    while index < children.len() {
        let base = base_policy_id(version, children[index]);
        if is_builtin(base) || is_composite(base) {
            return Err(revert_with(sig::E_INVALID_CHILD_POLICY, &[u64_word(children[index])]));
        }
        index += 1;
    }
    Ok(())
}

fn emit_composite_updated<D: Database>(ctx: &mut Ctx<D>, policy_id: u64, children: &[u64]) -> Res<()> {
    let mut words: Vec<u8> = Vec::with_capacity(children.len() * 32);
    let mut index: usize = 0;
    while index < children.len() {
        push_u64(&mut words, children[index]);
        index += 1;
    }
    let caller = ctx.caller;
    let topics = [sig::T_COMPOSITE_POLICY_UPDATED, u64_word(policy_id), address_word(&caller)];
    ctx.emit(&ADDRESS, &topics, encode_word_array(words.as_slice()))
}

fn create_composite_policy<D: Database>(ctx: &mut Ctx<D>, version: u8, admin: &Address, policy_type: u8, children: &[u64]) -> Res<u64> {
    if *admin == [0u8; 20] {
        return Err(revert_selector(sig::E_ZERO_ADDRESS));
    }
    if policy_type != UNION_TYPE && policy_type != INTERSECT_TYPE {
        return Err(revert_selector(sig::E_INCOMPATIBLE_POLICY_TYPE));
    }
    require_child_range(children.len())?;
    validate_children(ctx, version, children)?;
    let policy_id = create_policy_inner(ctx, admin, policy_type)?;
    storage::write_u64_vec(ctx, &ADDRESS, children_slot(policy_id), children)?;
    emit_composite_updated(ctx, policy_id, children)?;
    Ok(policy_id)
}

fn update_composite<D: Database>(ctx: &mut Ctx<D>, version: u8, policy_id: u64, children: &[u64]) -> Res<()> {
    let word = require_existing(ctx, policy_id)?;
    if !is_composite(policy_id) {
        return Err(revert_selector(sig::E_INCOMPATIBLE_POLICY_TYPE));
    }
    if packed_admin(word) != ctx.caller {
        return Err(revert_selector(sig::E_UNAUTHORIZED));
    }
    require_child_range(children.len())?;
    validate_children(ctx, version, children)?;
    storage::write_u64_vec(ctx, &ADDRESS, children_slot(policy_id), children)?;
    emit_composite_updated(ctx, policy_id, children)
}

fn stage_update_admin<D: Database>(ctx: &mut Ctx<D>, policy_id: u64, new_admin: &Address) -> Res<()> {
    let caller = require_admin(ctx, policy_id)?;
    ctx.sstore(&ADDRESS, pending_slot(policy_id), storage::address_to_word(new_admin))?;
    let topics = [sig::T_POLICY_ADMIN_STAGED, u64_word(policy_id), address_word(&caller), address_word(new_admin)];
    ctx.emit(&ADDRESS, &topics, Vec::new())
}

fn finalize_update_admin<D: Database>(ctx: &mut Ctx<D>, policy_id: u64) -> Res<()> {
    let word = require_existing(ctx, policy_id)?;
    let pending = read_pending(ctx, policy_id)?;
    if pending == [0u8; 20] {
        return Err(revert_selector(sig::E_NO_PENDING_ADMIN));
    }
    let caller = ctx.caller;
    if pending != caller {
        return Err(revert_selector(sig::E_UNAUTHORIZED));
    }
    let previous = packed_admin(word);
    ctx.sstore(&ADDRESS, policy_slot(policy_id), packed_policy(&caller))?;
    ctx.sstore(&ADDRESS, pending_slot(policy_id), U256::ZERO)?;
    emit_admin_updated(ctx, policy_id, &previous, &caller)
}

fn renounce_admin<D: Database>(ctx: &mut Ctx<D>, policy_id: u64) -> Res<()> {
    let caller = require_admin(ctx, policy_id)?;
    ctx.sstore(&ADDRESS, policy_slot(policy_id), packed_policy(&[0u8; 20]))?;
    ctx.sstore(&ADDRESS, pending_slot(policy_id), U256::ZERO)?;
    emit_admin_updated(ctx, policy_id, &caller, &[0u8; 20])
}

fn update_membership<D: Database>(ctx: &mut Ctx<D>, policy_id: u64, expected_type: u8, add: bool, accounts: &[u8]) -> Res<()> {
    let word = require_existing(ctx, policy_id)?;
    if policy_id_type(policy_id) != expected_type {
        return Err(revert_selector(sig::E_INCOMPATIBLE_POLICY_TYPE));
    }
    let caller = ctx.caller;
    if packed_admin(word) != caller {
        return Err(revert_selector(sig::E_UNAUTHORIZED));
    }
    let count = accounts.len() / 32;
    require_batch_size(count)?;
    let mut index: usize = 0;
    while index < count {
        let account = account_at(accounts, index);
        let value = if add { U256::ONE } else { U256::ZERO };
        ctx.sstore(&ADDRESS, member_slot(policy_id, &account), value)?;
        index += 1;
    }
    emit_membership(ctx, expected_type == ALLOWLIST_TYPE, policy_id, &caller, add, accounts)
}

fn decode_addresses<'a>(decoder: &mut Decoder<'a>) -> Option<&'a [u8]> {
    let words = decoder.word_array()?;
    let mut index: usize = 0;
    while index < words.len() / 32 {
        word_to_address(&word_at(words, index))?;
        index += 1;
    }
    Some(words)
}

fn decode_ids(decoder: &mut Decoder) -> Option<Vec<u64>> {
    let words = decoder.word_array()?;
    let mut out: Vec<u64> = Vec::with_capacity(words.len() / 32);
    let mut index: usize = 0;
    while index < words.len() / 32 {
        out.push(word_to_u64(&word_at(words, index))?);
        index += 1;
    }
    Some(out)
}

fn activated<D: Database>(ctx: &mut Ctx<D>) -> Res<()> {
    ensure_activated(ctx, &sigs::FEATURE_POLICY_REGISTRY)
}

fn route<D: Database>(ctx: &mut Ctx<D>, version: u8, selector: u32, args: &[u8]) -> Res<Vec<u8>> {
    let mut decoder = Decoder::new(args);
    let enum_count: u8 = if version >= 2 { 4 } else { 2 };
    let malformed = Fail::AbiDecode(selector.to_be_bytes());
    if selector == sig::F_IS_AUTHORIZED {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let account = decoder.address().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let authorized = is_authorized(ctx, version, policy_id, &account)?;
        return Ok(word_vec(&bool_word(authorized)));
    }
    if selector == sig::F_MIN_COMPOSITE_CHILD_POLICIES {
        return Ok(word_vec(&u64_word(MIN_CHILD_POLICIES as u64)));
    }
    if selector == sig::F_MAX_COMPOSITE_CHILD_POLICIES {
        return Ok(word_vec(&u64_word(MAX_CHILD_POLICIES as u64)));
    }
    if selector == sig::F_POLICY_EXISTS {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let exists = policy_exists(ctx, version, policy_id)?;
        return Ok(word_vec(&bool_word(exists)));
    }
    if selector == sig::F_POLICY_ADMIN {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let admin = policy_admin(ctx, version, policy_id)?;
        return Ok(word_vec(&address_word(&admin)));
    }
    if selector == sig::F_PENDING_POLICY_ADMIN {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let pending = pending_policy_admin(ctx, version, policy_id)?;
        return Ok(word_vec(&address_word(&pending)));
    }
    if selector == sig::F_COMPOSITE_POLICY_CHILD_IDS {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let children = composite_child_ids(ctx, version, policy_id)?;
        let mut words: Vec<u8> = Vec::with_capacity(children.len() * 32);
        let mut index: usize = 0;
        while index < children.len() {
            push_u64(&mut words, children[index]);
            index += 1;
        }
        return Ok(encode_word_array(words.as_slice()));
    }
    if selector == sig::F_INVERTED_POLICY_ID {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        return Ok(word_vec(&u64_word(policy_id ^ INVERTED_POLICY_BIT)));
    }
    if selector == sig::F_CREATE_POLICY {
        let admin = decoder.address().ok_or(malformed)?;
        let policy_type = decoder.enumeration(enum_count).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        activated(ctx)?;
        validate_create_inputs(version, &admin, policy_type)?;
        let policy_id = create_policy_inner(ctx, &admin, policy_type)?;
        return Ok(word_vec(&u64_word(policy_id)));
    }
    if selector == sig::F_CREATE_POLICY_WITH_ACCOUNTS {
        let admin = decoder.address().ok_or(malformed)?;
        let policy_type = decoder.enumeration(enum_count).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let accounts = decode_addresses(&mut decoder).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        activated(ctx)?;
        let policy_id = create_policy_with_accounts(ctx, version, &admin, policy_type, accounts)?;
        return Ok(word_vec(&u64_word(policy_id)));
    }
    if selector == sig::F_CREATE_COMPOSITE_POLICY {
        let admin = decoder.address().ok_or(malformed)?;
        let policy_type = decoder.enumeration(enum_count).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let children = decode_ids(&mut decoder).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        activated(ctx)?;
        let policy_id = create_composite_policy(ctx, version, &admin, policy_type, children.as_slice())?;
        return Ok(word_vec(&u64_word(policy_id)));
    }
    if selector == sig::F_UPDATE_COMPOSITE {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let children = decode_ids(&mut decoder).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        activated(ctx)?;
        update_composite(ctx, version, policy_id, children.as_slice())?;
        return Ok(Vec::new());
    }
    if selector == sig::F_STAGE_UPDATE_ADMIN {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let new_admin = decoder.address().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        activated(ctx)?;
        stage_update_admin(ctx, policy_id, &new_admin)?;
        return Ok(Vec::new());
    }
    if selector == sig::F_FINALIZE_UPDATE_ADMIN {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        activated(ctx)?;
        finalize_update_admin(ctx, policy_id)?;
        return Ok(Vec::new());
    }
    if selector == sig::F_RENOUNCE_ADMIN {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        activated(ctx)?;
        renounce_admin(ctx, policy_id)?;
        return Ok(Vec::new());
    }
    if selector == sig::F_UPDATE_ALLOWLIST || selector == sig::F_UPDATE_BLOCKLIST {
        let policy_id = decoder.uint64().ok_or(malformed)?;
        let flag = decoder.boolean().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let accounts = decode_addresses(&mut decoder).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        activated(ctx)?;
        let expected = if selector == sig::F_UPDATE_ALLOWLIST { ALLOWLIST_TYPE } else { BLOCKLIST_TYPE };
        update_membership(ctx, policy_id, expected, flag, accounts)?;
        return Ok(Vec::new());
    }
    Err(Fail::UnknownSelector(selector.to_be_bytes()))
}

pub fn dispatch<D: Database>(ctx: &mut Ctx<D>, calldata: &[u8], version: u8) -> Res<Vec<u8>> {
    if !ctx.value.is_zero() {
        return Err(revert_selector(sig::E_NON_PAYABLE));
    }
    ctx.deduct_gas(calldata_gas(calldata))?;
    if version == 0 {
        return Err(Fail::Revert(Vec::new()));
    }
    let selector = match selector_of(calldata) {
        Some(selector) => selector,
        None => return Err(Fail::UnknownSelector([0u8; 4])),
    };
    let valid = if version >= 3 {
        contains_selector(&sig::FUNCTIONS, selector)
    } else if version == 2 {
        contains_selector(&sigs::policy_v2::FUNCTIONS, selector)
    } else {
        contains_selector(&sigs::policy_v1::FUNCTIONS, selector)
    };
    if !valid {
        return Err(Fail::UnknownSelector(selector.to_be_bytes()));
    }
    route(ctx, version, selector, &calldata[4..])
}
