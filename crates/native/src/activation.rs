use chainspec::{Feature, Fork};
use evm::{Address, Database};
use u256::U256;

use crate::abi::{address_word, bool_word, word_vec, Decoder, Word};
use crate::ctx::{revert_selector, revert_with, Ctx, Fail, Res, CALLDATA_WORD_GAS};
use crate::sigs;
use crate::sigs::activation as sig;
use crate::storage::{address_to_word, map_slot_word, root_slot, word_to_address, word_to_bool};

pub const ADDRESS: Address = [0x84, 0x53, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];

pub struct AdminConfig {
    pub fallback: Option<Address>,
    pub state_enabled: bool,
}

pub fn feature_slot(feature: &Word) -> U256 {
    map_slot_word(feature, root_slot(&sigs::ACTIVATION_ROOT, 0))
}

pub fn admin_slot() -> U256 {
    root_slot(&sigs::ACTIVATION_ROOT, 1)
}

pub fn selector_of(calldata: &[u8]) -> Option<u32> {
    if calldata.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([calldata[0], calldata[1], calldata[2], calldata[3]]))
}

pub fn contains_selector(list: &[u32], selector: u32) -> bool {
    let mut index: usize = 0;
    while index < list.len() {
        if list[index] == selector {
            return true;
        }
        index += 1;
    }
    false
}

pub fn calldata_gas(calldata: &[u8]) -> u64 {
    (((calldata.len() as u64) + 31) / 32).saturating_mul(CALLDATA_WORD_GAS)
}

pub fn is_activated<D: Database>(ctx: &mut Ctx<D>, feature: &Word) -> Res<bool> {
    let word = ctx.sload(&ADDRESS, feature_slot(feature))?;
    word_to_bool(word)
}

pub fn ensure_activated<D: Database>(ctx: &mut Ctx<D>, feature: &Word) -> Res<()> {
    if is_activated(ctx, feature)? {
        return Ok(());
    }
    Err(revert_with(sig::E_FEATURE_NOT_ACTIVATED, &[*feature]))
}

fn admin<D: Database>(ctx: &mut Ctx<D>, config: &AdminConfig) -> Res<Address> {
    if config.state_enabled {
        let stored = word_to_address(ctx.sload(&ADDRESS, admin_slot())?);
        if stored != [0u8; 20] {
            return Ok(stored);
        }
    }
    match config.fallback {
        Some(address) => Ok(address),
        None => Ok([0u8; 20]),
    }
}

fn require_admin_caller<D: Database>(ctx: &mut Ctx<D>, config: &AdminConfig) -> Res<Address> {
    let caller = ctx.caller;
    if caller == [0u8; 20] {
        return Err(revert_with(sig::E_UNAUTHORIZED, &[address_word(&caller)]));
    }
    let current = admin(ctx, config)?;
    if current == [0u8; 20] || caller != current {
        return Err(revert_with(sig::E_UNAUTHORIZED, &[address_word(&caller)]));
    }
    Ok(caller)
}

fn set_activated<D: Database>(ctx: &mut Ctx<D>, feature: &Word, target: bool, config: &AdminConfig) -> Res<()> {
    if ctx.is_static {
        return Err(revert_selector(sig::E_STATIC_CALL_NOT_ALLOWED));
    }
    let caller = require_admin_caller(ctx, config)?;
    let slot = feature_slot(feature);
    let current = word_to_bool(ctx.sload(&ADDRESS, slot)?)?;
    if target && current {
        return Err(revert_with(sig::E_ALREADY_ACTIVATED, &[*feature]));
    }
    if !target && !current {
        return Err(revert_with(sig::E_FEATURE_NOT_ACTIVATED, &[*feature]));
    }
    let caller_word = address_word(&caller);
    if target {
        ctx.install_marker_code(&ADDRESS)?;
        ctx.sstore(&ADDRESS, slot, U256::ONE)?;
        ctx.emit(&ADDRESS, &[sig::T_FEATURE_ACTIVATED, *feature, caller_word], Vec::new())
    } else {
        ctx.sstore(&ADDRESS, slot, U256::ZERO)?;
        ctx.emit(&ADDRESS, &[sig::T_FEATURE_DEACTIVATED, *feature, caller_word], Vec::new())
    }
}

fn set_admin<D: Database>(ctx: &mut Ctx<D>, new_admin: &Address, config: &AdminConfig) -> Res<()> {
    if ctx.is_static {
        return Err(revert_selector(sig::E_STATIC_CALL_NOT_ALLOWED));
    }
    if !config.state_enabled {
        return Err(revert_selector(sig::E_ADMIN_STORAGE_NOT_ENABLED));
    }
    if *new_admin == [0u8; 20] {
        return Err(revert_selector(sig::E_ZERO_ADMIN_ADDRESS));
    }
    let caller = require_admin_caller(ctx, config)?;
    ctx.install_marker_code(&ADDRESS)?;
    ctx.sstore(&ADDRESS, admin_slot(), address_to_word(new_admin))?;
    let caller_word = address_word(&caller);
    ctx.emit(&ADDRESS, &[sig::T_ADMIN_CHANGED, caller_word, address_word(new_admin), caller_word], Vec::new())
}

fn inner<D: Database>(ctx: &mut Ctx<D>, calldata: &[u8], config: &AdminConfig) -> Res<Vec<u8>> {
    let selector = match selector_of(calldata) {
        Some(selector) => selector,
        None => return Err(Fail::UnknownSelector([0u8; 4])),
    };
    let raw = selector.to_be_bytes();
    if !config.state_enabled && selector == sig::F_SET_ADMIN {
        return Err(Fail::UnknownSelector(raw));
    }
    let mut decoder = Decoder::new(&calldata[4..]);
    let malformed = Fail::AbiDecode(raw);
    if selector == sig::F_IS_ACTIVATED {
        let feature = decoder.word().ok_or(malformed)?;
        let activated = is_activated(ctx, &feature)?;
        return Ok(word_vec(&bool_word(activated)));
    }
    if selector == sig::F_CHECK_ACTIVATED {
        let feature = decoder.word().ok_or(malformed)?;
        ensure_activated(ctx, &feature)?;
        return Ok(Vec::new());
    }
    if selector == sig::F_ACTIVATE {
        let feature = decoder.word().ok_or(malformed)?;
        set_activated(ctx, &feature, true, config)?;
        return Ok(Vec::new());
    }
    if selector == sig::F_DEACTIVATE {
        let feature = decoder.word().ok_or(malformed)?;
        set_activated(ctx, &feature, false, config)?;
        return Ok(Vec::new());
    }
    if selector == sig::F_SET_ADMIN {
        let new_admin = decoder.address().ok_or(malformed)?;
        set_admin(ctx, &new_admin, config)?;
        return Ok(Vec::new());
    }
    if selector == sig::F_ADMIN {
        let current = admin(ctx, config)?;
        return Ok(word_vec(&address_word(&current)));
    }
    Err(Fail::UnknownSelector(raw))
}

pub fn dispatch<D: Database>(ctx: &mut Ctx<D>, calldata: &[u8], fork: Fork, fallback: Option<Address>) -> Res<Vec<u8>> {
    if fork.has(Feature::ActivationRegistryRejectsValue) && !ctx.value.is_zero() {
        return Err(revert_selector(sig::E_NON_PAYABLE));
    }
    ctx.deduct_gas(calldata_gas(calldata))?;
    let config = AdminConfig { fallback, state_enabled: fork.has(Feature::StatefulActivationAdmin) };
    inner(ctx, calldata, &config)
}
