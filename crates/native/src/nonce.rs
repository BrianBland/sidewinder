use evm::{Address, Database};
use u256::U256;

use crate::abi::{u64_word, word_vec, Decoder};
use crate::activation::{calldata_gas, selector_of};
use crate::ctx::{revert_selector, Ctx, Fail, Res};
use crate::sigs;
use crate::sigs::nonce as sig;
use crate::storage::{map_slot_address, map_slot_word, root_slot, word_to_u64};

pub const ADDRESS: Address = [0x81, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa, 0x01];

pub fn nonce_slot(account: &Address, nonce_key: U256) -> U256 {
    map_slot_word(&nonce_key.to_be_bytes(), map_slot_address(account, root_slot(&sigs::NONCE_ROOT, 0)))
}

pub fn dispatch<D: Database>(ctx: &mut Ctx<D>, calldata: &[u8]) -> Res<Vec<u8>> {
    if !ctx.value.is_zero() {
        return Err(revert_selector(sig::E_NON_PAYABLE));
    }
    ctx.deduct_gas(calldata_gas(calldata))?;
    let selector = match selector_of(calldata) {
        Some(selector) => selector,
        None => return Err(Fail::UnknownSelector([0u8; 4])),
    };
    if selector != sig::F_GET_NONCE {
        return Err(Fail::UnknownSelector(selector.to_be_bytes()));
    }
    let mut decoder = Decoder::new(&calldata[4..]);
    let account = decoder.address().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
    let nonce_key = decoder.uint256().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
    if nonce_key.is_zero() {
        return Err(revert_selector(sig::E_PROTOCOL_NONCE_NOT_SUPPORTED));
    }
    let nonce = word_to_u64(ctx.sload(&ADDRESS, nonce_slot(&account, nonce_key))?)?;
    Ok(word_vec(&u64_word(nonce)))
}
