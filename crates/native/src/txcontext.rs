use evm::{Address, Database};
use u256::U256;

use crate::abi::{address_word, word_vec, Word};
use crate::activation::selector_of;
use crate::ctx::{revert_selector, Ctx, Fail, Res};
use crate::sigs::txcontext as sig;

pub const ADDRESS: Address = [0x81, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa, 0x02];
pub const SENDER_SLOT: u64 = 0;
pub const PAYER_SLOT: u64 = 1;
pub const SENDER_ACTOR_ID_SLOT: u64 = 2;
pub const OUTPUT_WORD_GAS: u64 = 3;

fn context_word<D: Database>(ctx: &mut Ctx<D>, slot: u64) -> Word {
    let raw = ctx.tload_unmetered(&ADDRESS, U256::from_u64(slot));
    if raw.is_zero() {
        return address_word(&ctx.env.tx.origin);
    }
    raw.to_be_bytes()
}

fn inner<D: Database>(ctx: &mut Ctx<D>, calldata: &[u8]) -> Res<Vec<u8>> {
    let selector = match selector_of(calldata) {
        Some(selector) => selector,
        None => return Err(Fail::UnknownSelector([0u8; 4])),
    };
    if selector == sig::F_GET_TRANSACTION_SENDER || selector == sig::F_GET_TRANSACTION_PAYER {
        let slot = if selector == sig::F_GET_TRANSACTION_SENDER { SENDER_SLOT } else { PAYER_SLOT };
        let mut word = context_word(ctx, slot);
        let mut index: usize = 0;
        while index < 12 {
            word[index] = 0;
            index += 1;
        }
        return Ok(word_vec(&word));
    }
    if selector == sig::F_GET_TRANSACTION_SENDER_ACTOR_ID {
        return Ok(word_vec(&context_word(ctx, SENDER_ACTOR_ID_SLOT)));
    }
    Err(Fail::UnknownSelector(selector.to_be_bytes()))
}

pub fn dispatch<D: Database>(ctx: &mut Ctx<D>, calldata: &[u8]) -> Res<Vec<u8>> {
    if !ctx.value.is_zero() {
        return Err(revert_selector(sig::E_NON_PAYABLE));
    }
    let output = inner(ctx, calldata)?;
    let words = ((output.len() as u64) + 31) / 32;
    ctx.deduct_gas(words * OUTPUT_WORD_GAS)?;
    Ok(output)
}
