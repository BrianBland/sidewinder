use evm::{Database, Desk, Served};
use jit::frame::{BROKE, DONE, HELPER_COUNT, REFUSED};
use u256::{slot::whole, Divisor, Modulus, U256};

use crate::engine::Context;

pub type Helper = unsafe extern "C" fn(*mut Context, u64, u64) -> u64;

#[inline(always)]
unsafe fn argument(context: *mut Context, index: usize) -> U256 {
    unsafe {
        let limbs = (&raw const (*context).arguments[index]).cast::<u64>();
        U256([limbs.read_volatile(), limbs.add(1).read_volatile(), limbs.add(2).read_volatile(), limbs.add(3).read_volatile()])
    }
}

#[inline(always)]
unsafe fn answer(context: *mut Context, out: &U256) {
    unsafe {
        let limbs = (&raw mut (*context).result).cast::<u64>();
        for (index, limb) in out.0.iter().enumerate() {
            limbs.add(index).write_volatile(*limb);
        }
    }
}

macro_rules! plain {
    ($name:ident, |$a:ident, $b:ident, $c:ident| $value:expr) => {
        unsafe extern "C" fn $name(context: *mut Context, _: u64, _: u64) -> u64 {
            unsafe {
                let ($a, $b, $c) = (argument(context, 0), argument(context, 1), argument(context, 2));
                (*context).result = whole($value);
            }
            DONE
        }
    };
}

plain!(div, |a, b, _c| a.div(b));
plain!(sdiv, |a, b, _c| a.sdiv(b));
plain!(rem, |a, b, _c| a.rem(b));
plain!(smod, |a, b, _c| a.smod(b));
plain!(addmod, |a, b, c| a.addmod(b, c));
plain!(mulmod, |a, b, c| a.mulmod(b, c));
plain!(shl, |a, b, _c| b.shl(a));
plain!(shr, |a, b, _c| b.shr(a));
plain!(sar, |a, b, _c| b.sar(a));
plain!(byte, |a, b, _c| b.byte(a));
plain!(signextend, |a, b, _c| b.signextend(a));
plain!(clz, |a, _b, _c| a.clz());

macro_rules! known {
    ($name:ident, $record:ty, |$a:ident, $b:ident, $by:ident| $value:expr) => {
        unsafe extern "C" fn $name(context: *mut Context, record: u64, _: u64) -> u64 {
            unsafe {
                let ($a, $b, $by) = (argument(context, 0), argument(context, 1), &*(record as *const $record));
                (*context).result = whole($value);
            }
            DONE
        }
    };
}

known!(div_by, Divisor, |a, _b, by| a.div_by(by));
known!(mod_by, Divisor, |a, _b, by| a.rem_by(by));
known!(sdiv_by, Divisor, |a, _b, by| a.abs().div_by(by).negated_if(a.is_negative()));
known!(smod_by, Divisor, |a, _b, by| a.abs().rem_by(by).negated_if(a.is_negative()));
known!(mulmod_by, Modulus, |a, b, by| by.mulmod(a, b));

unsafe extern "C" fn fits(context: *mut Context, _: u64, _: u64) -> u64 {
    let (x, y) = unsafe { (argument(context, 0), argument(context, 1)) };
    let [_, _, _, _, high @ ..] = x.mul_full(y).0;
    if x.is_zero() || high != [0; 4] { REFUSED } else { DONE }
}

macro_rules! served {
    ($name:ident, $moves:expr, |$desk:ident, $first:ident, $second:ident, $at:ident| $action:expr) => {
        unsafe extern "C" fn $name<D: Database>(context: *mut Context, $first: u64, $second: u64) -> u64 {
            unsafe {
                let $desk = &mut *(*context).desk.cast::<Desk<D>>();
                let $at = |index: usize| argument(context, index);
                $desk.gas = (*context).gas;
                let outcome = $action;
                (*context).gas = $desk.gas;
                answer(context, &$desk.out);
                if $moves {
                    (*context).look($desk);
                }
                match outcome {
                    Served::Done => DONE,
                    Served::Refused => REFUSED,
                    Served::Broke => BROKE,
                }
            }
        }
    };
}

served!(power, false, |desk, _f, _s, at| desk.power(at(0), at(1)));
served!(keccak, true, |desk, _f, _s, at| desk.keccak(at(0), at(1)));
served!(copy_input, true, |desk, _f, _s, at| desk.copy_input(at(0), at(1), at(2)));
served!(copy_code, true, |desk, _f, _s, at| desk.copy_code(at(0), at(1), at(2)));
served!(copy_output, true, |desk, _f, _s, at| desk.copy_output(at(0), at(1), at(2)));
served!(copy_memory, true, |desk, _f, _s, at| desk.copy_memory(at(0), at(1), at(2)));
served!(load, false, |desk, _f, _s, at| desk.load(at(0)));
served!(store, false, |desk, _f, _s, at| desk.store(at(0), at(1)));
served!(load_transient, false, |desk, _f, _s, at| desk.load_transient(at(0)));
served!(store_transient, false, |desk, _f, _s, at| desk.store_transient(at(0), at(1)));
served!(own_balance, false, |desk, _f, _s, _at| desk.own_balance());
served!(balance, false, |desk, _f, _s, at| desk.balance(at(0)));
served!(code_size, false, |desk, _f, _s, at| desk.code_size(at(0)));
served!(code_hash, false, |desk, _f, _s, at| desk.code_hash(at(0)));
served!(log0, true, |desk, _f, _s, at| desk.log(0, at(0), at(1), &[U256::ZERO; 4]));
served!(log1, true, |desk, _f, _s, at| desk.log(1, at(0), at(1), &[at(2), U256::ZERO, U256::ZERO, U256::ZERO]));
served!(log2, true, |desk, _f, _s, at| desk.log(2, at(0), at(1), &[at(2), at(3), U256::ZERO, U256::ZERO]));
served!(log3, true, |desk, _f, _s, at| desk.log(3, at(0), at(1), &[at(2), at(3), at(4), U256::ZERO]));
served!(log4, true, |desk, _f, _s, at| desk.log(4, at(0), at(1), &[at(2), at(3), at(4), at(5)]));
served!(input_word, false, |desk, _f, _s, at| desk.input_word(at(0)));
served!(grow, true, |desk, first, second, _at| desk.grow(first, second));

pub struct Table<D>(core::marker::PhantomData<D>);

impl<D: Database> Table<D> {
    pub const HELPERS: [Helper; HELPER_COUNT] = [
        div,
        sdiv,
        rem,
        smod,
        addmod,
        mulmod,
        shl,
        shr,
        sar,
        byte,
        signextend,
        clz,
        power::<D>,
        keccak::<D>,
        copy_input::<D>,
        copy_code::<D>,
        copy_output::<D>,
        copy_memory::<D>,
        load::<D>,
        store::<D>,
        load_transient::<D>,
        store_transient::<D>,
        own_balance::<D>,
        balance::<D>,
        code_size::<D>,
        code_hash::<D>,
        log0::<D>,
        log1::<D>,
        log2::<D>,
        log3::<D>,
        log4::<D>,
        input_word::<D>,
        grow::<D>,
        div_by,
        mod_by,
        sdiv_by,
        smod_by,
        mulmod_by,
        fits,
    ];
}
