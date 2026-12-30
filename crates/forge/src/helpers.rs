#[cfg(feature = "rattle")]
use core::ptr::{read as take, write as put};
#[cfg(not(feature = "rattle"))]
use core::ptr::{read_volatile as take, write_volatile as put};

use evm::{Database, Desk, Served};
use jit::frame::{BROKE, DONE, HELPER_COUNT, REFUSED};
use u256::{slot::whole, Divisor, Modulus, U256};

use crate::engine::Context;


pub type Helper = unsafe extern "C" fn(*mut Context, u64, u64) -> u64;

#[inline(always)]
unsafe fn argument(context: *mut Context, index: usize) -> U256 {
    unsafe {
        let limbs = (&raw const (*context).arguments[index]).cast::<u64>();
        U256([take(limbs), take(limbs.add(1)), take(limbs.add(2)), take(limbs.add(3))])
    }
}

#[inline(always)]
unsafe fn answer(context: *mut Context, out: &U256) {
    unsafe {
        let limbs = (&raw mut (*context).result).cast::<u64>();
        for (index, limb) in out.0.iter().enumerate() {
            put(limbs.add(index), *limb);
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
    ($which:literal, $name:ident, $moves:expr, |$desk:ident, $first:ident, $second:ident, $at:ident| $action:expr) => {
        mod $name {
            use super::*;

            #[inline(always)]
            pub unsafe fn run<D: Database>(context: *mut Context, $first: u64, $second: u64) -> u64 {
                unsafe {
                    let $desk = &mut *(*context).desk.cast::<Desk<D>>();
                    let $at = |index: usize| argument(context, index);
                    $desk.gas = (*context).gas;
                    let outcome = $action;
                    (*context).gas = $desk.gas;
                    answer(context, &$desk.out);
                    if $moves {
                        (*context).look($desk.memory, $desk.frame);
                    }
                    match outcome {
                        Served::Done => DONE,
                        Served::Refused => REFUSED,
                        Served::Broke => BROKE,
                    }
                }
            }

            #[cfg(not(feature = "rattle"))]
            pub unsafe extern "C" fn door<D: Database>(context: *mut Context, first: u64, second: u64) -> u64 {
                unsafe { run::<D>(context, first, second) }
            }

            #[cfg(feature = "rattle")]
            pub const WHICH: u32 = $which;

            #[cfg(feature = "rattle")]
            pub unsafe extern "C" fn door(context: *mut Context, first: u64, second: u64) -> u64 {
                unsafe { ((*context).serve)(WHICH, context.cast(), first, second) }
            }
        }
    };
}

served!(0, power, false, |desk, _f, _s, at| desk.power(at(0), at(1)));
served!(1, keccak, true, |desk, _f, _s, at| desk.keccak(at(0), at(1)));
served!(2, copy_input, true, |desk, _f, _s, at| desk.copy_input(at(0), at(1), at(2)));
served!(3, copy_code, true, |desk, _f, _s, at| desk.copy_code(at(0), at(1), at(2)));
served!(4, copy_output, true, |desk, _f, _s, at| desk.copy_output(at(0), at(1), at(2)));
served!(5, copy_memory, true, |desk, _f, _s, at| desk.copy_memory(at(0), at(1), at(2)));
served!(6, load, false, |desk, _f, _s, at| desk.load(at(0)));
served!(7, store, false, |desk, _f, _s, at| desk.store(at(0), at(1)));
served!(8, load_transient, false, |desk, _f, _s, at| desk.load_transient(at(0)));
served!(9, store_transient, false, |desk, _f, _s, at| desk.store_transient(at(0), at(1)));
served!(10, own_balance, false, |desk, _f, _s, _at| desk.own_balance());
served!(11, balance, false, |desk, _f, _s, at| desk.balance(at(0)));
served!(12, code_size, false, |desk, _f, _s, at| desk.code_size(at(0)));
served!(13, code_hash, false, |desk, _f, _s, at| desk.code_hash(at(0)));
served!(14, log0, true, |desk, _f, _s, at| desk.log(0, at(0), at(1), &[U256::ZERO; 4]));
served!(15, log1, true, |desk, _f, _s, at| desk.log(1, at(0), at(1), &[at(2), U256::ZERO, U256::ZERO, U256::ZERO]));
served!(16, log2, true, |desk, _f, _s, at| desk.log(2, at(0), at(1), &[at(2), at(3), U256::ZERO, U256::ZERO]));
served!(17, log3, true, |desk, _f, _s, at| desk.log(3, at(0), at(1), &[at(2), at(3), at(4), U256::ZERO]));
served!(18, log4, true, |desk, _f, _s, at| desk.log(4, at(0), at(1), &[at(2), at(3), at(4), at(5)]));
served!(19, input_word, false, |desk, _f, _s, at| desk.input_word(at(0)));
served!(20, grow, true, |desk, first, second, _at| desk.grow(first, second));
served!(21, read_slot, false, |desk, _f, _s, at| desk.read_slot(at(0)));
served!(22, write_slot, false, |desk, _f, _s, at| desk.write_slot(at(0), at(1)));
served!(23, look_balance, false, |desk, _f, _s, at| desk.look(0x31, at(0)));
served!(24, look_code_size, false, |desk, _f, _s, at| desk.look(0x3b, at(0)));
served!(25, look_code_hash, false, |desk, _f, _s, at| desk.look(0x3f, at(0)));

macro_rules! table {
    ($($of:tt)*) => {
        [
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
            power::door $($of)*,
            keccak::door $($of)*,
            copy_input::door $($of)*,
            copy_code::door $($of)*,
            copy_output::door $($of)*,
            copy_memory::door $($of)*,
            load::door $($of)*,
            store::door $($of)*,
            load_transient::door $($of)*,
            store_transient::door $($of)*,
            own_balance::door $($of)*,
            balance::door $($of)*,
            code_size::door $($of)*,
            code_hash::door $($of)*,
            log0::door $($of)*,
            log1::door $($of)*,
            log2::door $($of)*,
            log3::door $($of)*,
            log4::door $($of)*,
            input_word::door $($of)*,
            grow::door $($of)*,
            div_by,
            mod_by,
            sdiv_by,
            smod_by,
            mulmod_by,
            fits,
            read_slot::door $($of)*,
            write_slot::door $($of)*,
            look_balance::door $($of)*,
            look_code_size::door $($of)*,
            look_code_hash::door $($of)*,
        ]
    };
}

#[cfg(not(feature = "rattle"))]
struct Table<D>(core::marker::PhantomData<D>);

#[cfg(not(feature = "rattle"))]
impl<D: Database> Table<D> {
    const HELPERS: [Helper; HELPER_COUNT] = table!(::<D>);
}

#[cfg(not(feature = "rattle"))]
pub fn table<D: Database>() -> *const Helper {
    const { &Table::<D>::HELPERS }.as_ptr()
}

#[cfg(feature = "rattle")]
static HELPERS: [Helper; HELPER_COUNT] = table!();

#[cfg(feature = "rattle")]
pub fn table<D: Database>() -> *const Helper {
    HELPERS.as_ptr()
}

#[cfg(feature = "rattle")]
pub type Serve = unsafe fn(u32, *mut core::ffi::c_void, u64, u64) -> u64;

#[cfg(feature = "rattle")]
pub unsafe fn serve<D: Database>(which: u32, context: *mut core::ffi::c_void, first: u64, second: u64) -> u64 {
    let context = context.cast::<Context>();
    unsafe {
        match which {
            power::WHICH => power::run::<D>(context, first, second),
            keccak::WHICH => keccak::run::<D>(context, first, second),
            copy_input::WHICH => copy_input::run::<D>(context, first, second),
            copy_code::WHICH => copy_code::run::<D>(context, first, second),
            copy_output::WHICH => copy_output::run::<D>(context, first, second),
            copy_memory::WHICH => copy_memory::run::<D>(context, first, second),
            load::WHICH => load::run::<D>(context, first, second),
            store::WHICH => store::run::<D>(context, first, second),
            load_transient::WHICH => load_transient::run::<D>(context, first, second),
            store_transient::WHICH => store_transient::run::<D>(context, first, second),
            own_balance::WHICH => own_balance::run::<D>(context, first, second),
            balance::WHICH => balance::run::<D>(context, first, second),
            code_size::WHICH => code_size::run::<D>(context, first, second),
            code_hash::WHICH => code_hash::run::<D>(context, first, second),
            log0::WHICH => log0::run::<D>(context, first, second),
            log1::WHICH => log1::run::<D>(context, first, second),
            log2::WHICH => log2::run::<D>(context, first, second),
            log3::WHICH => log3::run::<D>(context, first, second),
            log4::WHICH => log4::run::<D>(context, first, second),
            input_word::WHICH => input_word::run::<D>(context, first, second),
            grow::WHICH => grow::run::<D>(context, first, second),
            read_slot::WHICH => read_slot::run::<D>(context, first, second),
            write_slot::WHICH => write_slot::run::<D>(context, first, second),
            look_balance::WHICH => look_balance::run::<D>(context, first, second),
            look_code_size::WHICH => look_code_size::run::<D>(context, first, second),
            look_code_hash::WHICH => look_code_hash::run::<D>(context, first, second),
            _ => unreachable!(),
        }
    }
}
