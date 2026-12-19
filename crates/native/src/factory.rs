use evm::{Address, Database};

use crate::abi::{address_word, bool_word, bytes_tail_len, push_bytes_tail, push_u64, push_word, u64_word, word_vec, Decoder};
use crate::activation::{calldata_gas, contains_selector, ensure_activated, selector_of};
use crate::ctx::{revert_selector, revert_with, Ctx, Fail, Res};
use crate::sigs;
use crate::sigs::factory as sig;
use crate::token;
use crate::token::Token;

pub const ADDRESS: Address = [0xb2, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
pub const SUPPORTED_VERSION: u8 = 1;
pub const STABLECOIN_EVENT_PARAMS_VERSION: u8 = 1;

struct CreateParams<'a> {
    version: u8,
    name: &'a [u8],
    symbol: &'a [u8],
    initial_admin: Address,
    currency: &'a [u8],
    decimals: u8,
}

pub fn token_address(variant: u8, hash: &[u8; 32]) -> Address {
    let mut out = [0u8; 20];
    out[0] = 0xb2;
    out[10] = variant;
    let mut index: usize = 0;
    while index < 9 {
        out[11 + index] = hash[index];
        index += 1;
    }
    out
}

fn address_hash<D: Database>(ctx: &mut Ctx<D>, creator: &Address, salt: &[u8; 32]) -> Res<[u8; 32]> {
    let mut encoded: Vec<u8> = Vec::with_capacity(64);
    push_word(&mut encoded, &address_word(creator));
    push_word(&mut encoded, salt);
    ctx.keccak(encoded.as_slice())
}

fn decode_params<'a>(variant: u8, params: &'a [u8]) -> Option<CreateParams<'a>> {
    let mut outer = Decoder::new(params);
    let mut decoder = outer.nested()?;
    let version = decoder.uint8()?;
    let name = decoder.string()?;
    let symbol = decoder.string()?;
    let initial_admin = decoder.address()?;
    let empty: &[u8] = &[];
    if variant == token::VARIANT_STABLECOIN {
        let currency = decoder.string()?;
        return Some(CreateParams { version, name, symbol, initial_admin, currency, decimals: token::STABLECOIN_DECIMALS });
    }
    let decimals = decoder.uint8()?;
    Some(CreateParams { version, name, symbol, initial_admin, currency: empty, decimals })
}

fn stablecoin_variant_params(currency: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    push_u64(&mut out, 32);
    push_u64(&mut out, STABLECOIN_EVENT_PARAMS_VERSION as u64);
    push_u64(&mut out, 64);
    push_bytes_tail(&mut out, currency);
    out
}

fn emit_created<D: Database>(ctx: &mut Ctx<D>, token_address: &Address, variant: u8, params: &CreateParams, variant_params: &[u8]) -> Res<()> {
    let mut data: Vec<u8> = Vec::new();
    let name_offset: usize = 4 * 32;
    let symbol_offset = name_offset + bytes_tail_len(params.name);
    let variant_offset = symbol_offset + bytes_tail_len(params.symbol);
    push_u64(&mut data, name_offset as u64);
    push_u64(&mut data, symbol_offset as u64);
    push_u64(&mut data, params.decimals as u64);
    push_u64(&mut data, variant_offset as u64);
    push_bytes_tail(&mut data, params.name);
    push_bytes_tail(&mut data, params.symbol);
    push_bytes_tail(&mut data, variant_params);
    let topics = [sig::T_B20_CREATED, address_word(token_address), u64_word(variant as u64)];
    ctx.emit(&ADDRESS, &topics, data)
}

fn map_init_call_error(index: usize, fail: Fail) -> Fail {
    match fail {
        Fail::Revert(bytes) => {
            if bytes.len() != 0 {
                Fail::Revert(bytes)
            } else {
                revert_with(sig::E_INIT_CALL_FAILED, &[u64_word(index as u64)])
            }
        }
        Fail::OutOfGas => Fail::OutOfGas,
        Fail::Fatal => Fail::Fatal,
        Fail::Panic(code) => Fail::Panic(code),
        _ => revert_with(sig::E_INIT_CALL_FAILED, &[u64_word(index as u64)]),
    }
}

fn create_b20<D: Database>(ctx: &mut Ctx<D>, asset_version: u8, stablecoin_version: u8, variant: u8, salt: &[u8; 32], raw_params: &[u8], init_calls: &[&[u8]]) -> Res<Vec<u8>> {
    let caller = ctx.caller;
    let hash = address_hash(ctx, &caller, salt)?;
    let feature = if variant == token::VARIANT_ASSET { sigs::FEATURE_B20_ASSET } else { sigs::FEATURE_B20_STABLECOIN };
    ensure_activated(ctx, &feature)?;
    let params = match decode_params(variant, raw_params) {
        Some(params) => params,
        None => return Err(Fail::AbiDecode(sig::F_CREATE_B20.to_be_bytes())),
    };
    if params.version != SUPPORTED_VERSION {
        let words = [u64_word(params.version as u64), u64_word(variant as u64)];
        return Err(revert_with(sig::E_UNSUPPORTED_VERSION, &words));
    }
    if variant == token::VARIANT_ASSET && (params.decimals < token::MIN_DECIMALS || params.decimals > token::MAX_DECIMALS) {
        return Err(revert_with(sig::E_INVALID_DECIMALS, &[u64_word(params.decimals as u64)]));
    }
    let address = token_address(variant, &hash);
    if ctx.has_code(&address)? {
        return Err(revert_with(sig::E_TOKEN_ALREADY_EXISTS, &[address_word(&address)]));
    }
    ctx.install_marker_code(&address)?;
    let token_version = if variant == token::VARIANT_ASSET { asset_version } else { stablecoin_version };
    if token_version == 0 {
        return Err(Fail::Revert(Vec::new()));
    }
    let created = Token { address, asset: variant == token::VARIANT_ASSET, version: token_version };
    if created.asset {
        created.initialize_asset(ctx, params.name, params.symbol, params.decimals)?;
        emit_created(ctx, &address, variant, &params, &[])?;
    } else {
        created.initialize_stablecoin(ctx, params.name, params.symbol, params.currency)?;
        let variant_params = stablecoin_variant_params(params.currency);
        emit_created(ctx, &address, variant, &params, variant_params.as_slice())?;
    }
    if params.initial_admin != [0u8; 20] {
        created.grant_role_unchecked(ctx, &token::DEFAULT_ADMIN_ROLE, &params.initial_admin, &ADDRESS)?;
    }
    ctx.caller = ADDRESS;
    let mut index: usize = 0;
    while index < init_calls.len() {
        match created.route(ctx, init_calls[index], true) {
            Ok(_) => {}
            Err(fail) => {
                ctx.caller = caller;
                return Err(map_init_call_error(index, fail));
            }
        }
        index += 1;
    }
    ctx.caller = caller;
    Ok(word_vec(&address_word(&address)))
}

pub fn dispatch_for<D: Database>(ctx: &mut Ctx<D>, calldata: &[u8], asset_version: u8, stablecoin_version: u8) -> Res<Vec<u8>> {
    if !ctx.value.is_zero() {
        return Err(revert_selector(sig::E_NON_PAYABLE));
    }
    ctx.deduct_gas(calldata_gas(calldata))?;
    let selector = match selector_of(calldata) {
        Some(selector) => selector,
        None => return Err(Fail::UnknownSelector([0u8; 4])),
    };
    if !contains_selector(&sig::FUNCTIONS, selector) {
        return Err(Fail::UnknownSelector(selector.to_be_bytes()));
    }
    let mut decoder = Decoder::new(&calldata[4..]);
    if selector == sig::F_CREATE_B20 {
        let variant = decoder.enumeration(2).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let salt = decoder.word().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let params = decoder.bytes().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let init_calls = decoder.bytes_array().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        return create_b20(ctx, asset_version, stablecoin_version, variant, &salt, params, init_calls.as_slice());
    }
    if selector == sig::F_GET_B20_ADDRESS {
        let variant = decoder.enumeration(2).ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let sender = decoder.address().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let salt = decoder.word().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
        let hash = address_hash(ctx, &sender, &salt)?;
        return Ok(word_vec(&address_word(&token_address(variant, &hash))));
    }
    let candidate = decoder.address().ok_or(Fail::AbiDecode(selector.to_be_bytes()))?;
    if selector == sig::F_IS_B20 {
        return Ok(word_vec(&bool_word(token::has_b20_prefix(&candidate))));
    }
    if !token::has_b20_prefix(&candidate) {
        return Ok(word_vec(&bool_word(false)));
    }
    let code_hash = ctx.account_code_hash(&candidate)?;
    Ok(word_vec(&bool_word(code_hash == sigs::FACTORY_MARKER_CODE_HASH)))
}
