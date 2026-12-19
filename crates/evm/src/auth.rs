use std::rc::Rc;
use u256::U256;

use crate::gas::{AUTH_BASE, AUTH_EMPTY_ACCOUNT};
use crate::journal::Journal;
use crate::types::{Address, Bytecode, Database, B256};

pub struct Authorization {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

pub trait RecoverAuthority {
    fn recover(&self, digest: &B256, y_parity: u8, r: &U256, s: &U256) -> Option<Address>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthOutcome {
    Invalid,
    Applied { authority: Address, refund: u64 },
}

const SECP256K1_HALF_ORDER: U256 =
    U256([0xdfe9_2f46_681b_20a0, 0x5d57_6e73_57a4_501d, 0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff]);

fn push_rlp_scalar(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut skip: usize = 0;
    while skip < bytes.len() && bytes[skip] == 0 {
        skip += 1;
    }
    let len = bytes.len() - skip;
    if len == 0 {
        out.push(0x80);
        return;
    }
    if len == 1 && bytes[skip] < 0x80 {
        out.push(bytes[skip]);
        return;
    }
    out.push(0x80 + (len as u8));
    out.extend_from_slice(&bytes[skip..bytes.len()]);
}

pub fn authorization_digest(chain_id: U256, address: &Address, nonce: u64) -> B256 {
    let mut payload: Vec<u8> = Vec::with_capacity(64);
    let chain_bytes = chain_id.to_be_bytes();
    push_rlp_scalar(&mut payload, chain_bytes.as_slice());
    payload.push(0x94);
    payload.extend_from_slice(address.as_slice());
    let nonce_bytes = nonce.to_be_bytes();
    push_rlp_scalar(&mut payload, nonce_bytes.as_slice());
    let mut message: Vec<u8> = Vec::with_capacity(payload.len() + 3);
    message.push(0x05);
    if payload.len() < 56 {
        message.push(0xc0 + (payload.len() as u8));
    } else {
        message.push(0xf8);
        message.push(payload.len() as u8);
    }
    message.extend_from_slice(payload.as_slice());
    keccak::keccak256(message.as_slice())
}

pub fn apply_authorization<D: Database, R: RecoverAuthority>(
    journal: &mut Journal<D>,
    chain_id: u64,
    authorization: &Authorization,
    recoverer: &R,
) -> AuthOutcome {
    if !authorization.chain_id.is_zero() && authorization.chain_id != U256::from_u64(chain_id) {
        return AuthOutcome::Invalid;
    }
    if authorization.nonce == 0xffff_ffff_ffff_ffff {
        return AuthOutcome::Invalid;
    }
    if authorization.y_parity > 1 || authorization.r.is_zero() || authorization.s.is_zero() {
        return AuthOutcome::Invalid;
    }
    if authorization.s.gt(SECP256K1_HALF_ORDER) {
        return AuthOutcome::Invalid;
    }
    let digest = authorization_digest(authorization.chain_id, &authorization.address, authorization.nonce);
    let authority = match recoverer.recover(&digest, authorization.y_parity, &authorization.r, &authorization.s) {
        Some(address) => address,
        None => {
            return AuthOutcome::Invalid;
        }
    };
    let (account, _) = journal.warm_address(&authority);
    let code = journal.code(account);
    if !code.is_empty() {
        match code.delegation_target() {
            Some(_) => {}
            None => {
                return AuthOutcome::Invalid;
            }
        }
    }
    if journal.nonce(account) != authorization.nonce {
        return AuthOutcome::Invalid;
    }
    let refund = if journal.exists_in_state(account) { AUTH_EMPTY_ACCOUNT - AUTH_BASE } else { 0 };
    if authorization.address == [0u8; 20] {
        journal.clear_code(account);
    } else {
        let mut designator = [0u8; 23];
        designator[0] = 0xef;
        designator[1] = 0x01;
        let mut index: usize = 0;
        while index < 20 {
            designator[3 + index] = authorization.address[index];
            index += 1;
        }
        let code_hash = keccak::keccak256(designator.as_slice());
        journal.set_code(account, code_hash, Rc::new(Bytecode::new(designator.as_slice())));
    }
    journal.set_nonce(account, authorization.nonce + 1);
    AuthOutcome::Applied { authority, refund }
}
