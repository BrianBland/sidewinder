use u256::U256;

use crate::fixture::AccountState;
use crate::state::MemoryState;

const HEX: &[u8; 16] = b"0123456789abcdef";

fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(b"0x");
    let mut index: usize = 0;
    while index < bytes.len() {
        out.push(HEX[(bytes[index] >> 4) as usize]);
        out.push(HEX[(bytes[index] & 15) as usize]);
        index += 1;
    }
}

fn push_word(out: &mut Vec<u8>, word: U256) {
    let bytes = word.to_be_bytes();
    let mut start: usize = 0;
    while start < 31 && bytes[start] == 0 {
        start += 1;
    }
    push_hex(out, &bytes[start..32]);
}

fn push_pair(out: &mut Vec<u8>, label: &[u8], expected: U256, actual: U256) {
    out.extend_from_slice(b"  ");
    out.extend_from_slice(label);
    out.extend_from_slice(b" expected ");
    push_word(out, expected);
    out.extend_from_slice(b" actual ");
    push_word(out, actual);
    out.push(b'\n');
}

fn expected_slot(account: &AccountState, key: U256) -> U256 {
    let mut index: usize = 0;
    while index < account.storage.len() {
        if account.storage[index].0 == key {
            return account.storage[index].1;
        }
        index += 1;
    }
    U256::ZERO
}

pub fn explain_state(expected: &[AccountState], actual: &MemoryState) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut index: usize = 0;
    while index < expected.len() {
        let want = &expected[index];
        let position = match actual.position(&want.address) {
            Some(position) => {
                if actual.accounts[position].live {
                    Some(position)
                } else {
                    None
                }
            }
            None => None,
        };
        match position {
            None => {
                out.extend_from_slice(b"missing ");
                push_hex(&mut out, want.address.as_slice());
                out.push(b'\n');
            }
            Some(position) => {
                let have = &actual.accounts[position];
                let mut body: Vec<u8> = Vec::new();
                if have.info.balance != want.balance {
                    push_pair(&mut body, b"balance", want.balance, have.info.balance);
                }
                if have.info.nonce != want.nonce {
                    push_pair(&mut body, b"nonce", U256::from_u64(want.nonce), U256::from_u64(have.info.nonce));
                }
                let code = actual.code_of(position);
                if code.bytes() != want.code.as_slice() {
                    body.extend_from_slice(b"  code expected ");
                    push_hex(&mut body, want.code.as_slice());
                    body.extend_from_slice(b" actual ");
                    push_hex(&mut body, code.bytes());
                    body.push(b'\n');
                }
                let mut at: usize = 0;
                while at < want.storage.len() {
                    let key = want.storage[at].0;
                    let value = actual.slot(position, key);
                    if value != want.storage[at].1 {
                        body.extend_from_slice(b"  slot ");
                        push_word(&mut body, key);
                        body.push(b'\n');
                        push_pair(&mut body, b"  value", want.storage[at].1, value);
                    }
                    at += 1;
                }
                at = 0;
                while at < have.slots.len() {
                    let key = have.slots[at].0;
                    let value = have.slots[at].1;
                    if !value.is_zero() && expected_slot(want, key).is_zero() {
                        body.extend_from_slice(b"  slot ");
                        push_word(&mut body, key);
                        body.push(b'\n');
                        push_pair(&mut body, b"  value", U256::ZERO, value);
                    }
                    at += 1;
                }
                if body.len() != 0 {
                    out.extend_from_slice(b"account ");
                    push_hex(&mut out, want.address.as_slice());
                    out.push(b'\n');
                    out.extend_from_slice(body.as_slice());
                }
            }
        }
        index += 1;
    }
    index = 0;
    while index < actual.accounts.len() {
        let have = &actual.accounts[index];
        if have.live {
            let mut listed = false;
            let mut at: usize = 0;
            while at < expected.len() {
                if expected[at].address == have.address {
                    listed = true;
                }
                at += 1;
            }
            if !listed {
                out.extend_from_slice(b"unexpected ");
                push_hex(&mut out, have.address.as_slice());
                out.push(b'\n');
            }
        }
        index += 1;
    }
    out
}
