use evm::Database;

use crate::fixture::AccountState;
use crate::state::MemoryState;

fn hex(bytes: &[u8]) -> String {
    let mut out = Vec::new();
    hex::encode_prefixed(bytes, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn differ(out: &mut Vec<String>, owner: &str, what: &str, want: &str, have: &str) {
    if want != have {
        out.push(format!("{owner} {what} expected {want} actual {have}\n"));
    }
}

pub fn explain_state(expected: &[AccountState], mut actual: MemoryState) -> String {
    let mut out = Vec::new();
    for want in expected {
        let owner = hex(&want.address);
        let Some(have) = actual.accounts.remove(&want.address) else {
            out.push(format!("missing {owner}\n"));
            continue;
        };
        differ(&mut out, &owner, "balance", &hex(&want.balance.to_be_bytes()), &hex(&have.info.balance.to_be_bytes()));
        differ(&mut out, &owner, "nonce", &want.nonce.to_string(), &have.info.nonce.to_string());
        differ(&mut out, &owner, "code", &hex(&want.code), &hex(actual.code_by_hash(&have.info.code_hash).bytes()));
        let mut slots = have.slots;
        for (slot, value) in want.storage.iter().map(|(slot, value)| (slot.0, *value)).chain(slots.clone().into_keys().map(|slot| (slot, u256::U256::ZERO))) {
            if let Some(held) = slots.remove(&slot) {
                differ(&mut out, &owner, &format!("slot {}", hex(&u256::U256(slot).to_be_bytes())), &hex(&value.to_be_bytes()), &hex(&held.to_be_bytes()));
            } else if !value.is_zero() {
                out.push(format!("{owner} slot {} is missing\n", hex(&u256::U256(slot).to_be_bytes())));
            }
        }
    }
    for address in actual.accounts.keys() {
        out.push(format!("unexpected {}\n", hex(address)));
    }
    out.concat()
}
