mod base_mainnet;
mod base_sepolia;

use crate::config::BASE_MAINNET;
use crate::config::BASE_SEPOLIA;
use crate::config::ChainConfig;

const MILESTONE_EVERY: u64 = 131072;

fn nibble(digit: u8) -> u8 {
    if digit <= b'9' { digit - b'0' } else { digit - b'a' + 10 }
}

fn unhex(text: &str) -> [u8; 32] {
    let digits = text.as_bytes();
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        out[index] = nibble(digits[2 * index]) << 4 | nibble(digits[2 * index + 1]);
        index += 1;
    }
    out
}

pub fn milestone_from(chain: &ChainConfig, number: u64) -> Option<(u64, [u8; 32])> {
    let hashes: &[&str] = if chain.genesis_l2_hash == BASE_MAINNET.genesis_l2_hash {
        base_mainnet::HASHES.as_slice()
    } else if chain.genesis_l2_hash == BASE_SEPOLIA.genesis_l2_hash {
        base_sepolia::HASHES.as_slice()
    } else {
        return None;
    };
    let index = number / MILESTONE_EVERY + if number % MILESTONE_EVERY == 0 { 0 } else { 1 };
    if index >= hashes.len() as u64 {
        return None;
    }
    Some((index * MILESTONE_EVERY, unhex(hashes[index as usize])))
}
