use evm::{Address, PrecompileResult, PrecompileSet, PrecompileStatus, Spec};

use crate::fixture::ForkName;

pub struct L1Precompiles {
    pub fork: ForkName,
}

const P256_INDEX: u16 = 0x100;
const P256_GAS: u64 = 6900;
const ECRECOVER_GAS: u64 = 3000;

fn low_index(address: &Address) -> Option<u16> {
    let mut index: usize = 0;
    while index < 18 {
        if address[index] != 0 {
            return None;
        }
        index += 1;
    }
    Some(((address[18] as u16) << 8) | (address[19] as u16))
}

fn words(len: usize) -> u64 {
    ((len as u64) + 31) / 32
}

fn failure(gas_limit: u64) -> PrecompileResult {
    PrecompileResult { status: PrecompileStatus::Failure, gas_used: gas_limit, output: Vec::new() }
}

fn out_of_gas(gas_limit: u64) -> PrecompileResult {
    PrecompileResult { status: PrecompileStatus::OutOfGas, gas_used: gas_limit, output: Vec::new() }
}

fn success(gas_used: u64, bytes: &[u8]) -> PrecompileResult {
    let mut output: Vec<u8> = Vec::with_capacity(bytes.len());
    output.extend_from_slice(bytes);
    PrecompileResult { status: PrecompileStatus::Success, gas_used, output }
}

impl L1Precompiles {
    pub fn new(fork: ForkName) -> L1Precompiles {
        L1Precompiles { fork }
    }

    fn has_index(&self, index: u16) -> bool {
        if index >= 1 && index <= 0x09 {
            return true;
        }
        if index == 0x0a {
            return self.fork.from(ForkName::Cancun);
        }
        if index >= 0x0b && index <= 0x11 {
            return self.fork.from(ForkName::Prague);
        }
        if index == P256_INDEX {
            return self.fork.from(ForkName::Osaka);
        }
        false
    }

    fn run_modexp(&self, input: &[u8], gas_limit: u64) -> PrecompileResult {
        let rules = if self.fork.from(ForkName::Osaka) { modexp::Rules::Osaka } else { modexp::Rules::Berlin };
        let cost = match modexp::gas(input, rules) {
            Ok(cost) => cost,
            Err(_) => return failure(gas_limit),
        };
        if cost > gas_limit {
            return out_of_gas(gas_limit);
        }
        match modexp::run(input, rules) {
            Ok(output) => PrecompileResult { status: PrecompileStatus::Success, gas_used: cost, output },
            Err(_) => failure(gas_limit),
        }
    }

    fn run_bls(&self, index: u16, input: &[u8], gas_limit: u64) -> PrecompileResult {
        let mut output = [0u8; 256];
        match bls12_381::execute(index as u8, input, gas_limit, &bls12_381::PRAGUE_LIMITS, &mut output) {
            Some((cost, written)) => success(cost, &output[0..written]),
            None => failure(gas_limit),
        }
    }
}

impl PrecompileSet for L1Precompiles {
    fn contains(&self, address: &Address) -> bool {
        match low_index(address) {
            Some(index) => self.has_index(index),
            None => false,
        }
    }

    fn run(&self, address: &Address, input: &[u8], gas_limit: u64, _spec: &Spec) -> PrecompileResult {
        let index = match low_index(address) {
            Some(index) => index,
            None => return failure(gas_limit),
        };
        if !self.has_index(index) {
            return failure(gas_limit);
        }
        if index == 1 {
            if ECRECOVER_GAS > gas_limit {
                return out_of_gas(gas_limit);
            }
            return match secp256k1::ecrecover_precompile(input) {
                Some(output) => success(ECRECOVER_GAS, output.as_slice()),
                None => success(ECRECOVER_GAS, &[]),
            };
        }
        if index == 2 {
            let cost = 60 + 12 * words(input.len());
            if cost > gas_limit {
                return out_of_gas(gas_limit);
            }
            let digest = sha256::sha256(input);
            return success(cost, digest.as_slice());
        }
        if index == 3 {
            let cost = 600 + 120 * words(input.len());
            if cost > gas_limit {
                return out_of_gas(gas_limit);
            }
            let digest = ripemd160::ripemd160_precompile_output(input);
            return success(cost, digest.as_slice());
        }
        if index == 4 {
            let cost = 15 + 3 * words(input.len());
            if cost > gas_limit {
                return out_of_gas(gas_limit);
            }
            return success(cost, input);
        }
        if index == 5 {
            return self.run_modexp(input, gas_limit);
        }
        if index == 6 {
            if bn254::ECADD_GAS > gas_limit {
                return out_of_gas(gas_limit);
            }
            return match bn254::ecadd(input) {
                Ok(output) => success(bn254::ECADD_GAS, output.as_slice()),
                Err(_) => failure(gas_limit),
            };
        }
        if index == 7 {
            if bn254::ECMUL_GAS > gas_limit {
                return out_of_gas(gas_limit);
            }
            return match bn254::ecmul(input) {
                Ok(output) => success(bn254::ECMUL_GAS, output.as_slice()),
                Err(_) => failure(gas_limit),
            };
        }
        if index == 8 {
            let cost = bn254::ecpairing_gas(input.len());
            if cost > gas_limit {
                return out_of_gas(gas_limit);
            }
            return match bn254::ecpairing(input) {
                Ok(output) => success(cost, output.as_slice()),
                Err(_) => failure(gas_limit),
            };
        }
        if index == 9 {
            let cost = match blake2f::gas(input) {
                Some(cost) => cost,
                None => return failure(gas_limit),
            };
            if cost > gas_limit {
                return out_of_gas(gas_limit);
            }
            return match blake2f::precompile(input) {
                Some(output) => success(cost, output.as_slice()),
                None => failure(gas_limit),
            };
        }
        if index == 0x0a {
            return match kzg::execute(input, gas_limit) {
                Some((cost, output)) => success(cost, output.as_slice()),
                None => failure(gas_limit),
            };
        }
        if index == P256_INDEX {
            if P256_GAS > gas_limit {
                return out_of_gas(gas_limit);
            }
            return match p256::precompile(input) {
                Some(output) => success(P256_GAS, output.as_slice()),
                None => success(P256_GAS, &[]),
            };
        }
        self.run_bls(index, input, gas_limit)
    }
}
