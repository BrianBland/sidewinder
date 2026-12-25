use chainspec::EvmSpec;
use chainspec::Feature;
use chainspec::Fork;
use evm::Address;
use evm::PrecompileResult;
use evm::PrecompileSet;
use evm::PrecompileStatus;
use evm::Spec;

pub mod memo;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const ECRECOVER: u16 = 0x01;
pub const SHA256: u16 = 0x02;
pub const RIPEMD160: u16 = 0x03;
pub const IDENTITY: u16 = 0x04;
pub const MODEXP: u16 = 0x05;
pub const BN254_ADD: u16 = 0x06;
pub const BN254_MUL: u16 = 0x07;
pub const BN254_PAIRING: u16 = 0x08;
pub const BLAKE2F: u16 = 0x09;
pub const KZG_POINT_EVALUATION: u16 = 0x0a;
pub const BLS12_FIRST: u16 = 0x0b;
pub const BLS12_LAST: u16 = 0x11;
pub const P256_VERIFY: u16 = 0x100;

pub const ECRECOVER_GAS: u64 = 3000;
pub const SHA256_BASE_GAS: u64 = 60;
pub const SHA256_WORD_GAS: u64 = 12;
pub const RIPEMD160_BASE_GAS: u64 = 600;
pub const RIPEMD160_WORD_GAS: u64 = 120;
pub const IDENTITY_BASE_GAS: u64 = 15;
pub const IDENTITY_WORD_GAS: u64 = 3;

const ETHEREUM_EPOCH: u8 = 0x80;

#[derive(Clone, Copy)]
pub struct BasePrecompiles {
    kzg: bool,
    bls: bool,
    p256: bool,
    p256_pricing: p256::Pricing,
    modexp_rules: modexp::Rules,
    pairing_rules: bn254::Rules,
    bls_limits: bls12_381::InputLimits,
    epoch: u8,
    remembers: bool,
}

pub fn low_address_index(address: &Address) -> Option<u16> {
    let mut index: usize = 0;
    while index < 18 {
        if address[index] != 0 {
            return None;
        }
        index += 1;
    }
    Some(((address[18] as u16) << 8) | (address[19] as u16))
}

pub fn address_of(index: u16) -> Address {
    let mut address = [0u8; 20];
    address[18] = (index >> 8) as u8;
    address[19] = index as u8;
    address
}

fn failure() -> PrecompileResult {
    PrecompileResult { status: PrecompileStatus::Failure, gas_used: 0, output: Vec::new() }
}

fn out_of_gas(gas_limit: u64) -> PrecompileResult {
    PrecompileResult { status: PrecompileStatus::OutOfGas, gas_used: gas_limit, output: Vec::new() }
}

fn success(gas_used: u64, output: Vec<u8>) -> PrecompileResult {
    PrecompileResult { status: PrecompileStatus::Success, gas_used, output }
}

fn owned(bytes: &[u8]) -> Vec<u8> {
    let mut output: Vec<u8> = Vec::with_capacity(bytes.len());
    output.extend_from_slice(bytes);
    output
}

fn memoized(index: u16) -> bool {
    index == ECRECOVER || index == MODEXP || index == BN254_MUL || index == BN254_PAIRING || index == KZG_POINT_EVALUATION || index == P256_VERIFY || (index >= BLS12_FIRST && index <= BLS12_LAST)
}

fn word_priced(base: u64, per_word: u64, input_len: usize) -> u64 {
    let words = ((input_len as u64) + 31) / 32;
    base + per_word * words
}

impl BasePrecompiles {
    pub fn new(fork: Fork) -> BasePrecompiles {
        let evm_spec = fork.evm_spec();
        let pairing_rules = if fork.has(Feature::TightBn254PairingInputLimit) {
            bn254::Rules::Jovian
        } else if fork.has(Feature::Bn254PairingInputLimit) {
            bn254::Rules::Granite
        } else {
            bn254::Rules::Uncapped
        };
        let bls_limits = if fork.has(Feature::TightBlsInputLimits) {
            bls12_381::JOVIAN_LIMITS
        } else if fork.has(Feature::BlsInputLimits) {
            bls12_381::ISTHMUS_LIMITS
        } else {
            bls12_381::PRAGUE_LIMITS
        };
        BasePrecompiles {
            kzg: evm_spec.rank() >= EvmSpec::Cancun.rank(),
            bls: evm_spec.rank() >= EvmSpec::Prague.rank(),
            p256: fork.has(Feature::Rip7212Precompile),
            p256_pricing: if fork.has(Feature::RepricedP256Precompile) {
                p256::Pricing::Azul
            } else {
                p256::Pricing::Fjord
            },
            modexp_rules: if evm_spec.rank() >= EvmSpec::Osaka.rank() {
                modexp::Rules::Osaka
            } else {
                modexp::Rules::Berlin
            },
            pairing_rules,
            bls_limits,
            epoch: fork.rank(),
            remembers: true,
        }
    }

    pub fn ethereum(fork: evm::Fork) -> BasePrecompiles {
        let (rank, kzg, bls, osaka) = match fork {
            evm::Fork::Merge => (0, false, false, false),
            evm::Fork::Shanghai => (1, false, false, false),
            evm::Fork::Cancun => (2, true, false, false),
            evm::Fork::Prague => (3, true, true, false),
            evm::Fork::Osaka => (4, true, true, true),
            evm::Fork::Amsterdam => (5, true, true, true),
        };
        BasePrecompiles {
            kzg,
            bls,
            p256: osaka,
            p256_pricing: p256::Pricing::Azul,
            modexp_rules: if osaka { modexp::Rules::Osaka } else { modexp::Rules::Berlin },
            pairing_rules: bn254::Rules::Uncapped,
            bls_limits: bls12_381::PRAGUE_LIMITS,
            epoch: ETHEREUM_EPOCH + rank,
            remembers: true,
        }
    }

    pub fn without_memo(self) -> BasePrecompiles {
        BasePrecompiles { remembers: false, ..self }
    }

    pub fn contains_index(&self, index: u16) -> bool {
        if index >= ECRECOVER && index <= BLAKE2F {
            return true;
        }
        if index == KZG_POINT_EVALUATION {
            return self.kzg;
        }
        if index >= BLS12_FIRST && index <= BLS12_LAST {
            return self.bls;
        }
        if index == P256_VERIFY {
            return self.p256;
        }
        false
    }

    pub fn run_index(&self, index: u16, input: &[u8], gas_limit: u64) -> PrecompileResult {
        if !self.contains_index(index) {
            return failure();
        }
        if !self.remembers || !memoized(index) || !memo::enabled() {
            return self.compute(index, input, gas_limit);
        }
        if let Some((gas_used, output)) = memo::lookup(index, self.epoch, input, gas_limit) {
            return success(gas_used, output);
        }
        let result = self.compute(index, input, gas_limit);
        if result.status == PrecompileStatus::Success {
            memo::store(index, self.epoch, input, result.gas_used, result.output.as_slice());
        }
        result
    }

    fn compute(&self, index: u16, input: &[u8], gas_limit: u64) -> PrecompileResult {
        if index == ECRECOVER {
            if gas_limit < ECRECOVER_GAS {
                return out_of_gas(gas_limit);
            }
            return match secp256k1::ecrecover_precompile(input) {
                Some(word) => success(ECRECOVER_GAS, owned(word.as_slice())),
                None => success(ECRECOVER_GAS, Vec::new()),
            };
        }
        if index == SHA256 {
            let cost = word_priced(SHA256_BASE_GAS, SHA256_WORD_GAS, input.len());
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return success(cost, owned(sha256::sha256(input).as_slice()));
        }
        if index == RIPEMD160 {
            let cost = word_priced(RIPEMD160_BASE_GAS, RIPEMD160_WORD_GAS, input.len());
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return success(cost, owned(ripemd160::ripemd160_precompile_output(input).as_slice()));
        }
        if index == IDENTITY {
            let cost = word_priced(IDENTITY_BASE_GAS, IDENTITY_WORD_GAS, input.len());
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return success(cost, owned(input));
        }
        if index == MODEXP {
            let cost = match modexp::gas(input, self.modexp_rules) {
                Ok(cost) => cost,
                Err(_) if modexp::declared_gas(input, self.modexp_rules) > gas_limit => return out_of_gas(gas_limit),
                Err(_) => return failure(),
            };
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return match modexp::run(input, self.modexp_rules) {
                Ok(output) => success(cost, output),
                Err(_) => failure(),
            };
        }
        if index == BN254_ADD {
            let cost = bn254::ecadd_gas();
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return match bn254::ecadd(input) {
                Ok(output) => success(cost, owned(output.as_slice())),
                Err(_) => failure(),
            };
        }
        if index == BN254_MUL {
            let cost = bn254::ecmul_gas();
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return match bn254::ecmul(input) {
                Ok(output) => success(cost, owned(output.as_slice())),
                Err(_) => failure(),
            };
        }
        if index == BN254_PAIRING {
            let cost = bn254::ecpairing_gas(input.len());
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            if !bn254::ecpairing_input_len_allowed(self.pairing_rules, input.len()) {
                return failure();
            }
            return match bn254::ecpairing_with_rules(input, self.pairing_rules) {
                Ok(output) => success(cost, owned(output.as_slice())),
                Err(_) => failure(),
            };
        }
        if index == BLAKE2F {
            let cost = match blake2f::gas(input) {
                Some(cost) => cost,
                None => return failure(),
            };
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return match blake2f::precompile(input) {
                Some(output) => success(cost, owned(output.as_slice())),
                None => failure(),
            };
        }
        if index == KZG_POINT_EVALUATION {
            if gas_limit < kzg::constants::POINT_EVALUATION_GAS {
                return out_of_gas(gas_limit);
            }
            return match kzg::execute(input, gas_limit) {
                Some((cost, output)) => success(cost, owned(output.as_slice())),
                None => failure(),
            };
        }
        if index == P256_VERIFY {
            let cost = p256::gas(self.p256_pricing);
            if gas_limit < cost {
                return out_of_gas(gas_limit);
            }
            return match p256::precompile(input) {
                Some(output) => success(cost, owned(output.as_slice())),
                None => success(cost, Vec::new()),
            };
        }
        let mut output = [0u8; 256];
        match bls12_381::execute(index as u8, input, gas_limit, &self.bls_limits, &mut output) {
            Some((cost, written)) => success(cost, owned(&output[0..written])),
            None if bls12_381::declared_gas(index as u8, input.len()) > gas_limit => out_of_gas(gas_limit),
            None => failure(),
        }
    }
}

impl PrecompileSet for BasePrecompiles {
    fn contains(&self, address: &Address) -> bool {
        match low_address_index(address) {
            Some(index) => self.contains_index(index),
            None => false,
        }
    }

    fn run(&self, address: &Address, input: &[u8], gas_limit: u64, _spec: &Spec) -> PrecompileResult {
        match low_address_index(address) {
            Some(index) => self.run_index(index, input, gas_limit),
            None => failure(),
        }
    }
}
