use u256::U256;

use crate::desk::Desk;
use crate::journal::Journal;
use crate::flight::{Flight, Landing, Script};
use crate::types::{Address, Database, Env, Spec};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PrecompileStatus {
    Success,
    Revert,
    OutOfGas,
    Failure,
}

pub struct PrecompileResult {
    pub status: PrecompileStatus,
    pub gas_used: u64,
    pub output: Vec<u8>,
}

pub trait PrecompileSet {
    fn contains(&self, address: &Address) -> bool;
    fn run(&self, address: &Address, input: &[u8], gas_limit: u64, spec: &Spec) -> PrecompileResult;
}

pub struct NativeResult {
    pub status: PrecompileStatus,
    pub gas_used: u64,
    pub gas_refund: i64,
    pub output: Vec<u8>,
}

pub struct NativeCall {
    pub target: Address,
    pub address: Address,
    pub caller: Address,
    pub value: U256,
    pub is_static: bool,
    pub gas_limit: u64,
}

pub trait NativeSet {
    const COMPILES: bool = false;
    fn ready(&self, _script: &Script, _cell: u32) -> bool {
        false
    }
    fn fly<D: Database>(&self, _flight: Flight, _desk: &mut Desk<D>) -> Option<Landing> {
        None
    }
    fn contains(&self, address: &Address) -> bool;
    fn run<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> PrecompileResult;
    fn prewarmed(&self, address: &Address) -> bool {
        self.contains(address)
    }
    fn run_native<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> NativeResult {
        let result = self.run(journal, env, spec, call, input);
        NativeResult { status: result.status, gas_used: result.gas_used, gas_refund: 0, output: result.output }
    }
}

pub struct NoPrecompiles;

impl PrecompileSet for NoPrecompiles {
    fn contains(&self, _address: &Address) -> bool {
        false
    }

    fn run(&self, _address: &Address, _input: &[u8], _gas_limit: u64, _spec: &Spec) -> PrecompileResult {
        PrecompileResult { status: PrecompileStatus::Failure, gas_used: 0, output: Vec::new() }
    }
}

pub struct NoNatives;

impl NativeSet for NoNatives {
    fn contains(&self, _address: &Address) -> bool {
        false
    }

    fn run<D: Database>(
        &self,
        _journal: &mut Journal<D>,
        _env: &Env,
        _spec: &Spec,
        _call: &NativeCall,
        _input: &[u8],
    ) -> PrecompileResult {
        PrecompileResult { status: PrecompileStatus::Failure, gas_used: 0, output: Vec::new() }
    }
}

pub struct IdentityOnly {
    pub warm_low_addresses: u8,
    pub warm_p256: bool,
}

fn low_address_index(address: &Address) -> Option<u16> {
    let mut index: usize = 0;
    while index < 18 {
        if address[index] != 0 {
            return None;
        }
        index += 1;
    }
    Some(((address[18] as u16) << 8) | (address[19] as u16))
}

impl PrecompileSet for IdentityOnly {
    fn contains(&self, address: &Address) -> bool {
        match low_address_index(address) {
            Some(index) => {
                (index >= 1 && index <= (self.warm_low_addresses as u16)) || (self.warm_p256 && index == 0x100)
            }
            None => false,
        }
    }

    fn run(&self, address: &Address, input: &[u8], gas_limit: u64, _spec: &Spec) -> PrecompileResult {
        match low_address_index(address) {
            Some(4) => {}
            _ => {
                return PrecompileResult { status: PrecompileStatus::Failure, gas_used: 0, output: Vec::new() };
            }
        }
        let words = ((input.len() as u64) + 31) / 32;
        let cost = 15 + 3 * words;
        if cost > gas_limit {
            return PrecompileResult { status: PrecompileStatus::OutOfGas, gas_used: gas_limit, output: Vec::new() };
        }
        let mut output: Vec<u8> = Vec::with_capacity(input.len());
        output.extend_from_slice(input);
        PrecompileResult { status: PrecompileStatus::Success, gas_used: cost, output }
    }
}
