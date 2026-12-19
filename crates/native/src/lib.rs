mod abi;
mod activation;
mod ctx;
mod factory;
mod nonce;
mod policy;
mod sigs;
mod storage;
mod token;
mod txcontext;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use chainspec::{ChainConfig, Feature, Fork};
use evm::{Address, Database, Env, Journal, NativeCall, NativeResult, NativeSet, PrecompileResult, PrecompileStatus, Spec};
use u256::U256;

pub use crate::ctx::{NativeOutcome, NativeStatus};

pub const ACTIVATION_REGISTRY: Address = activation::ADDRESS;
pub const POLICY_REGISTRY: Address = policy::ADDRESS;
pub const B20_FACTORY: Address = factory::ADDRESS;
pub const NONCE_MANAGER: Address = nonce::ADDRESS;
pub const TX_CONTEXT: Address = txcontext::ADDRESS;
pub const TX_CONTEXT_SENDER_SLOT: u64 = txcontext::SENDER_SLOT;
pub const TX_CONTEXT_PAYER_SLOT: u64 = txcontext::PAYER_SLOT;
pub const TX_CONTEXT_SENDER_ACTOR_ID_SLOT: u64 = txcontext::SENDER_ACTOR_ID_SLOT;

pub struct NativeRequest {
    pub target: Address,
    pub storage_address: Address,
    pub caller: Address,
    pub value: U256,
    pub is_static: bool,
    pub gas_limit: u64,
}

pub trait NativeHost {
    fn has_native(&self, address: &Address) -> bool;
    fn warm_addresses(&self) -> Vec<Address>;
    fn execute<D: Database>(&self, journal: &mut Journal<D>, env: &Env, request: &NativeRequest, input: &[u8]) -> NativeOutcome;
}

#[derive(Clone, Copy)]
pub struct BaseNatives {
    pub fork: Fork,
    pub activation_admin: Option<Address>,
}

fn versioned(fork: Fork, v1: Feature, v2: Feature, v3: Feature) -> u8 {
    if fork.has(v3) {
        3
    } else if fork.has(v2) {
        2
    } else if fork.has(v1) {
        1
    } else {
        0
    }
}

impl BaseNatives {
    pub fn new(fork: Fork, activation_admin: Option<Address>) -> BaseNatives {
        BaseNatives { fork, activation_admin }
    }

    pub fn for_chain(config: &ChainConfig, timestamp: u64) -> BaseNatives {
        BaseNatives { fork: config.fork_at(timestamp), activation_admin: config.activation_registry_admin }
    }

    pub fn policy_version(&self) -> u8 {
        versioned(self.fork, Feature::PolicyPrecompile, Feature::PolicyPrecompileV2, Feature::PolicyPrecompileV3)
    }

    pub fn asset_version(&self) -> u8 {
        versioned(self.fork, Feature::AssetPrecompile, Feature::AssetPrecompileV2, Feature::AssetPrecompileV3)
    }

    pub fn stablecoin_version(&self) -> u8 {
        versioned(self.fork, Feature::StablecoinPrecompile, Feature::StablecoinPrecompileV2, Feature::StablecoinPrecompileV3)
    }

    fn token_version(&self, variant: u8) -> u8 {
        if variant == token::VARIANT_ASSET {
            self.asset_version()
        } else {
            self.stablecoin_version()
        }
    }
}

impl NativeHost for BaseNatives {
    fn has_native(&self, address: &Address) -> bool {
        if *address == activation::ADDRESS {
            return self.fork.has(Feature::ActivationRegistry);
        }
        if *address == policy::ADDRESS {
            return self.fork.has(Feature::PolicyPrecompile);
        }
        if *address == factory::ADDRESS {
            return self.fork.has(Feature::TokenFactoryPrecompile);
        }
        if *address == nonce::ADDRESS {
            return self.fork.has(Feature::NonceManagerPrecompile);
        }
        if *address == txcontext::ADDRESS {
            return self.fork.has(Feature::TransactionContextPrecompile);
        }
        if token::variant_of(address).is_some() {
            return self.fork.has(Feature::TokenPrecompiles);
        }
        false
    }

    fn warm_addresses(&self) -> Vec<Address> {
        let fixed = [activation::ADDRESS, policy::ADDRESS, factory::ADDRESS, nonce::ADDRESS, txcontext::ADDRESS];
        let mut out: Vec<Address> = Vec::new();
        let mut index: usize = 0;
        while index < fixed.len() {
            if self.has_native(&fixed[index]) {
                out.push(fixed[index]);
            }
            index += 1;
        }
        out
    }

    fn execute<D: Database>(&self, journal: &mut Journal<D>, env: &Env, request: &NativeRequest, input: &[u8]) -> NativeOutcome {
        if request.storage_address != request.target {
            return ctx::fail_outcome(0, ctx::revert_selector(sigs::E_DELEGATE_CALL_NOT_ALLOWED));
        }
        let mut context = ctx::Ctx {
            journal,
            env,
            caller: request.caller,
            value: request.value,
            is_static: request.is_static,
            gas_limit: request.gas_limit,
            gas_used: 0,
            gas_refund: 0,
            cobalt_storage: self.fork.has(Feature::DynamicStorageTailCleanup),
        };
        let target = request.target;
        let result = if target == activation::ADDRESS {
            activation::dispatch(&mut context, input, self.fork, self.activation_admin)
        } else if target == policy::ADDRESS {
            policy::dispatch(&mut context, input, self.policy_version())
        } else if target == factory::ADDRESS {
            factory::dispatch_for(&mut context, input, self.asset_version(), self.stablecoin_version())
        } else if target == nonce::ADDRESS {
            nonce::dispatch(&mut context, input)
        } else if target == txcontext::ADDRESS {
            txcontext::dispatch(&mut context, input)
        } else {
            match token::variant_of(&target) {
                Some(variant) => token::dispatch(&mut context, &target, variant, self.token_version(variant), input),
                None => Err(ctx::Fail::Fatal),
            }
        };
        ctx::finish(&context, result)
    }
}

impl NativeSet for BaseNatives {
    fn contains(&self, address: &Address) -> bool {
        self.has_native(address)
    }

    fn run<D: Database>(&self, journal: &mut Journal<D>, env: &Env, _spec: &Spec, call: &NativeCall, input: &[u8]) -> PrecompileResult {
        let request = NativeRequest {
            target: call.address,
            storage_address: call.address,
            caller: call.caller,
            value: call.value,
            is_static: call.is_static,
            gas_limit: call.gas_limit,
        };
        let outcome = self.execute(journal, env, &request, input);
        let status = match outcome.status {
            NativeStatus::Success => PrecompileStatus::Success,
            NativeStatus::Revert => PrecompileStatus::Revert,
            NativeStatus::OutOfGas => PrecompileStatus::OutOfGas,
            NativeStatus::Fatal => PrecompileStatus::Failure,
        };
        PrecompileResult { status, gas_used: outcome.gas_used, output: outcome.output }
    }

    fn prewarmed(&self, address: &Address) -> bool {
        let warm = self.warm_addresses();
        let mut index: usize = 0;
        while index < warm.len() {
            if warm[index] == *address {
                return true;
            }
            index += 1;
        }
        false
    }

    fn run_native<D: Database>(&self, journal: &mut Journal<D>, env: &Env, _spec: &Spec, call: &NativeCall, input: &[u8]) -> NativeResult {
        let request = NativeRequest {
            target: call.target,
            storage_address: call.address,
            caller: call.caller,
            value: call.value,
            is_static: call.is_static,
            gas_limit: call.gas_limit,
        };
        let outcome = self.execute(journal, env, &request, input);
        let status = match outcome.status {
            NativeStatus::Success => PrecompileStatus::Success,
            NativeStatus::Revert => PrecompileStatus::Revert,
            NativeStatus::OutOfGas => PrecompileStatus::OutOfGas,
            NativeStatus::Fatal => PrecompileStatus::Failure,
        };
        NativeResult { status, gas_used: outcome.gas_used, gas_refund: outcome.gas_refund, output: outcome.output }
    }
}
