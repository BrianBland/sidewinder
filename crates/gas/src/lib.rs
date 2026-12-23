mod cost;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use cost::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fork {
    Merge,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spec {
    pub fork: Fork,
    pub eip3651_warm_coinbase: bool,
    pub eip3860_initcode: bool,
    pub eip6780_selfdestruct: bool,
    pub eip7702_delegation: bool,
    pub eip7623_calldata_floor: bool,
    pub eip7939_clz: bool,
    pub eip7825_tx_gas_cap: bool,
    pub eip7610_storage_collision: bool,
    pub max_code_size: usize,
    pub max_initcode_size: usize,
}

impl Spec {
    pub fn merge() -> Spec {
        let mut spec = Spec::shanghai();
        spec.fork = Fork::Merge;
        spec.eip3651_warm_coinbase = false;
        spec.eip3860_initcode = false;
        spec.max_initcode_size = usize::MAX;
        spec
    }

    pub fn shanghai() -> Spec {
        let mut spec = Spec::cancun();
        spec.fork = Fork::Shanghai;
        spec.eip6780_selfdestruct = false;
        spec
    }

    pub fn cancun() -> Spec {
        Spec {
            fork: Fork::Cancun,
            eip3651_warm_coinbase: true,
            eip3860_initcode: true,
            eip6780_selfdestruct: true,
            eip7702_delegation: false,
            eip7623_calldata_floor: false,
            eip7939_clz: false,
            eip7825_tx_gas_cap: false,
            eip7610_storage_collision: true,
            max_code_size: 24576,
            max_initcode_size: 49152,
        }
    }

    pub fn prague() -> Spec {
        let mut spec = Spec::cancun();
        spec.fork = Fork::Prague;
        spec.eip7702_delegation = true;
        spec.eip7623_calldata_floor = true;
        spec
    }

    pub fn osaka() -> Spec {
        let mut spec = Spec::prague();
        spec.fork = Fork::Osaka;
        spec.eip7939_clz = true;
        spec.eip7825_tx_gas_cap = true;
        spec
    }

    pub fn base_current() -> Spec {
        let mut spec = Spec::osaka();
        spec.eip7610_storage_collision = false;
        spec
    }
}
