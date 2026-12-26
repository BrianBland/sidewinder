use evm::Spec;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Law {
    pub chain_id: u64,
    pub spec: Spec,
    pub most_blobs: usize,
    pub cell_proofs: bool,
    pub gas_limit: u64,
    pub base_fee: u128,
    pub blob_fee: u128,
    pub rollup: bool,
}

impl Law {
    pub fn same_rules(&self, other: &Law) -> bool {
        self.chain_id == other.chain_id && self.spec == other.spec && self.most_blobs == other.most_blobs && self.cell_proofs == other.cell_proofs && self.rollup == other.rollup
    }
}
