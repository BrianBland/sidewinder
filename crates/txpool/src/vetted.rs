use std::sync::Arc;

use evm::Address;
use evm::B256;
use executor::most_cost;
use executor::rollup_standing;
use executor::standing;
use evm::IntrinsicGas;
use gas::TX_MAX_GAS;
use secp256k1::RecoverInput;
use types::Transaction;
use types::Transfer;
use types::TxType;
use u256::U256;

use crate::law::Law;
use crate::refusal::Refusal;
use crate::sidecar::unwrap;
use crate::sidecar::Cells;
use crate::sidecar::Sidecar;

pub const LARGEST_PLAIN: usize = 131_072;
pub const LARGEST_BLOB: usize = 2_097_152;
const HIGHEST_FEE_BITS: u32 = 100;
const BLOB: u8 = 3;
const HALF_ORDER: U256 = U256([0xdfe9_2f46_681b_20a0, 0x5d57_6e73_57a4_501d, 0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff]);

#[derive(Debug)]
pub struct Vetted {
    pub raw: Vec<u8>,
    pub hash: B256,
    pub sender: Address,
    pub kind: TxType,
    pub nonce: u64,
    pub gas_limit: u64,
    pub least_gas: u64,
    pub fee: u128,
    pub tip: u128,
    pub blob_fee: u128,
    pub blobs: usize,
    pub cost: U256,
    pub leaf: Option<B256>,
    pub authorities: Vec<Address>,
    pub sidecar: Option<Arc<Sidecar>>,
    pub size: u32,
    pub transfer: Option<Transfer>,
}

pub fn earns(fee: u128, tip: u128, base_fee: u128) -> i128 {
    (fee as i128).saturating_sub(base_fee as i128).min(tip as i128)
}

impl Vetted {
    pub fn is_blob(&self) -> bool {
        self.kind == TxType::Eip4844
    }

    pub fn bytes(&self) -> usize {
        self.raw.len().saturating_add(self.sidecar.as_ref().map_or(0, |sidecar| sidecar.bytes()))
    }

    pub fn worth(&self, law: &Law) -> i128 {
        let tip = earns(self.fee, self.tip, law.base_fee);
        if !self.is_blob() {
            return tip;
        }
        let short = (self.blob_fee as i128).saturating_sub(law.blob_fee as i128);
        if short < 0 || tip < 0 {
            return short.min(tip);
        }
        tip.saturating_mul(self.least_gas as i128) / self.blobs.max(1) as i128
    }

    pub fn pays(&self, base_fee: u128, blob_fee: u128) -> bool {
        self.fee >= base_fee && (!self.is_blob() || self.blob_fee >= blob_fee)
    }
}

pub(crate) struct Draft {
    pub raw: Vec<u8>,
    pub sidecar: Option<Sidecar>,
}

pub(crate) fn unpack(raw: Vec<u8>, cells: Option<&Cells>, law: &Law, kzg: &kzg::Cells) -> Result<Draft, Refusal> {
    if raw.first() != Some(&BLOB) {
        return if raw.len() > LARGEST_PLAIN { Err(Refusal::TooLarge) } else { Ok(Draft { raw, sidecar: None }) };
    }
    unwrapped(raw, cells, law, kzg).map_err(|refusal| match refusal {
        Refusal::Malformed | Refusal::TooLarge => Refusal::SidecarShape,
        refusal => refusal,
    })
}

fn unwrapped(raw: Vec<u8>, cells: Option<&Cells>, law: &Law, kzg: &kzg::Cells) -> Result<Draft, Refusal> {
    if raw.len() > LARGEST_BLOB {
        return Err(Refusal::TooLarge);
    }
    let wrapped = unwrap(raw.as_slice(), law.most_blobs)?;
    if wrapped.payload.len() >= LARGEST_PLAIN {
        return Err(Refusal::TooLarge);
    }
    if (wrapped.version == 1) != law.cell_proofs {
        return Err(Refusal::SidecarVersion);
    }
    let mut plain: Vec<u8> = Vec::with_capacity(1 + wrapped.payload.len());
    plain.push(BLOB);
    plain.extend_from_slice(wrapped.payload);
    let mut hashes: Vec<B256> = Vec::new();
    match types::decode(plain.as_slice()) {
        Ok(tx) => {
            for index in 0..tx.blob_versioned_hash_count {
                if let Some(hash) = tx.blob_versioned_hash(index) {
                    hashes.push(hash);
                }
            }
        }
        Err(_) => return Err(Refusal::Malformed),
    }
    let sidecar = Sidecar::assemble(&wrapped, cells, hashes, kzg)?;
    Ok(Draft { raw: plain, sidecar: Some(sidecar) })
}

fn stands(law: &Law, tx: &Transaction, sender: &Address) -> Result<IntrinsicGas, Refusal> {
    if law.rollup {
        return match rollup_standing(&law.spec, law.chain_id, law.gas_limit, tx) {
            Ok(intrinsic) => Ok(intrinsic),
            Err(executor::TxError::GasLimitAboveBlockRemainder) => Err(Refusal::AboveBlockGas),
            Err(fault) => Err(Refusal::Rule(fault)),
        };
    }
    match standing(&law.spec, law.chain_id, tx, sender) {
        Ok((intrinsic, _)) => Ok(intrinsic),
        Err(fault) => Err(Refusal::Rule(fault)),
    }
}

pub(crate) fn lawful(raw: &[u8], sender: &Address, sidecar: Option<&Sidecar>, law: &Law) -> Result<(), Refusal> {
    let tx = types::decode(raw).map_err(|_| Refusal::Malformed)?;
    if law.rollup {
        return stands(law, &tx, sender).map(|_| ());
    }
    if tx.blob_versioned_hash_count > law.most_blobs {
        return Err(Refusal::Rule(executor::TxError::TooManyBlobs));
    }
    if sidecar.is_some_and(|sidecar| (sidecar.version == 1) != law.cell_proofs) {
        return Err(Refusal::SidecarVersion);
    }
    match standing(&law.spec, law.chain_id, &tx, sender) {
        Ok(_) => Ok(()),
        Err(fault) => Err(Refusal::Rule(fault)),
    }
}

fn signed(digest: B256, r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<RecoverInput> {
    if recid > 1 || HALF_ORDER.lt(U256::from_be_bytes(s)) {
        return None;
    }
    Some(RecoverInput { msg_hash: digest, r: *r, s: *s, recid })
}

fn price(value: U256) -> Option<u128> {
    if value.bit_len() > HIGHEST_FEE_BITS { None } else { Some(value.low_u128()) }
}

fn finish(draft: Draft, sender: Address, authorities: Vec<Address>, law: &Law) -> Result<Vetted, Refusal> {
    let tx = types::decode(draft.raw.as_slice()).map_err(|_| Refusal::Malformed)?;
    let intrinsic = stands(law, &tx, &sender)?;
    if tx.blob_versioned_hash_count > law.most_blobs {
        return Err(Refusal::Rule(executor::TxError::TooManyBlobs));
    }
    if tx.gas_limit > law.gas_limit {
        return Err(Refusal::AboveBlockGas);
    }
    if tx.nonce == u64::MAX {
        return Err(Refusal::Rule(executor::TxError::NonceOverflow));
    }
    let (Some(fee), Some(tip), Some(blob_fee)) = (price(tx.max_fee_per_gas), price(tx.max_priority_fee_per_gas), price(tx.max_fee_per_blob_gas)) else {
        return Err(Refusal::FeeTooHigh);
    };
    let cost = most_cost(&tx).ok_or(Refusal::Funds)?;
    let (hash, kind, nonce, gas_limit, blobs) = (tx.hash(), tx.tx_type, tx.nonce, tx.gas_limit, tx.blob_versioned_hash_count);
    drop(tx);
    let leaf = types::ordered_leaves(&[draft.raw.as_slice()]).pop();
    Ok(Vetted {
        raw: draft.raw,
        hash,
        sender,
        kind,
        nonce,
        gas_limit,
        least_gas: intrinsic.standard.max(intrinsic.floor).min(TX_MAX_GAS),
        fee,
        tip,
        blob_fee,
        blobs,
        cost,
        leaf,
        authorities,
        sidecar: draft.sidecar.map(Arc::new),
        size: 0,
        transfer: None,
    })
}

pub fn vet_rollup(raw: Vec<u8>, sender: Option<Address>, law: &Law) -> Result<Vetted, Refusal> {
    if raw.len() > LARGEST_PLAIN {
        return Err(Refusal::TooLarge);
    }
    let (sender, authorities) = match types::decode(raw.as_slice()) {
        Ok(tx) if tx.is_deposit() || tx.tx_type == TxType::Eip4844 => return Err(Refusal::Rule(executor::TxError::UnsupportedType)),
        Ok(tx) => {
            let sender = match sender {
                Some(sender) => sender,
                None => executor::recover_sender(&tx).ok_or(Refusal::Signature)?,
            };
            let mut inputs: Vec<RecoverInput> = Vec::new();
            if tx.tx_type == TxType::Eip7702 {
                authority_inputs(&tx, law, &mut inputs);
            }
            let mut authorities: Vec<Address> = Vec::new();
            for authority in secp256k1::recover_many(inputs.as_slice()).iter().flatten() {
                if !authorities.contains(authority) {
                    authorities.push(*authority);
                }
            }
            (sender, authorities)
        }
        Err(_) => return Err(Refusal::Malformed),
    };
    let size = fastlz::flz_compress_len(raw.as_slice());
    let transfer = types::transfer_of(raw.as_slice());
    let mut vetted = finish(Draft { raw, sidecar: None }, sender, authorities, law)?;
    vetted.size = size;
    vetted.transfer = transfer;
    Ok(vetted)
}

fn authority_inputs(tx: &Transaction, law: &Law, out: &mut Vec<RecoverInput>) {
    let list = tx.authorization_list;
    if list.len > tx.raw.len() || list.offset > tx.raw.len() - list.len {
        return;
    }
    let mut cursor = tx.authorizations();
    while let Some(item) = cursor.next() {
        if (!item.chain_id.is_zero() && item.chain_id != U256::from_u64(law.chain_id)) || item.nonce == u64::MAX {
            continue;
        }
        let span = item.signed_fields;
        if span.len > tx.raw.len() || span.offset > tx.raw.len() - span.len {
            continue;
        }
        if let Some(input) = signed(tx.authorization_signing_hash(&item), &item.r, &item.s, item.y_parity) {
            out.push(input);
        }
    }
}

pub(crate) fn vet(drafts: Vec<Result<Draft, Refusal>>, law: &Law) -> Vec<Result<Vetted, Refusal>> {
    let mut inputs: Vec<RecoverInput> = Vec::with_capacity(drafts.len());
    let mut spans: Vec<Result<(usize, usize), Refusal>> = Vec::with_capacity(drafts.len());
    for draft in drafts.iter() {
        let raw = match draft {
            Ok(draft) => draft.raw.as_slice(),
            Err(refusal) => {
                spans.push(Err(*refusal));
                continue;
            }
        };
        let Ok(tx) = types::decode(raw) else {
            spans.push(Err(Refusal::Malformed));
            continue;
        };
        let start = inputs.len();
        let span = tx.signed_fields;
        if span.len > tx.raw.len() || span.offset > tx.raw.len() - span.len {
            spans.push(Err(Refusal::Malformed));
            continue;
        }
        let input = match (tx.signing_hash(), tx.signature()) {
            (Some(digest), Some(signature)) => signed(digest, &signature.r, &signature.s, signature.recovery_id),
            _ => {
                spans.push(Err(Refusal::Rule(executor::TxError::UnsupportedType)));
                continue;
            }
        };
        match input {
            Some(input) => inputs.push(input),
            None => {
                spans.push(Err(Refusal::Signature));
                continue;
            }
        }
        if tx.tx_type == TxType::Eip7702 {
            authority_inputs(&tx, law, &mut inputs);
        }
        spans.push(Ok((start, inputs.len())));
    }
    let recovered = secp256k1::recover_many(inputs.as_slice());
    drafts
        .into_iter()
        .zip(spans)
        .map(|(draft, span)| {
            let (start, end) = span?;
            let sender = recovered.get(start).copied().flatten().ok_or(Refusal::Signature)?;
            let mut authorities: Vec<Address> = Vec::new();
            let nothing: &[Option<Address>] = &[];
            for authority in recovered.get(start.saturating_add(1)..end).unwrap_or(nothing).iter().flatten() {
                if !authorities.contains(authority) {
                    authorities.push(*authority);
                }
            }
            finish(draft?, sender, authorities, law)
        })
        .collect()
}
