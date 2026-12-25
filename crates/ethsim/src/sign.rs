use evm::Address;
use evm::B256;
use kzg::Committer;
use rlp::Encoder;
use secp256k1::public_key;
use secp256k1::sign_recoverable;

const CELLS: usize = 128;
const ELEMENTS: usize = 4_096;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Fields {
    pub kind: u8,
    pub chain_id: u64,
    pub nonce: u64,
    pub tip: u64,
    pub fee: u64,
    pub gas: u64,
    pub to: Option<Address>,
    pub value: u64,
    pub input: Vec<u8>,
    pub blob_fee: u64,
    pub blobs: Vec<B256>,
    pub authorities: Vec<(u32, u64, Address)>,
}

impl Fields {
    pub fn plain(nonce: u64) -> Fields {
        Fields {
            kind: 2,
            chain_id: 1,
            nonce,
            tip: 2_000_000,
            fee: 50_000_000_000,
            gas: 21_000,
            to: Some([0x77; 20]),
            value: 5,
            input: Vec::new(),
            blob_fee: 1_000_000,
            blobs: Vec::new(),
            authorities: Vec::new(),
        }
    }

    pub fn sign(&self, who: u32) -> Vec<u8> {
        let digest = keccak::keccak256(self.body(None).as_slice());
        self.body(Some((&secret_of(who), &digest)))
    }

    fn body(&self, close: Option<(&[u8; 32], &B256)>) -> Vec<u8> {
        let mut out = Encoder::new();
        let list = out.begin_list();
        if self.kind != 0 {
            out.put_u64(self.chain_id);
        }
        out.put_u64(self.nonce);
        if self.kind > 1 {
            out.put_u64(self.tip);
        }
        out.put_u64(self.fee);
        out.put_u64(self.gas);
        match self.to {
            Some(to) => out.put_bytes(&to),
            None => out.put_bytes(&[]),
        }
        out.put_u64(self.value);
        out.put_bytes(self.input.as_slice());
        if self.kind != 0 {
            let accesses = out.begin_list();
            out.end_list(accesses);
        }
        if self.kind == 3 {
            out.put_u64(self.blob_fee);
            let hashes = out.begin_list();
            for hash in self.blobs.iter() {
                out.put_bytes(hash);
            }
            out.end_list(hashes);
        }
        if self.kind == 4 {
            let entries = out.begin_list();
            for (who, nonce, target) in self.authorities.iter() {
                self.put_authority(&mut out, *who, *nonce, target);
            }
            out.end_list(entries);
        }
        match close {
            Some((secret, digest)) => put_signature(&mut out, secret, digest, if self.kind == 0 { 35 + 2 * self.chain_id } else { 0 }),
            None if self.kind == 0 => {
                out.put_u64(self.chain_id);
                out.put_u64(0);
                out.put_u64(0);
            }
            None => {}
        }
        out.end_list(list);
        let mut raw: Vec<u8> = Vec::new();
        if self.kind != 0 {
            raw.push(self.kind);
        }
        raw.extend_from_slice(out.as_slice());
        raw
    }

    fn put_authority(&self, out: &mut Encoder, who: u32, nonce: u64, target: &Address) {
        let mut inner = Encoder::new();
        let entry = inner.begin_list();
        inner.put_u64(self.chain_id);
        inner.put_bytes(target);
        inner.put_u64(nonce);
        inner.end_list(entry);
        let mut message = vec![5u8];
        message.extend_from_slice(inner.as_slice());
        let digest = keccak::keccak256(message.as_slice());
        let entry = out.begin_list();
        out.put_u64(self.chain_id);
        out.put_bytes(target);
        out.put_u64(nonce);
        put_signature(out, &secret_of(who), &digest, 0);
        out.end_list(entry);
    }
}

pub fn secret_of(who: u32) -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[7] = 1;
    secret[28..].copy_from_slice(&(who + 1).to_be_bytes());
    secret
}

pub fn address_of(who: u32) -> Address {
    let mut out = [0u8; 20];
    if let Some(key) = public_key(&secret_of(who)) {
        out.copy_from_slice(&keccak::keccak256(&key)[12..]);
    }
    out
}

fn put_signature(out: &mut Encoder, secret: &[u8; 32], digest: &B256, v: u64) {
    if let Some((signature, odd)) = sign_recoverable(secret, digest) {
        out.put_u64(v + odd as u64);
        out.put_be_trimmed(&signature[..32]);
        out.put_be_trimmed(&signature[32..]);
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Wrapped {
    pub raw: Vec<u8>,
    pub plain: Vec<u8>,
}

pub fn blob_transaction(who: u32, mut fields: Fields, committer: &Committer, seeds: &[u8], with_cells: bool) -> Wrapped {
    fields.kind = 3;
    let mut infinity = [0u8; 48];
    infinity[0] = 0xc0;
    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(seeds.len());
    let mut commitments: Vec<[u8; 48]> = Vec::with_capacity(seeds.len());
    for seed in seeds.iter() {
        let mut word = [0u8; 32];
        word[30] = *seed;
        word[31] = 7;
        let blob = word.repeat(ELEMENTS);
        commitments.push(committer.commit(blob.as_slice()).unwrap_or(infinity));
        blobs.push(blob);
    }
    fields.blobs = commitments.iter().map(kzg::kzg_to_versioned_hash).collect();
    let plain = fields.sign(who);
    let mut out = Encoder::new();
    let list = out.begin_list();
    out.put_raw(&plain[1..]);
    if with_cells {
        out.put_u64(1);
    }
    let inner = out.begin_list();
    blobs.iter().for_each(|blob| out.put_bytes(blob.as_slice()));
    out.end_list(inner);
    let proofs = vec![infinity; if with_cells { CELLS * seeds.len() } else { seeds.len() }];
    for points in [commitments, proofs] {
        let inner = out.begin_list();
        points.iter().for_each(|point| out.put_bytes(point.as_slice()));
        out.end_list(inner);
    }
    out.end_list(list);
    let mut raw = vec![3u8];
    raw.extend_from_slice(out.as_slice());
    Wrapped { raw, plain }
}
