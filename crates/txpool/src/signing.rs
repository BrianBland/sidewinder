use evm::Address;
use evm::B256;
use rlp::Encoder;
use secp256k1::public_key;
use secp256k1::sign_recoverable;

#[derive(Clone)]
pub(crate) struct Fields {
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
    pub authorities: Vec<(u8, u64)>,
}

impl Fields {
    pub fn plain(nonce: u64) -> Fields {
        Fields {
            kind: 2,
            chain_id: 1,
            nonce,
            tip: 2_000_000,
            fee: 50_000_000,
            gas: 21_000,
            to: Some([0x77; 20]),
            value: 5,
            input: Vec::new(),
            blob_fee: 1_000,
            blobs: Vec::new(),
            authorities: Vec::new(),
        }
    }
}

pub(crate) fn secret(who: u8) -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[31] = who;
    secret[7] = 1;
    secret
}

pub(crate) fn address(who: u8) -> Address {
    let key = public_key(&secret(who)).unwrap();
    let digest = keccak::keccak256(&key);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[12..]);
    out
}

fn put_signature(out: &mut Encoder, secret: &[u8; 32], digest: &B256, v: u64) {
    let (signature, odd) = sign_recoverable(secret, digest).unwrap();
    out.put_u64(v + odd as u64);
    out.put_be_trimmed(&signature[..32]);
    out.put_be_trimmed(&signature[32..]);
}

fn body(fields: &Fields, close: Option<(&[u8; 32], &B256)>) -> Vec<u8> {
    let mut out = Encoder::new();
    let list = out.begin_list();
    if fields.kind != 0 {
        out.put_u64(fields.chain_id);
    }
    out.put_u64(fields.nonce);
    if fields.kind > 1 {
        out.put_u64(fields.tip);
    }
    out.put_u64(fields.fee);
    out.put_u64(fields.gas);
    match fields.to {
        Some(to) => out.put_bytes(&to),
        None => out.put_bytes(&[]),
    }
    out.put_u64(fields.value);
    out.put_bytes(fields.input.as_slice());
    if fields.kind != 0 {
        let accesses = out.begin_list();
        out.end_list(accesses);
    }
    if fields.kind == 3 {
        out.put_u64(fields.blob_fee);
        let hashes = out.begin_list();
        for hash in fields.blobs.iter() {
            out.put_bytes(hash);
        }
        out.end_list(hashes);
    }
    if fields.kind == 4 {
        let entries = out.begin_list();
        for (who, nonce) in fields.authorities.iter() {
            let mut inner = Encoder::new();
            let entry = inner.begin_list();
            inner.put_u64(fields.chain_id);
            inner.put_bytes(&[0x55; 20]);
            inner.put_u64(*nonce);
            inner.end_list(entry);
            let mut message = vec![5u8];
            message.extend_from_slice(inner.as_slice());
            let digest = keccak::keccak256(message.as_slice());
            let entry = out.begin_list();
            out.put_u64(fields.chain_id);
            out.put_bytes(&[0x55; 20]);
            out.put_u64(*nonce);
            put_signature(&mut out, &secret(*who), &digest, 0);
            out.end_list(entry);
        }
        out.end_list(entries);
    }
    match close {
        Some((secret, digest)) => put_signature(&mut out, secret, digest, if fields.kind == 0 { 35 + 2 * fields.chain_id } else { 0 }),
        None if fields.kind == 0 => {
            out.put_u64(fields.chain_id);
            out.put_u64(0);
            out.put_u64(0);
        }
        None => {}
    }
    out.end_list(list);
    let mut raw: Vec<u8> = Vec::new();
    if fields.kind != 0 {
        raw.push(fields.kind);
    }
    raw.extend_from_slice(out.as_slice());
    raw
}

pub(crate) fn signed(who: u8, fields: &Fields) -> Vec<u8> {
    let digest = keccak::keccak256(body(fields, None).as_slice());
    body(fields, Some((&secret(who), &digest)))
}
