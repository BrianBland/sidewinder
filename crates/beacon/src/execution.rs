use crate::config::Fork;
use crate::hash::array32;
use crate::hash::hash_bytes;
use crate::hash::same_bytes;
use crate::light::number;
use crate::schema::Span;
use crate::schema::TypeId;
use crate::types::Types;

const EMPTY_OMMERS: [u8; 32] = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a,
    0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];
const WITHDRAWAL_BYTES: usize = 44;
const FIELDS: usize = 17;
const GLOAS_FIELDS: usize = 19;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Execution {
    pub hash: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub access_list: Vec<u8>,
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(payload.len() + 9);
    rlp::encode_list_header(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn requests_hash(types: &Types, requests: &[u8]) -> Option<[u8; 32]> {
    let spans = types.schema.fields(types.requests, requests)?;
    let mut digests: Vec<u8> = Vec::with_capacity(spans.len().saturating_mul(32));
    let mut kind: usize = 0;
    while kind < spans.len() {
        let data = spans[kind].of(requests);
        if !data.is_empty() {
            let mut plain: Vec<u8> = Vec::with_capacity(data.len() + 1);
            plain.push(kind as u8);
            plain.extend_from_slice(data);
            digests.extend_from_slice(hash_bytes(plain.as_slice()).as_slice());
        }
        kind += 1;
    }
    Some(hash_bytes(digests.as_slice()))
}

fn spans_of(types: &Types, id: TypeId, bytes: &[u8]) -> Option<Vec<Span>> {
    types.schema.items(id, bytes)
}

fn withdrawal(bytes: &[u8; WITHDRAWAL_BYTES]) -> Vec<u8> {
    let mut plain: Vec<u8> = Vec::with_capacity(48);
    rlp::encode_u64(&mut plain, number(&bytes[0..8]));
    rlp::encode_u64(&mut plain, number(&bytes[8..16]));
    rlp::encode_bytes(&mut plain, &bytes[16..36]);
    rlp::encode_u64(&mut plain, number(&bytes[36..44]));
    list(plain.as_slice())
}

fn slices<'a>(owned: &'a [Vec<u8>]) -> Vec<&'a [u8]> {
    let mut out: Vec<&'a [u8]> = Vec::with_capacity(owned.len());
    let mut index: usize = 0;
    while index < owned.len() {
        out.push(owned[index].as_slice());
        index += 1;
    }
    out
}

pub fn read(types: &Types, payload: &[u8], requests: &[u8], parent_beacon_root: &[u8; 32]) -> Option<Execution> {
    match built(types, payload, requests, parent_beacon_root) {
        Some((execution, true)) => Some(execution),
        _ => None,
    }
}

pub fn hash_of(types: &Types, payload: &[u8], requests: &[u8], parent_beacon_root: &[u8; 32]) -> Option<[u8; 32]> {
    match built(types, payload, requests, parent_beacon_root) {
        Some((execution, _)) => Some(execution.hash),
        None => None,
    }
}

fn built(types: &Types, payload: &[u8], requests: &[u8], parent_beacon_root: &[u8; 32]) -> Option<(Execution, bool)> {
    let spans = types.schema.fields(types.payload, payload)?;
    let gloas = types.fork.at_least(Fork::Gloas);
    if spans.len() < if gloas { GLOAS_FIELDS } else { FIELDS } {
        return None;
    }
    let transaction_bytes = spans[13].of(payload);
    let places = spans_of(types, types.transactions, transaction_bytes)?;
    let mut transactions: Vec<&[u8]> = Vec::with_capacity(places.len());
    let mut body: Vec<u8> = Vec::with_capacity(transaction_bytes.len() + 1024);
    let mut index: usize = 0;
    while index < places.len() {
        let raw = places[index].of(transaction_bytes);
        if raw.is_empty() {
            return None;
        }
        if raw[0] >= 0xc0 {
            body.extend_from_slice(raw);
        } else {
            rlp::encode_bytes(&mut body, raw);
        }
        transactions.push(raw);
        index += 1;
    }
    let withdrawal_bytes = spans[14].of(payload);
    if withdrawal_bytes.len() % WITHDRAWAL_BYTES != 0 {
        return None;
    }
    let mut withdrawals: Vec<Vec<u8>> = Vec::new();
    let mut joined: Vec<u8> = Vec::new();
    let mut rest = withdrawal_bytes;
    while let Some((plain, after)) = rest.split_first_chunk::<WITHDRAWAL_BYTES>() {
        let one = withdrawal(plain);
        joined.extend_from_slice(one.as_slice());
        withdrawals.push(one);
        rest = after;
    }
    let mut whole = list(body.as_slice());
    whole.push(0xc0);
    whole.extend_from_slice(list(joined.as_slice()).as_slice());

    let mut price = array32(spans[11].of(payload));
    price.reverse();
    let mut fields: Vec<u8> = Vec::with_capacity(720);
    rlp::encode_bytes(&mut fields, spans[0].of(payload));
    rlp::encode_bytes(&mut fields, EMPTY_OMMERS.as_slice());
    rlp::encode_bytes(&mut fields, spans[1].of(payload));
    rlp::encode_bytes(&mut fields, spans[2].of(payload));
    rlp::encode_bytes(&mut fields, types::ordered_trie_root(transactions.as_slice()).as_slice());
    rlp::encode_bytes(&mut fields, spans[3].of(payload));
    rlp::encode_bytes(&mut fields, spans[4].of(payload));
    rlp::encode_u64(&mut fields, 0);
    rlp::encode_u64(&mut fields, number(spans[6].of(payload)));
    rlp::encode_u64(&mut fields, number(spans[7].of(payload)));
    rlp::encode_u64(&mut fields, number(spans[8].of(payload)));
    rlp::encode_u64(&mut fields, number(spans[9].of(payload)));
    rlp::encode_bytes(&mut fields, spans[10].of(payload));
    rlp::encode_bytes(&mut fields, spans[5].of(payload));
    rlp::encode_bytes(&mut fields, [0u8; 8].as_slice());
    rlp::encode_be_trimmed(&mut fields, price.as_slice());
    rlp::encode_bytes(&mut fields, types::ordered_trie_root(slices(withdrawals.as_slice()).as_slice()).as_slice());
    rlp::encode_u64(&mut fields, number(spans[15].of(payload)));
    rlp::encode_u64(&mut fields, number(spans[16].of(payload)));
    rlp::encode_bytes(&mut fields, parent_beacon_root.as_slice());
    rlp::encode_bytes(&mut fields, requests_hash(types, requests)?.as_slice());
    let mut access_list: Vec<u8> = Vec::new();
    if gloas {
        access_list.extend_from_slice(spans[17].of(payload));
        rlp::encode_bytes(&mut fields, keccak::keccak256(access_list.as_slice()).as_slice());
        rlp::encode_u64(&mut fields, number(spans[18].of(payload)));
    }
    let header = list(fields.as_slice());
    let hash = keccak::keccak256(header.as_slice());
    let claimed = same_bytes(hash.as_slice(), spans[12].of(payload));
    Some((Execution { hash: hash, header: header, body: list(whole.as_slice()), access_list: access_list }, claimed))
}
