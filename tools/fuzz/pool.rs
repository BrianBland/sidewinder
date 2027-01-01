use std::sync::OnceLock;

use evm::{Address, Spec, B256};
use fuzz_engine::Digest;
use kzg::Committer;
use poolservice::Door;
use rlp::Encoder;
use txpool::{Account, Accounts, Code, Law, Limits};
use u256::U256;

use crate::signing::{address, signed, Fields};
use crate::world::Take;

const PEOPLE: u8 = 12;
const CONTRACT: u8 = 10;
const DELEGATED: u8 = 11;
const ELEMENTS: usize = 4_096;
const CELLS: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    Prague,
    Osaka,
    Amsterdam,
}

const ERAS: [Era; 3] = [Era::Prague, Era::Osaka, Era::Amsterdam];

struct Ledger;

impl Accounts for Ledger {
    fn account(&mut self, address: &Address) -> Option<Account> {
        static PLACES: OnceLock<Vec<Address>> = OnceLock::new();
        let places = PLACES.get_or_init(|| (1..=PEOPLE).map(crate::signing::address).collect());
        let code = match places.iter().position(|place| place == address) {
            None => return Some(Account { nonce: 0, balance: U256::ZERO, code: Code::Empty }),
            Some(at) if at + 1 == CONTRACT as usize => Code::Contract,
            Some(at) if at + 1 == DELEGATED as usize => Code::Delegated,
            Some(_) => Code::Empty,
        };
        Some(Account { nonce: 0, balance: U256::from_u128(1_000_000_000_000_000_000_000), code })
    }
}

fn door_of(era: Era) -> Door {
    let spec = match era {
        Era::Prague => Spec::prague(),
        Era::Osaka => Spec::osaka(),
        Era::Amsterdam => Spec::amsterdam(),
    };
    let law = Law { chain_id: 1, spec, most_blobs: 9, gas_limit: 30_000_000, base_fee: 100, blob_fee: 10, rollup: false };
    let door = Door::new(law, Limits::usual());
    door.set_follows(true);
    door
}

fn sample_fields() -> Vec<Fields> {
    let plain = |kind: u8, value: u64| {
        let mut fields = Fields::plain(0);
        (fields.kind, fields.to, fields.value, fields.gas) = (kind, Some(address(3)), value, 100_000);
        fields
    };
    let mut create = plain(2, 0);
    (create.to, create.gas, create.input) = (None, 400_000, vec![0x60, 0x01, 0x5f, 0xf3]);
    let mut grant = plain(4, 0);
    (grant.gas, grant.authorities) = (400_000, vec![(5, 0), (1, 1)]);
    vec![plain(0, 7), plain(1, 0), plain(2, 9), create, grant]
}

pub fn pool_seeds() -> Vec<Vec<u8>> {
    let senders = [1, 2, 3, CONTRACT, DELEGATED];
    let raws: Vec<Vec<u8>> = senders.iter().zip(sample_fields()).map(|(who, fields)| signed(*who, &fields)).collect();
    [0u8, 1, 2].iter().flat_map(|era| raws.iter().map(|raw| [vec![*era], raw.clone()].concat())).collect()
}

pub fn pool_transaction(input: &[u8]) -> u64 {
    let Some((era, raw)) = input.split_first() else { return 0 };
    let door = door_of(ERAS[(*era % 3) as usize]);
    let mut digest = Digest::new();
    match door.submit(&mut Ledger, raw.to_vec()) {
        Err(refusal) => digest.bytes(refusal.text().as_bytes()),
        Ok(hash) => {
            assert!(hash == keccak::keccak256(raw), "the hash is not the one of the bytes");
            let tx = door.get(&hash).expect("an admitted transaction is there");
            let mut packed = Vec::new();
            assert!(door.write(&hash, &mut packed), "an admitted transaction can be sent");
            assert!(packed == raw && tx.raw == raw, "a transaction comes out as it went in");
            let account = Ledger.account(&tx.sender).expect("the sender exists");
            assert!(tx.nonce >= account.nonce && !account.balance.lt(tx.cost) && tx.least_gas <= tx.gas_limit, "a transaction that cannot run");
            assert!(account.code != Code::Contract, "a contract signs nothing");
            assert!(executor::recover_senders(&[raw]) == vec![Some(tx.sender)], "the block sees another sender");
            digest.bytes(&hash);
        }
    }
    digest.finish()
}

struct Wrapped {
    raw: Vec<u8>,
    plain: Vec<u8>,
}

fn blob_transaction(mut fields: Fields, committer: &Committer, seeds: &[u8], with_cells: bool) -> Wrapped {
    let mut infinity = [0u8; 48];
    infinity[0] = 0xc0;
    let blobs: Vec<Vec<u8>> = seeds.iter().map(|seed| {
        let mut word = [0u8; 32];
        (word[30], word[31]) = (*seed, 7);
        word.repeat(ELEMENTS)
    }).collect();
    let commitments: Vec<[u8; 48]> = blobs.iter().map(|blob| committer.commit(blob).expect("a blob of small numbers")).collect();
    let hashes: Vec<B256> = commitments.iter().map(kzg::kzg_to_versioned_hash).collect();
    (fields.kind, fields.blobs) = (3, hashes);
    let plain = signed(2, &fields);
    let mut out = Encoder::new();
    let list = out.begin_list();
    out.put_raw(&plain[1..]);
    if with_cells {
        out.put_u64(1);
    }
    let inner = out.begin_list();
    blobs.iter().for_each(|blob| out.put_bytes(blob));
    out.end_list(inner);
    let proofs = vec![infinity; if with_cells { CELLS * seeds.len() } else { seeds.len() }];
    for points in [commitments, proofs] {
        let inner = out.begin_list();
        points.iter().for_each(|point| out.put_bytes(point));
        out.end_list(inner);
    }
    out.end_list(list);
    Wrapped { raw: [&[3], out.as_slice()].concat(), plain }
}

struct Sample {
    old: bool,
    wrapped: Wrapped,
}

fn samples() -> &'static Vec<Sample> {
    static SAMPLES: OnceLock<Vec<Sample>> = OnceLock::new();
    SAMPLES.get_or_init(|| {
        let committer = Committer::new();
        let fields = || {
            let mut fields = Fields::plain(0);
            (fields.to, fields.gas) = (Some(address(3)), 100_000);
            fields
        };
        [(true, vec![9u8, 1]), (true, vec![1, 2]), (false, vec![9, 3, 3]), (false, vec![3, 4, 3])]
            .into_iter()
            .map(|(old, seeds)| Sample { old, wrapped: blob_transaction(fields(), &committer, &seeds, !old) })
            .collect()
    })
}

pub fn sidecar_seeds() -> Vec<Vec<u8>> {
    let edit = |at: u32, xor: u8| [&[at as u8, (at >> 8) as u8, (at >> 16) as u8][..], &[xor]].concat();
    vec![vec![0], vec![1], vec![2], vec![3], [vec![0], edit(200, 1)].concat(), [vec![2], edit(131_500, 1)].concat(), [vec![3], edit(393_700, 0x20)].concat(), vec![0x12], vec![0x23], vec![0x41, 5], vec![4], vec![0x0d], vec![6], vec![8]]
}

fn with_sidecar_of(plain: &[u8], donor: &Wrapped) -> Vec<u8> {
    let start = 2 + (donor.raw[1] - 0xf7) as usize;
    let sidecar = &donor.raw[start + donor.plain.len() - 1..];
    let length = (plain.len() - 1 + sidecar.len()) as u32;
    let digits: Vec<u8> = length.to_be_bytes().into_iter().skip_while(|digit| *digit == 0).collect();
    [&[3, 0xf7 + digits.len() as u8][..], &digits, &plain[1..], sidecar].concat()
}

pub fn pool_sidecar(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let first = take.byte();
    let sample = &samples()[(first & 3) as usize];
    let donor = &samples()[((first & 3) + (first >> 2 & 3) & 3) as usize];
    let mut raw = with_sidecar_of(&sample.wrapped.plain, &donor.wrapped);
    if first & 0x40 != 0 {
        raw.truncate(raw.len() - 1 - take.byte() as usize);
    }
    while take.0.len() >= 4 {
        let at = take.byte() as usize | (take.byte() as usize) << 8 | (take.byte() as usize) << 16;
        let at = if first & 0x80 != 0 { raw.len() - 1 - at % (raw.len().min(20_000)) } else { at % raw.len() };
        raw[at] ^= take.byte();
    }
    let door = door_of(Era::Osaka);
    let intact = samples().iter().any(|each| each.wrapped.raw == raw && !each.old);
    let mut digest = Digest::new();
    match door.submit(&mut Ledger, raw) {
        Err(refusal) => {
            assert!(!intact, "a right sidecar is refused: {}", refusal.text());
            digest.bytes(refusal.text().as_bytes());
        }
        Ok(hash) => {
            assert!(intact, "a wrong sidecar is accepted");
            assert!(hash == keccak::keccak256(&sample.wrapped.plain), "the hash of a blob transaction leaves the sidecar out");
            digest.bytes(&hash);
        }
    }
    digest.finish()
}

pub fn pool_model(input: &[u8]) -> u64 {
    match crate::poolmodel::replay(input) {
        Ok(steps) => steps,
        Err(error) => panic!("{error}"),
    }
}

pub fn pool_model_seeds() -> Vec<Vec<u8>> {
    let mut dice = crate::poolmodel::Dice::seeded(7);
    [64usize, 512, 2048, 4096].into_iter().map(|length| (0..length).map(|_| dice.below(256) as u8).collect()).collect()
}
