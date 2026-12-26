use std::sync::OnceLock;
use std::time::Duration;

use ethsim::{address_of, blob_transaction, Contract, Era, Fields, Mood, Wrapped};
use fuzz_engine::Digest;
use kzg::Committer;

use crate::stage::Stage;
use crate::world::Take;

const GAS_LIMIT: u64 = 30_000_000;

fn stage(era: Era, seed: u64, gas_limit: u64) -> Stage {
    Stage::new(era, Mood::Hostile, seed, gas_limit, 12, 2, 1)
}

fn sample_fields() -> Vec<Fields> {
    let plain = |kind: u8, value: u64| {
        let mut fields = Fields::plain(0);
        (fields.kind, fields.to, fields.value, fields.gas) = (kind, Some(address_of(3)), value, 100_000);
        fields
    };
    let mut create = plain(2, 0);
    (create.to, create.gas, create.input) = (None, 400_000, vec![0x60, 0x01, 0x5f, 0xf3]);
    let mut grant = plain(4, 0);
    (grant.gas, grant.authorities) = (400_000, vec![(5, 0, Contract::Drain.address(0)), (1, 1, [0; 20])]);
    vec![plain(0, 7), plain(1, 0), plain(2, 9), create, grant]
}

pub fn pool_seeds() -> Vec<Vec<u8>> {
    let signed: Vec<Vec<u8>> = sample_fields().iter().enumerate().map(|(who, fields)| fields.sign(who as u32)).collect();
    [0u8, 1, 2].iter().flat_map(|era| signed.iter().map(|raw| [vec![*era], raw.clone()].concat())).collect()
}

pub fn pool_transaction(input: &[u8]) -> u64 {
    static STAGES: OnceLock<[Stage; 3]> = OnceLock::new();
    let Some((era, raw)) = input.split_first() else { return 0 };
    let stages = STAGES.get_or_init(|| Era::ALL.map(|era| stage(era, 1, GAS_LIMIT)));
    let world = &stages[(*era % 3) as usize].chain.world;
    let door = crate::stage::door_of(&stages[(*era % 3) as usize].chain);
    let mut digest = Digest::new();
    match door.submit(&mut crate::stage::Ledger(std::sync::Arc::clone(world)), raw.to_vec()) {
        Err(refusal) => digest.bytes(refusal.text().as_bytes()),
        Ok(hash) => {
            assert!(hash == keccak::keccak256(raw), "the hash is not the one of the bytes");
            let tx = door.get(&hash).expect("an admitted transaction is there");
            let mut packed = Vec::new();
            door.raw(&hash).expect("an admitted transaction can be sent").write(&mut packed);
            assert!(packed == raw && tx.raw == raw, "a transaction comes out as it went in");
            let info = world.info(&tx.sender).expect("the sender exists");
            assert!(tx.nonce >= info.nonce && !info.balance.lt(tx.cost) && tx.least_gas <= tx.gas_limit, "a transaction that cannot run");
            assert!(executor::recover_senders(&[raw]) == vec![Some(tx.sender)], "the block sees another sender");
            digest.bytes(&hash);
        }
    }
    digest.finish()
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
            (fields.to, fields.gas) = (Some(address_of(3)), 100_000);
            fields
        };
        [(true, vec![9u8, 1]), (true, vec![1, 2]), (false, vec![9, 3, 3]), (false, vec![3, 4, 3])]
            .into_iter()
            .map(|(old, seeds)| Sample { old, wrapped: blob_transaction(2, fields(), &committer, &seeds, !old) })
            .collect()
    })
}

pub fn sidecar_seeds() -> Vec<Vec<u8>> {
    let edit = |at: u32, xor: u8| [&[at as u8, (at >> 8) as u8, (at >> 16) as u8][..], &[xor]].concat();
    vec![vec![0], vec![1], vec![2], vec![3], [vec![0], edit(200, 1)].concat(), [vec![2], edit(131_500, 1)].concat(), [vec![3], edit(393_700, 0x20)].concat(), vec![0x12], vec![0x23], vec![0x41, 5], vec![4], vec![0x0d], vec![6], vec![8]]
}

fn with_sidecar_of(plain: &[u8], donor: &ethsim::Wrapped) -> Vec<u8> {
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
    let era = if sample.old != (first & 0x10 != 0) { Era::Prague } else { Era::Osaka };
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
    static STAGES: OnceLock<[Stage; 2]> = OnceLock::new();
    let stages = STAGES.get_or_init(|| [Era::Prague, Era::Osaka].map(|era| stage(era, 1, GAS_LIMIT)));
    let chain = &stages[(era == Era::Osaka) as usize].chain;
    let door = crate::stage::door_of(chain);
    let intact = samples().iter().any(|each| each.wrapped.raw == raw && each.old == (era == Era::Prague));
    let mut digest = Digest::new();
    match door.submit(&mut crate::stage::Ledger(std::sync::Arc::clone(&chain.world)), raw) {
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

pub fn building_seeds() -> Vec<Vec<u8>> {
    let whole = [0x18u8, 0x20, 0x28, 0x31, 0x44, 0x18, 0x31, 0x40, 0x28, 0x44, 0x1f, 0x20, 0x30, 0x44];
    (0..9u8).map(|kind| [&[kind, kind * 29 + 1][..], &whole[..]].concat()).collect()
}

pub fn block_building(input: &[u8]) -> u64 {
    let mut take = Take(input);
    let kind = take.byte();
    let era = Era::ALL[(kind % 3) as usize];
    let gas_limit = [1_500_000, 6_000_000, GAS_LIMIT][(kind / 3 % 3) as usize];
    let mut stage = stage(era, take.byte() as u64, gas_limit);
    let mut job = None;
    let mut blocks = 0;
    for _ in 0..24 {
        if take.0.is_empty() {
            break;
        }
        let step = take.byte();
        let much = (step & 0x0f) as usize;
        match step >> 4 {
            0 => std::thread::sleep(Duration::from_micros(100 * much as u64)),
            1 => drop(stage.fill(much * 2)),
            2 => stage.stand(),
            3 => {
                let mut intent = stage.intent();
                match much {
                    1 => intent.withdrawals.clear(),
                    2 => intent.fee_recipient = address_of(take.byte() as u32 % 12),
                    3 => intent.fee_recipient = Contract::ALL[take.byte() as usize % Contract::ALL.len()].address(0),
                    4 => intent.withdrawals.iter_mut().for_each(|one| one.amount = u64::MAX),
                    5 => intent.gas_target = u64::MAX,
                    6 => intent.gas_target = 5_000,
                    7 => intent.withdrawals.iter_mut().for_each(|one| one.address = Contract::Drain.address(0)),
                    _ => {}
                }
                job = Some((stage.order_as(intent.clone()), intent.fee_recipient));
            }
            _ => {
                let Some((id, coinbase)) = job else { continue };
                if much & 1 == 1 {
                    let _ = stage.maker.best(&id).map(|built| stage.judge(&built, &coinbase));
                    continue;
                }
                let earlier = stage.maker.best(&id);
                let Some(built) = stage.maker.payload(&id) else { continue };
                assert!(earlier.is_none_or(|earlier| !built.value.lt(earlier.value)), "a worse block replaced a better one");
                let verdict = stage.judge(&built, &coinbase);
                blocks += 1;
                if much & 2 == 0 {
                    stage.go_on(&built, verdict.chain);
                    stage.stand();
                    job = None;
                }
            }
        }
    }
    drop(blocks);
    kind as u64
}

pub fn pool_model(input: &[u8]) -> u64 {
    match txpool::model::replay(input) {
        Ok(steps) => steps,
        Err(error) => panic!("{error}"),
    }
}

pub fn pool_model_seeds() -> Vec<Vec<u8>> {
    let mut dice = txpool::model::Dice::seeded(7);
    [64usize, 512, 2048, 4096].into_iter().map(|length| (0..length).map(|_| dice.below(256) as u8).collect()).collect()
}
