use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use evm::Address;
use executor::TxError;
use keyed::HashMap;
use kzg::Committer;
use rlp::Encoder;
use u256::U256;

use txpool::door::hash_of;
use txpool::Account;
use txpool::Accounts;
use txpool::Arrival;
use txpool::Cells;
use txpool::Code;
use txpool::Fault;
use txpool::Law;
use txpool::Limits;
use txpool::Refusal;
use txpool::Step;

use crate::signing::address;
use crate::signing::signed;
use crate::signing::Fields;
use crate::Door;

fn law() -> Law {
    Law { chain_id: 1, spec: evm::Spec::osaka(), most_blobs: 6, cell_proofs: true, gas_limit: 60_000_000, base_fee: 100, blob_fee: 10, rollup: false }
}

struct State(HashMap<Address, Account>);

impl Accounts for State {
    fn account(&mut self, address: &Address) -> Option<Account> {
        self.0.get(address).copied()
    }
}

fn state(nonce: u64) -> State {
    let mut accounts = HashMap::default();
    for who in 1..9u8 {
        accounts.insert(address(who), Account { nonce, balance: U256::from_u128(1 << 100), code: Code::Empty });
    }
    State(accounts)
}

fn open(law: Law) -> Door {
    let door = Door::new(law, Limits::usual());
    door.set_follows(true);
    door
}

fn wrap(raw: &[u8], version: Option<u8>, blobs: &[Vec<u8>], commitments: &[[u8; 48]], proofs: &[[u8; 48]]) -> Vec<u8> {
    let mut out = Encoder::new();
    let list = out.begin_list();
    out.put_raw(&raw[1..]);
    if let Some(version) = version {
        out.put_u64(version as u64);
    }
    let inner = out.begin_list();
    blobs.iter().for_each(|blob| out.put_bytes(blob.as_slice()));
    out.end_list(inner);
    for points in [commitments, proofs] {
        let inner = out.begin_list();
        points.iter().for_each(|point| out.put_bytes(point.as_slice()));
        out.end_list(inner);
    }
    out.end_list(list);
    let mut wrapped = vec![3u8];
    wrapped.extend_from_slice(out.as_slice());
    wrapped
}

struct Made {
    raw: Vec<u8>,
    plain: Vec<u8>,
    blob: Vec<u8>,
    commitment: [u8; 48],
    proofs: Vec<[u8; 48]>,
}

fn blob_of(seed: u8) -> Vec<u8> {
    let mut word = [0u8; 32];
    word[30] = seed;
    word[31] = 7;
    word.repeat(4096)
}

fn blob_tx(who: u8, nonce: u64, seed: u8, cells: bool) -> Made {
    let kzg = kzg::Cells::new();
    let committer = Committer::new();
    let blob = blob_of(seed);
    let commitment = committer.commit(blob.as_slice()).unwrap();
    let mut proofs: Vec<[u8; 48]> = Vec::new();
    if cells {
        let mut infinity = [0u8; 48];
        infinity[0] = 0xc0;
        proofs.resize(128, infinity);
    } else {
        proofs.push(kzg.prove_blob(&committer, blob.as_slice(), &commitment).unwrap());
    }
    let mut fields = Fields::plain(nonce);
    fields.kind = 3;
    fields.blobs = vec![kzg::kzg_to_versioned_hash(&commitment)];
    let plain = signed(who, &fields);
    let raw = wrap(plain.as_slice(), if cells { Some(1) } else { None }, &[blob.clone()], &[commitment], proofs.as_slice());
    Made { raw, plain, blob, commitment, proofs }
}

#[test]
fn every_kind_is_vetted_and_comes_out_as_it_went_in() {
    let door = open(law());
    let mut state = state(4);
    for (who, kind) in [(1u8, 0u8), (2, 1), (3, 2), (4, 4)] {
        let mut fields = Fields::plain(4);
        fields.kind = kind;
        fields.gas = 100_000;
        fields.authorities = vec![(5, 4), (5, 9), (6, 0)];
        let raw = signed(who, &fields);
        let hash = door.submit(&mut state, raw.clone()).unwrap();
        assert!(Some(hash) == hash_of(raw.as_slice()));
        let tx = door.get(&hash).unwrap();
        assert!(tx.sender == address(who) && tx.raw == raw && tx.nonce == 4);
        assert!(tx.authorities == if kind == 4 { vec![address(5), address(6)] } else { Vec::new() });
        let mut out = Vec::new();
        door.raw(&hash).unwrap().write(&mut out);
        assert!(out == raw);
        assert!(door.next_nonce(&address(who)) == Some(5));
        assert!(door.submit(&mut state, raw).err() == Some(Refusal::Known));
    }
    assert!(door.status().pending == 4 && door.status().accepted == 4 && door.status().refused == 4);
    let refusals: [(Refusal, fn(&mut Fields)); 9] = [
        (Refusal::Rule(TxError::ChainIdMismatch), |fields| fields.chain_id = 2),
        (Refusal::Rule(TxError::IntrinsicGasAboveLimit), |fields| fields.gas = 20_999),
        (Refusal::Rule(TxError::GasLimitAboveCap), |fields| fields.gas = 16_777_217),
        (Refusal::Rule(TxError::TipAboveFeeCap), |fields| fields.tip = fields.fee + 1),
        (Refusal::Rule(TxError::EmptyAuthorizationList), |fields| fields.kind = 4),
        (Refusal::Rule(TxError::InitcodeTooLarge), |fields| (fields.to, fields.input, fields.gas) = (None, vec![1; 49_153], 10_000_000)),
        (Refusal::TooLarge, |fields| (fields.input, fields.gas) = (vec![1; 131_072], 10_000_000)),
        (Refusal::NonceTooLow, |fields| fields.nonce = 3),
        (Refusal::NoSidecar, |fields| (fields.kind, fields.blobs) = (3, vec![[1; 32]])),
    ];
    for (refusal, change) in refusals {
        let mut fields = Fields::plain(4);
        change(&mut fields);
        assert!(door.submit(&mut state, signed(7, &fields)).err() == Some(refusal), "{refusal:?}");
    }
    let mut bent = signed(7, &Fields::plain(4));
    let last = bent.len() - 1;
    bent.truncate(last);
    assert!(door.submit(&mut state, bent).err() == Some(Refusal::Malformed));
    door.set_follows(false);
    assert!(door.offer(vec![Arrival { peer: 1, raw: signed(8, &Fields::plain(4)), cells: None }]) == 0);
    assert!(door.submit(&mut state, signed(7, &Fields::plain(4))).is_ok());
}

#[test]
fn blobs_are_found_by_their_hash_until_the_block_is_final() {
    let door = open(law());
    let mut state = state(0);
    let made = blob_tx(1, 0, 3, true);
    let hash = door.submit(&mut state, made.raw.clone()).unwrap();
    assert!(hash == types::tx_hash(made.plain.as_slice()) && hash_of(made.raw.as_slice()) == Some(hash));
    let versioned = kzg::kzg_to_versioned_hash(&made.commitment);
    let found = door.blobs(&[versioned, [9; 32]]);
    assert!(found[1].is_none());
    let found = found[0].as_ref().unwrap();
    assert!(found.index == 0 && found.sidecar.blob(0) == Some(made.blob.as_slice()) && found.sidecar.proofs_of(0) == made.proofs.concat());
    assert!((0..128).all(|column| found.sidecar.cell(0, column) == Some(&made.blob[..2048])));
    let packed = door.raw(&hash).unwrap();
    let mut out = Vec::new();
    packed.write(&mut out);
    assert!(out == made.raw && packed.len() == out.len() && packed.kind() == 3);
    let elided = wrap(made.plain.as_slice(), Some(1), &[], &[made.commitment], made.proofs.as_slice());
    out.clear();
    packed.write_elided(&mut out);
    assert!(out == elided && packed.elided_len() == elided.len());
    let (mask, cells) = door.cells(&hash, 1 << 127 | 5).unwrap();
    assert!(mask == 1 << 127 | 5 && cells == made.blob[..2048].repeat(3));
    state.0.get_mut(&address(1)).unwrap().nonce = 1;
    let step = |height: u64, finalized: u64, included: Vec<[u8; 32]>, returned: Vec<Vec<u8>>| Step { law: law(), height, head: [height as u8; 32], finalized, included, touched: vec![address(1)], returned };
    door.follow(&mut state, step(1, 0, vec![hash], Vec::new()));
    assert!(door.get(&hash).is_none() && door.blobs(&[versioned])[0].is_some() && door.status().included == 1);
    assert!(!door.wants(&[hash])[0]);
    state.0.get_mut(&address(1)).unwrap().nonce = 0;
    door.follow(&mut state, step(1, 0, Vec::new(), vec![made.plain.clone()]));
    assert!(door.get(&hash).is_some() && door.next_nonce(&address(1)) == Some(1));
    state.0.get_mut(&address(1)).unwrap().nonce = 1;
    door.follow(&mut state, step(2, 0, vec![hash], Vec::new()));
    door.follow(&mut state, step(3, 1, Vec::new(), Vec::new()));
    assert!(door.blobs(&[versioned])[0].is_some());
    door.follow(&mut state, step(4, 2, Vec::new(), Vec::new()));
    assert!(door.blobs(&[versioned])[0].is_none() && door.status().resting == 0);
}

#[test]
fn a_bent_sidecar_is_refused_and_told() {
    let door = open(law());
    let mut state = state(0);
    let told: Arc<Mutex<Vec<(u64, Fault)>>> = Arc::new(Mutex::new(Vec::new()));
    let heard: Arc<Mutex<Vec<(u64, u8, u32)>>> = Arc::new(Mutex::new(Vec::new()));
    let (complaints, notes) = (told.clone(), heard.clone());
    door.complain(Box::new(move |peer, fault| complaints.lock().unwrap().push((peer, fault))));
    door.listen(Box::new(move |fresh| notes.lock().unwrap().extend(fresh.iter().map(|note| (note.origin, note.kind, note.size)))));
    let good = blob_tx(1, 0, 3, true);
    let other = blob_tx(2, 0, 4, true);
    let swapped = wrap(other.plain.as_slice(), Some(1), &[good.blob.clone()], &[other.commitment], other.proofs.as_slice());
    let foreign = wrap(other.plain.as_slice(), Some(1), &[good.blob.clone()], &[good.commitment], other.proofs.as_slice());
    let mut proofs = other.proofs.clone();
    proofs[100] = good.commitment;
    let unproved = wrap(other.plain.as_slice(), Some(1), &[other.blob.clone()], &[other.commitment], proofs.as_slice());
    let old = wrap(other.plain.as_slice(), None, &[other.blob.clone()], &[other.commitment], &other.proofs[..1]);
    let short = wrap(other.plain.as_slice(), Some(1), &[other.blob.clone()], &[other.commitment], &other.proofs[..127]);
    let mut padded = wrap(other.plain.as_slice(), Some(1), &[other.blob.clone(), vec![0; 2_097_152]], &[other.commitment], other.proofs.as_slice());
    let mut six = Encoder::new();
    let list = six.begin_list();
    six.put_raw(&other.plain[1..]);
    (0..5).for_each(|_| six.put_u64(1));
    six.end_list(list);
    let six = [vec![3u8], six.as_slice().to_vec()].concat();
    let mut unsigned = signed(3, &Fields::plain(0));
    let last = unsigned.len() - 1;
    unsigned[last] ^= 1;
    let arrivals = |raws: Vec<(u64, Vec<u8>)>| raws.into_iter().map(|(peer, raw)| Arrival { peer, raw, cells: None }).collect::<Vec<Arrival>>();
    assert!(door.offer(arrivals(vec![(1, swapped), (6, good.raw.clone())])) == 2);
    assert!(door.serve_blobs(&mut state, Duration::ZERO) == 2);
    for (peer, raw) in [(2, foreign), (3, unproved), (4, old), (5, short)] {
        assert!(door.offer(arrivals(vec![(peer, raw)])) == 1 && door.serve_blobs(&mut state, Duration::ZERO) == 1);
    }
    for raw in [six, std::mem::take(&mut padded)] {
        assert!(door.offer(arrivals(vec![(12, raw)])) == 1 && door.serve_blobs(&mut state, Duration::ZERO) == 1);
    }
    let plain = signed(4, &Fields::plain(0));
    assert!(door.offer(arrivals(vec![(7, unsigned), (8, vec![2, 0xc1]), (9, plain.clone()), (10, plain.clone())])) == 4);
    assert!(door.serve_plain(&mut state, Duration::ZERO) == 3);
    assert!(*heard.lock().unwrap() == [(6, 3, good.raw.len() as u32), (9, 2, plain.len() as u32)]);
    let told = told.lock().unwrap().clone();
    assert!(told[..4] == [(1, Fault::Sidecar), (2, Fault::Malformed), (3, Fault::Sidecar), (5, Fault::Malformed)], "{told:?}");
    assert!(told[4..6] == [(12, Fault::Malformed); 2] && told[6..].contains(&(8, Fault::Malformed)));
    assert!(door.offer(arrivals(vec![(11, other.raw)])) == 1 && door.serve_blobs(&mut state, Duration::ZERO) == 1);
    assert!(door.status().blob_txs == 2);
}

#[test]
fn cells_stand_in_for_blobs() {
    let mut state = state(0);
    let made = blob_tx(1, 0, 3, true);
    let elided = wrap(made.plain.as_slice(), Some(1), &[], &[made.commitment], made.proofs.as_slice());
    let versioned = kzg::kzg_to_versioned_hash(&made.commitment);
    for (mask, whole) in [(0b1011u128 << 60, false), (u128::MAX << 64, true), (u128::MAX, true)] {
        let door = open(law());
        let cells = made.blob[..2048].repeat(mask.count_ones() as usize);
        assert!(door.offer(vec![Arrival { peer: 1, raw: elided.clone(), cells: Some(Cells { mask, cells }) }]) == 1);
        assert!(door.serve_blobs(&mut state, Duration::ZERO) == 1);
        let found = door.blobs(&[versioned])[0].clone().unwrap();
        assert!(found.sidecar.whole() == whole && found.sidecar.blob(0).is_some() == whole);
        assert!(found.sidecar.columns == if whole { u128::MAX } else { mask });
        let note = door.known(5)[0];
        assert!(note.size as usize == made.raw.len() && note.columns == found.sidecar.columns);
    }
    let door = open(law());
    let mut cells = made.blob[..2048].repeat(2);
    cells[4095] ^= 1;
    door.offer(vec![Arrival { peer: 1, raw: elided, cells: Some(Cells { mask: 6, cells }) }]);
    door.serve_blobs(&mut state, Duration::ZERO);
    assert!(door.blobs(&[versioned])[0].is_none());
}

#[test]
fn a_fork_drops_old_sidecars() {
    let mut before = law();
    before.spec = evm::Spec::prague();
    before.cell_proofs = false;
    let door = open(before);
    let mut state = state(0);
    let made = blob_tx(1, 0, 3, false);
    assert!(door.submit(&mut state, blob_tx(1, 0, 3, true).raw).err() == Some(Refusal::SidecarVersion));
    let hash = door.submit(&mut state, made.raw.clone()).unwrap();
    let mut out = Vec::new();
    door.raw(&hash).unwrap().write(&mut out);
    assert!(out == made.raw && door.cells(&hash, 1).is_none());
    let mut big = Fields::plain(0);
    big.gas = 20_000_000;
    assert!(door.submit(&mut state, signed(2, &big)).is_ok());
    assert!(door.submit(&mut state, signed(3, &Fields::plain(0))).is_ok());
    door.follow(&mut state, Step { law: law(), height: 1, head: [1; 32], finalized: 0, included: Vec::new(), touched: Vec::new(), returned: Vec::new() });
    assert!(door.all().len() == 1 && door.status().blobs == 0 && door.status().dropped == 2);
}

#[test]
fn every_blob_of_a_transaction_is_proved_in_both_forms() {
    let mut before = law();
    before.spec = evm::Spec::prague();
    before.cell_proofs = false;
    for (rules, cells) in [(before, false), (law(), true)] {
        let door = open(rules);
        let mut state = state(0);
        let parts = [3u8, 4, 5].map(|seed| blob_tx(1, 0, seed, cells));
        let mut fields = Fields::plain(0);
        fields.kind = 3;
        fields.blobs = parts.iter().map(|part| kzg::kzg_to_versioned_hash(&part.commitment)).collect();
        let plain = signed(1, &fields);
        let commitments = [0, 1, 2].map(|at| parts[at].commitment);
        let version = if cells { Some(1) } else { None };
        let each = parts[0].proofs.len();
        for bent in 0..3 {
            let blobs = [0, 1, 2].map(|at| if at == bent { blob_of(9) } else { parts[at].blob.clone() });
            let proofs: Vec<[u8; 48]> = parts.iter().flat_map(|part| part.proofs.iter().copied()).collect();
            assert!(door.submit(&mut state, wrap(plain.as_slice(), version, &blobs, &commitments, proofs.as_slice())).err() == Some(Refusal::SidecarProof), "blob {bent}");
            let blobs = [0, 1, 2].map(|at| parts[at].blob.clone());
            let mut proofs = proofs;
            proofs[bent * each + each - 1] = commitments[bent];
            assert!(door.submit(&mut state, wrap(plain.as_slice(), version, &blobs, &commitments, proofs.as_slice())).err() == Some(Refusal::SidecarProof), "proof {bent}");
        }
        let proofs: Vec<[u8; 48]> = parts.iter().flat_map(|part| part.proofs.iter().copied()).collect();
        let blobs = [0, 1, 2].map(|at| parts[at].blob.clone());
        assert!(door.submit(&mut state, wrap(plain.as_slice(), version, &blobs, &commitments, proofs.as_slice())).is_ok());
    }
}
