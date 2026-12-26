use statetransition::Checks;
use statetransition::Context;
use statetransition::access;

use crate::Maker;
use crate::Setup;
use crate::Who;
use crate::With;
use crate::keys;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn the_first_keys_are_the_interop_keys_of_the_other_clients() {
    let made = keys::Keys::interop(2);
    assert_eq!(hex(&keys::big_endian(made.secret(0))), "25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866");
    assert_eq!(hex(made.public(0)), "a99a76ed7796f7be22d5b7e85deeb7c5677e88e511e0b337618f8c4eb61349b4bf2d153f649f7b53359fe8b94a38e44c");
    assert_eq!(hex(&keys::big_endian(made.secret(1))), "51d0b65185db6989ab0b560d6deed19c7ead0e24b9b6372cbecb1f26bdfad000");
    assert_eq!(hex(made.public(1)), "b89bebc699769726a318c8e9971bd3171297c61aea4a6578a7a4f94b547dcba5bac16a89108b6b6a1fe3695d1a874a0b");
}

#[test]
fn secrets_add_up_modulo_the_order_of_the_group() {
    let one = [1u64, 0, 0, 0];
    let last = [keys::ORDER[0] - 1, keys::ORDER[1], keys::ORDER[2], keys::ORDER[3]];
    assert_eq!(keys::sum(&last, &one), [0u64; 4]);
    assert_eq!(keys::sum(&last, &last), [keys::ORDER[0] - 2, keys::ORDER[1], keys::ORDER[2], keys::ORDER[3]]);
    assert_eq!(keys::reduced(keys::ORDER), [0u64; 4]);
    assert_eq!(keys::reduced([keys::ORDER[0] + 5, keys::ORDER[1], keys::ORDER[2], keys::ORDER[3]]), [5, 0, 0, 0]);
    assert_eq!(keys::big_endian(&[1, 2, 3, 4])[..9], [0, 0, 0, 0, 0, 0, 0, 4, 0]);
}

fn full(signatures: bool) -> Checks {
    Checks { signatures: signatures, state_root: true, execution_valid: true }
}

#[test]
fn a_chain_of_honest_blocks_is_accepted_with_every_signature_and_finalizes() {
    let mut maker = Maker::new(&Setup::minimal(64)).expect("a maker");
    let forms = std::sync::Arc::new(beaconstate::Forms::new(&maker.config.preset, beaconstate::Fork::Fulu));
    let mut state = beaconstate::BeaconState::decode(&forms, maker.genesis(), 1).expect("the first state decodes");
    let mut ctx = Context::new(&maker.config);
    let mut head = maker.genesis_root();
    let mut slot = 1;
    while slot <= 40 {
        if slot % 7 != 3 {
            head = maker.extend(&head, slot, &Who::All).expect("a block");
            statetransition::state_transition(&mut ctx, &mut state, maker.signed(&head), &full(true)).expect("the block is valid with its signatures");
        }
        slot += 1;
    }
    assert!(access::finalized_epoch(&state) >= 2, "finalized epoch {}", access::finalized_epoch(&state));
    assert_eq!(state.root(), maker.get(&head).expect("the head").state_root);
}

#[test]
fn a_block_with_a_changed_signature_or_vote_is_refused() {
    let mut maker = Maker::new(&Setup::minimal(64)).expect("a maker");
    let forms = std::sync::Arc::new(beaconstate::Forms::new(&maker.config.preset, beaconstate::Fork::Fulu));
    let first = maker.extend(&maker.genesis_root(), 1, &Who::All).expect("a block");
    let second = maker.extend(&first, 2, &Who::All).expect("a block");
    let mut state = beaconstate::BeaconState::decode(&forms, maker.genesis(), 1).expect("the first state decodes");
    let mut ctx = Context::new(&maker.config);
    statetransition::state_transition(&mut ctx, &mut state, maker.signed(&first), &full(true)).expect("the first block");
    let good = maker.signed(&second).to_vec();
    for at in [10usize, 100 + 90, good.len() - 300, good.len() - 40] {
        let mark = state.mark();
        let mut bent = good.clone();
        bent[at] ^= 1;
        assert!(statetransition::state_transition(&mut ctx, &mut state, bent.as_slice(), &full(true)).is_err(), "byte {at}");
        assert!(state.undo_to(mark));
        ctx.refresh(&state);
    }
    statetransition::state_transition(&mut ctx, &mut state, good.as_slice(), &full(true)).expect("the second block");
}

#[test]
fn two_branches_from_one_parent_are_both_valid_and_the_maker_walks_between_them() {
    let mut maker = Maker::new(&Setup::minimal(64)).expect("a maker");
    let forms = std::sync::Arc::new(beaconstate::Forms::new(&maker.config.preset, beaconstate::Fork::Fulu));
    let mut trunk = maker.genesis_root();
    for slot in 1..=5 {
        trunk = maker.extend(&trunk, slot, &Who::All).expect("a block");
    }
    let mut left = trunk;
    let mut right = trunk;
    for slot in 6..=20 {
        left = maker.extend(&left, slot, &Who::Below(40)).expect("a block on the left");
        if slot % 2 == 1 {
            right = maker.block(&right, slot, &With::tagged(9)).expect("a block on the right");
        }
    }
    assert_ne!(left, right);
    for tip in [right, left] {
        let mut state = beaconstate::BeaconState::decode(&forms, maker.genesis(), 1).expect("the first state decodes");
        let mut ctx = Context::new(&maker.config);
        let mut chain = vec![tip];
        while let Some(parent) = maker.parent_of(chain.last().expect("a block")) {
            if parent == maker.genesis_root() {
                break;
            }
            chain.push(parent);
        }
        for root in chain.iter().rev() {
            statetransition::state_transition(&mut ctx, &mut state, maker.signed(root), &full(true)).expect("a block of the branch");
        }
        assert_eq!(state.root(), maker.get(&tip).expect("the tip").state_root);
    }
}

#[test]
fn a_proposer_and_attesters_who_sign_twice_can_be_slashed_in_a_later_block() {
    let mut maker = Maker::new(&Setup::minimal(64)).expect("a maker");
    let first = maker.extend(&maker.genesis_root(), 1, &Who::All).expect("a block");
    let one = maker.block(&first, 2, &With::tagged(1)).expect("a block");
    let other = maker.block(&first, 2, &With::tagged(2)).expect("the same proposer's other block");
    let twice = maker.votes(&one, 2, &Who::All).expect("votes");
    let again = maker.votes(&other, 2, &Who::All).expect("votes for the other block");
    let mut with = With::new();
    with.proposer_slashings.push(maker.proposer_slashing(&one, &other).expect("two headers"));
    with.attester_slashings.push(maker.attester_slashing(&twice, &again).expect("two votes"));
    let third = maker.block(&one, 3, &with).expect("a block with both slashings");
    let proposer = maker.get(&one).expect("the block").proposer as usize;
    let state = maker.state(&third, 3).expect("the state after the slashings");
    assert_eq!(state.slashed()[proposer], 1);
    let slashed = state.slashed().iter().filter(|flag| **flag != 0).count();
    assert!(slashed >= twice.voters().len());
}

#[test]
fn the_blobs_of_the_maker_have_cells_that_hold_against_their_commitment() {
    let blob = crate::blobs::blob(1).expect("a blob");
    let other = crate::blobs::blob(0).expect("another blob");
    assert_ne!(blob.commitment, other.commitment);
    let cells = kzg::Cells::new();
    for column in [0usize, 77, 127] {
        assert!(cells.column_holds(column, &[blob.cell(column)], &[blob.commitment.as_slice()], &[blob.proofs[column].as_slice()]));
        assert!(cells.column_holds(column, &[other.cell(column), blob.cell(column)], &[other.commitment.as_slice(), blob.commitment.as_slice()], &[other.proofs[column].as_slice(), blob.proofs[column].as_slice()]));
    }
    assert!(!cells.column_holds(5, &[other.cell(5)], &[blob.commitment.as_slice()], &[blob.proofs[5].as_slice()]));
    assert!(crate::blobs::blob(crate::blobs::PROVEN + 1).is_none());
}

#[test]
fn every_column_sidecar_of_a_block_with_blobs_is_read_and_its_cells_hold() {
    let mut maker = Maker::new(&Setup::minimal(64)).expect("a maker");
    let mut with = With::new();
    with.blobs = vec![0, 2, 1];
    let root = maker.block(&maker.genesis_root(), 1, &with).expect("a block with three blobs");
    let types = beacon::types::Types::new(maker.network.preset, beacon::Fork::Fulu);
    let cells = kzg::Cells::new();
    for index in [0usize, 1, 64, 127] {
        let sidecar = maker.sidecar(&root, index).expect("a sidecar");
        let column = beacon::columns::read(&maker.network, &types, sidecar.as_slice()).expect("the sidecar is well formed and its commitments are in the block");
        assert_eq!((column.index, column.slot, column.block_root, column.count()), (index, 1, root, 3));
        assert!(column.proofs_hold(&cells, column.commitments.as_slice()));
        let mut bent = sidecar.clone();
        bent[300] ^= 1;
        assert_eq!(beacon::columns::read(&maker.network, &types, bent.as_slice()).err(), Some(beacon::columns::ColumnFault::Inclusion));
    }
    assert!(maker.sidecar(&root, 128).is_err());
    let plain = maker.block(&root, 2, &With::new()).expect("a block without blobs");
    assert!(maker.sidecar(&plain, 0).is_err());
}

fn first_state(maker: &Maker) -> (beaconstate::BeaconState, Context) {
    let fork = if maker.setup.gloas_epoch == 0 { beaconstate::Fork::Gloas } else { beaconstate::Fork::Fulu };
    let forms = std::sync::Arc::new(beaconstate::Forms::new(&maker.config.preset, fork));
    (beaconstate::BeaconState::decode(&forms, maker.genesis(), 1).expect("the first state decodes"), Context::new(&maker.config))
}

#[test]
fn a_gloas_chain_is_accepted_with_every_signature_and_each_envelope_fits_its_block() {
    let mut maker = Maker::new(&Setup::minimal(64).gloas_at(0)).expect("a maker");
    let (mut state, mut ctx) = first_state(&maker);
    let types = beacon::types::Types::new(maker.network.preset, beacon::Fork::Gloas);
    let mut head = maker.genesis_root();
    let mut empty = 0;
    let mut slot = 1;
    while slot <= 40 {
        if slot % 7 != 3 {
            let with = if slot % 5 == 2 { maker.honest_without_payload(&head, slot, &Who::All) } else { maker.honest(&head, slot, &Who::All) };
            head = maker.block(&head, slot, &with.expect("votes")).expect("a block");
            statetransition::state_transition(&mut ctx, &mut state, maker.signed(&head), &full(true)).expect("the block is valid with its signatures");
            let made = maker.get(&head).expect("the head").clone();
            empty += !made.on_payload as usize;
            let forms = state.forms().clone();
            let envelope = statetransition::views::parse_envelope(&forms, made.envelope.as_slice()).expect("an envelope");
            let mut sets = statetransition::signatures::Signatures::new(true);
            let hash = statetransition::gloas::verify_execution_payload_envelope(&ctx, &mut state, &envelope, &mut sets).expect("the envelope fits the block");
            assert!(statetransition::signatures::verify(&mut ctx, &mut state, &sets), "slot {slot}");
            let read = beacon::execution::read(&types, envelope.payload, envelope.requests, &made.parent).expect("the payload has the hash it claims");
            assert_eq!((hash, read.hash), (made.hash, made.hash), "slot {slot}");
            let mut bent = made.envelope.clone();
            bent[made.envelope.len() - 200] ^= 1;
            let other = statetransition::views::parse_envelope(&forms, bent.as_slice()).expect("an envelope");
            let mut sets = statetransition::signatures::Signatures::new(true);
            let fits = statetransition::gloas::verify_execution_payload_envelope(&ctx, &mut state, &other, &mut sets).is_ok();
            assert!(!fits || !statetransition::signatures::verify(&mut ctx, &mut state, &sets), "slot {slot}");
        }
        slot += 1;
    }
    assert!(empty >= 6, "{empty} blocks do not build on the payload of their parent");
    assert!(access::finalized_epoch(&state) >= 2, "finalized epoch {}", access::finalized_epoch(&state));
    assert_eq!(state.root(), maker.get(&head).expect("the head").state_root);
}

#[test]
fn a_chain_goes_from_fulu_to_gloas_at_the_epoch_of_the_fork() {
    let mut maker = Maker::new(&Setup::minimal(64).gloas_at(2)).expect("a maker");
    let (mut state, mut ctx) = first_state(&maker);
    let mut head = maker.genesis_root();
    let mut kinds = [0usize; 2];
    let mut slot = 1;
    while slot <= 48 {
        if slot != 16 && slot % 9 != 4 {
            head = maker.extend(&head, slot, &Who::All).expect("a block");
            statetransition::state_transition(&mut ctx, &mut state, maker.signed(&head), &full(true)).expect("the block is valid with its signatures");
            let made = maker.get(&head).expect("the head");
            assert_eq!(made.gloas, slot >= 16, "slot {slot}");
            assert_eq!(made.envelope.is_empty(), slot < 16);
            kinds[made.gloas as usize] += 1;
        }
        slot += 1;
    }
    assert!(kinds[0] > 10 && kinds[1] > 20 && state.forms().fork.is_gloas());
    assert!(access::finalized_epoch(&state) >= 3, "finalized epoch {}", access::finalized_epoch(&state));
}

#[test]
fn a_payload_attestation_of_the_wrong_block_or_a_changed_bid_is_refused() {
    let mut maker = Maker::new(&Setup::minimal(64).gloas_at(0)).expect("a maker");
    let (mut state, mut ctx) = first_state(&maker);
    let first = maker.extend(&maker.genesis_root(), 1, &Who::All).expect("a block");
    let second = maker.extend(&first, 2, &Who::All).expect("a block");
    statetransition::state_transition(&mut ctx, &mut state, maker.signed(&first), &full(true)).expect("the first block");
    statetransition::state_transition(&mut ctx, &mut state, maker.signed(&second), &full(true)).expect("the second block");
    let committee = maker.payload_committee(&second).expect("a committee");
    assert_eq!(committee.len() as u64, maker.config.preset.ptc_size);
    let mut with = maker.honest(&second, 3, &Who::All).expect("votes");
    assert_eq!(with.payload_votes.len(), 1);
    with.payload_votes = vec![maker.payload_votes(&first, &Who::All, true, true).expect("votes").expect("voters")];
    assert!(maker.block(&second, 3, &with).is_err());
    let good = maker.extend(&second, 3, &Who::All).expect("a block");
    let signed = maker.signed(&good).to_vec();
    let place = signed.windows(32).position(|window| window == maker.get(&good).expect("the block").hash).expect("the hash of the payload is in the bid");
    let mut bent = signed.clone();
    bent[place] ^= 1;
    assert!(statetransition::state_transition(&mut ctx, &mut state, bent.as_slice(), &full(false)).is_err());
    let message = maker.payload_vote(&second, committee[0], true, false).expect("a vote");
    assert_eq!(message.len(), 8 + 42 + 96);
}

#[test]
fn a_gloas_column_sidecar_is_read_and_its_cells_hold_against_the_bid() {
    let mut maker = Maker::new(&Setup::minimal(64).gloas_at(0)).expect("a maker");
    let mut with = With::new();
    with.blobs = vec![1, 0];
    let root = maker.block(&maker.genesis_root(), 1, &with).expect("a block with two blobs");
    let types = beacon::types::Types::new(maker.network.preset, beacon::Fork::Gloas);
    let cells = kzg::Cells::new();
    let commitments = [crate::blobs::blob(1).expect("a blob").commitment, crate::blobs::blob(0).expect("a blob").commitment].concat();
    for index in [0usize, 90, 127] {
        let sidecar = maker.sidecar(&root, index).expect("a sidecar");
        let column = beacon::columns::read(&maker.network, &types, sidecar.as_slice()).expect("the sidecar is well formed");
        assert_eq!((column.index, column.slot, column.block_root, column.count()), (index, 1, root, 2));
        assert!(column.proofs_hold(&cells, commitments.as_slice()));
    }
}

#[test]
fn a_chain_in_the_mainnet_preset_is_accepted_in_both_forks() {
    for gloas in [u64::MAX, 0, 1] {
        let mut maker = Maker::new(&Setup::mainnet(256).gloas_at(gloas)).expect("a maker");
        let (mut state, mut ctx) = first_state(&maker);
        let mut head = maker.genesis_root();
        let mut slot = 1;
        while slot <= 98 {
            if slot % 11 != 5 {
                head = maker.extend(&head, slot, &Who::Share(90, 3)).expect("a block");
                let checked = slot % 9 == 0 || slot == 33;
                statetransition::state_transition(&mut ctx, &mut state, maker.signed(&head), &full(checked)).expect("the block is valid");
            }
            slot += 1;
        }
        assert_eq!(beaconstate::bytes::u64_at(state.blob(beaconstate::place::blob::CURRENT_JUSTIFIED), 0), 2, "the fork at {gloas}");
        assert_eq!(maker.get(&head).expect("the head").gloas, gloas < 2);
    }
}

#[test]
fn a_validator_with_old_credentials_changes_them_in_a_block_and_one_with_new_ones_cannot() {
    let mut maker = Maker::new(&Setup::minimal(64).with_old_credentials(4)).expect("a maker");
    let forms = std::sync::Arc::new(beaconstate::Forms::new(&maker.config.preset, beaconstate::Fork::Fulu));
    let first = maker.extend(&maker.genesis_root(), 1, &Who::All).expect("a block");
    let mut with = With::new();
    with.bls_changes.push(maker.bls_change(62, &[0x77; 20]).expect("a change"));
    let second = maker.block(&first, 2, &with).expect("a block with the change");
    let mut state = beaconstate::BeaconState::decode(&forms, maker.genesis(), 1).expect("the first state decodes");
    let mut ctx = Context::new(&maker.config);
    statetransition::state_transition(&mut ctx, &mut state, maker.signed(&first), &full(true)).expect("the first block");
    assert_eq!((state.credentials()[62][0], state.credentials()[59][0]), (0, 1));
    let mark = state.mark();
    let mut bent = maker.signed(&second).to_vec();
    let at = bent.windows(20).position(|window| window == [0x77; 20]).expect("the address in the block");
    bent[at + 30] ^= 1;
    assert!(statetransition::state_transition(&mut ctx, &mut state, bent.as_slice(), &Checks { signatures: true, state_root: false, execution_valid: true }).is_err());
    assert!(state.undo_to(mark));
    ctx.refresh(&state);
    statetransition::state_transition(&mut ctx, &mut state, maker.signed(&second), &full(true)).expect("the block with the change");
    let mut wanted = [0u8; 32];
    wanted[0] = 1;
    wanted[12..].copy_from_slice(&[0x77; 20]);
    assert_eq!(state.credentials()[62], wanted);
    let mut again = With::new();
    again.bls_changes.push(maker.bls_change(3, &[0x77; 20]).expect("a change"));
    assert!(maker.block(&second, 3, &again).is_err());
    let mut twice = With::new();
    twice.bls_changes.push(maker.bls_change(62, &[0x78; 20]).expect("a change"));
    assert!(maker.block(&second, 3, &twice).is_err());
}

#[test]
fn an_aggregator_is_found_among_the_members_of_a_large_committee_and_not_everyone_is_one() {
    let mut maker = Maker::new(&Setup::minimal(64)).expect("a maker");
    let message = [7u8; 32];
    let proofs: Vec<[u8; 96]> = (0..64).map(|index| maker.keys.sign(index, &message)).collect();
    assert!(proofs.iter().all(|proof| crate::maker::selected(proof, 31)));
    let chosen = proofs.iter().filter(|proof| crate::maker::selected(proof, 64)).count();
    assert!(chosen > 0 && chosen < 48, "{chosen} of 64 with one in four");
}

#[test]
fn a_builder_comes_by_deposit_and_after_finality_its_bid_and_envelope_hold_with_its_own_key() {
    let mut maker = Maker::new(&Setup::minimal(64).gloas_at(0)).expect("a maker");
    let (mut state, mut ctx) = first_state(&maker);
    let types = beacon::types::Types::new(maker.network.preset, beacon::Fork::Gloas);
    let mut head = maker.genesis_root();
    let mut slot = 1;
    let mut refused = 0;
    while slot <= 44 {
        let mut with = maker.honest(&head, slot, &Who::All).expect("votes");
        if slot == 1 {
            let mut bent = maker.builder_deposit(7, 10_000_000_000).expect("a deposit");
            bent[100] ^= 1;
            with.builder_deposits.push(maker.builder_deposit(0, 10_000_000_000).expect("a deposit"));
            with.builder_deposits.push(bent);
        }
        assert_eq!(maker.builder_index(&head, 0).expect("the builders"), if slot > 2 { Some(0) } else { None }, "slot {slot}");
        assert_eq!(maker.builder_index(&head, 7).expect("the builders"), None, "slot {slot}");
        if slot > 2 && slot < 40 {
            let mut early = with.clone();
            early.builder = Some((0, 0, 1_000_000_000));
            let tried = maker.block(&head, slot, &early);
            assert!(tried.is_ok() || access::finalized_epoch(&state) <= 1, "slot {slot}");
            assert!(tried.is_err() || access::finalized_epoch(&state) + 1 >= 1 && slot >= 24, "slot {slot}");
            refused += tried.is_err() as usize;
        }
        if slot >= 40 {
            with.builder = Some((0, 0, 1_000_000_000));
            let mut other = with.clone();
            other.builder = Some((0, 1, 1_000_000_000));
            other.graffiti = [0xee; 32];
            let forged = maker.block(&head, slot, &other).expect("a block whose bid another key signed");
            let mark = state.mark();
            assert!(statetransition::state_transition(&mut ctx, &mut state, maker.signed(&forged), &full(true)).is_err(), "slot {slot}");
            assert!(state.undo_to(mark));
            ctx.refresh(&state);
        }
        head = maker.block(&head, slot, &with).expect("a block");
        statetransition::state_transition(&mut ctx, &mut state, maker.signed(&head), &full(true)).expect("the block is valid with its signatures");
        let made = maker.get(&head).expect("the head").clone();
        assert_eq!(made.builder, if slot >= 40 { 0 } else { u64::MAX });
        let forms = state.forms().clone();
        let envelope = statetransition::views::parse_envelope(&forms, made.envelope.as_slice()).expect("an envelope");
        let mut sets = statetransition::signatures::Signatures::new(true);
        let hash = statetransition::gloas::verify_execution_payload_envelope(&ctx, &mut state, &envelope, &mut sets).expect("the envelope fits the block");
        assert!(statetransition::signatures::verify(&mut ctx, &mut state, &sets), "slot {slot}");
        let read = beacon::execution::read(&types, envelope.payload, envelope.requests, &made.parent).expect("the payload has the hash it claims");
        assert_eq!((hash, read.hash), (made.hash, made.hash), "slot {slot}");
        slot += 1;
    }
    assert!(refused >= 16, "{refused} bids of a builder that was not yet active");
    assert_eq!(state.record_count(beaconstate::place::records::BUILDERS), 1);
    let balance = beaconstate::bytes::u64_at(state.record(beaconstate::place::records::BUILDERS, 0), 69);
    let owed = state.record_bytes(beaconstate::place::records::BUILDER_PENDING_PAYMENTS).iter().any(|byte| *byte != 0) || state.record_count(beaconstate::place::records::BUILDER_PENDING_WITHDRAWALS) > 0;
    assert!(balance < 10_000_000_000 || owed, "balance {balance}");
    assert_eq!(state.root(), maker.get(&head).expect("the head").state_root);
}
