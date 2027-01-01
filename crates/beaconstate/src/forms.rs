use beacon::schema::Kind;
use beacon::schema::TypeId;
use beacon::schema::UNLIMITED;
use beacon::types::Lists;
use beacon::types::Types;
use beacon::Preset;

use beacon::Fork;

pub const VALIDATOR_BYTES: usize = 121;
pub const PENDING_DEPOSIT_BYTES: usize = 192;
pub const BUILDER_BYTES: usize = 93;
pub const BUILDER_PENDING_WITHDRAWAL_BYTES: usize = 36;
pub const BUILDER_PENDING_PAYMENT_BYTES: usize = 52;
pub const WITHDRAWAL_BYTES: usize = 44;
pub const HEADER_BYTES: usize = 112;

pub struct Forms {
    pub fork: Fork,
    pub types: Types,
    pub fork_data: TypeId,
    pub validator: TypeId,
    pub deposit_message: TypeId,
    pub signing_data: TypeId,
    pub state: TypeId,
}

impl Forms {
    pub fn new(preset: &Preset, fork: Fork) -> Forms {
        let gloas = fork.is_gloas();
        let mut types = Types::new(*preset, fork);
        let lists = Lists { progressive: gloas };
        let (number, root, header, committee, withdrawals) = (types.number, types.hash, types.header, types.committee, types.withdrawals);
        let held = types.execution_header.unwrap_or(root);
        let bids = types.bids;
        let (eth1_data, checkpoint) = (types.blocks.eth1_data, types.blocks.checkpoint);
        let s = &mut types.schema;
        let slots = preset.slots_per_epoch;
        let byte = s.add(Kind::Uint(1));
        let flag = s.add(Kind::Bool);
        let version = s.add(Kind::Bytes(4));
        let address = s.add(Kind::Bytes(20));
        let key = s.add(Kind::Bytes(48));
        let signature = s.add(Kind::Bytes(96));

        let fork_form = s.container(&[version, version, number]);
        let fork_data = s.container(&[version, root]);
        let validator = s.container(&[key, root, number, flag, number, number, number, number]);
        let deposit_message = s.container(&[key, root, number]);
        let signing_data = s.container(&[root, root]);
        let historical_summary = s.container(&[root, root]);
        let pending_deposit = s.container(&[key, root, number, signature, number]);
        let pending_partial = s.container(&[number, number, number]);
        let pending_consolidation = s.container(&[number, number]);

        let block_roots = s.add(Kind::Vector(root, preset.slots_per_historical_root as usize));
        let historical_roots = s.add(Kind::List(root, preset.historical_roots_limit));
        let votes = s.add(Kind::List(eth1_data, preset.epochs_per_eth1_voting_period.saturating_mul(slots)));
        let validators = lists.unbounded(s, validator, preset.validator_registry_limit);
        let balances = lists.unbounded(s, number, preset.validator_registry_limit);
        let mixes = s.add(Kind::Vector(root, preset.epochs_per_historical_vector as usize));
        let slashings = s.add(Kind::Vector(number, preset.epochs_per_slashings_vector as usize));
        let participation = lists.unbounded(s, byte, preset.validator_registry_limit);
        let justification = s.add(Kind::BitVector(4));
        let summaries = s.add(Kind::List(historical_summary, preset.historical_roots_limit));
        let pending_deposits = lists.unbounded(s, pending_deposit, preset.pending_deposits_limit);
        let pending_partials = lists.unbounded(s, pending_partial, preset.pending_partial_withdrawals_limit);
        let pending_consolidations = lists.unbounded(s, pending_consolidation, preset.pending_consolidations_limit);
        let lookahead = s.add(Kind::Vector(number, preset.min_seed_lookahead.saturating_add(1).saturating_mul(slots) as usize));
        let mut fields = vec![
            number,
            root,
            number,
            fork_form,
            header,
            block_roots,
            block_roots,
            historical_roots,
            eth1_data,
            votes,
            number,
            validators,
            balances,
            mixes,
            slashings,
            participation,
            participation,
            justification,
            checkpoint,
            checkpoint,
            checkpoint,
            balances,
            committee,
            committee,
            held,
            number,
            number,
            summaries,
            number,
            number,
            number,
            number,
            number,
            number,
            pending_deposits,
            pending_partials,
            pending_consolidations,
            lookahead,
        ];
        if let Some(bids) = bids {
            let builder = s.container(&[key, byte, address, number, number, number]);
            let builders = s.add(Kind::ProgressiveList(builder, UNLIMITED));
            let availability = s.add(Kind::BitVector(preset.slots_per_historical_root as usize));
            let pending_withdrawal = s.container(&[address, number, number]);
            let pending_payment = s.container(&[number, pending_withdrawal, number]);
            let payments = s.add(Kind::Vector(pending_payment, slots.saturating_mul(2) as usize));
            let builder_withdrawals = s.add(Kind::ProgressiveList(pending_withdrawal, UNLIMITED));
            let timely = s.add(Kind::Vector(number, preset.ptc_size as usize));
            let window = s.add(Kind::Vector(timely, preset.min_seed_lookahead.saturating_add(2).saturating_mul(slots) as usize));
            fields.extend_from_slice(&[builders, number, availability, payments, builder_withdrawals, bids.bid, withdrawals, window]);
        }
        let state = lists.container(s, fields.as_slice());
        Forms { fork, types, fork_data, validator, deposit_message, signing_data, state }
    }
}
