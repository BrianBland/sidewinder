use crate::config::Fork;
use crate::config::Preset;
use crate::schema::Kind;
use crate::schema::Schema;
use crate::schema::TypeId;
use crate::schema::UNLIMITED;

pub const COLUMNS: usize = 128;
pub const CELL_BYTES: usize = 2048;
pub const MAX_COMMITMENTS: u64 = 4096;
pub const MAX_REQUEST_BLOCKS: u64 = 128;
const MAX_TRANSACTION_BYTES: u64 = 1_073_741_824;
const MAX_TRANSACTIONS: u64 = 1_048_576;
const MAX_VALIDATORS_PER_COMMITTEE: u64 = 2048;

pub const HEADER_BODY_ROOT: usize = 4;
pub const BODY_SYNC_AGGREGATE: usize = 8;
pub const BODY_PAYLOAD: usize = 9;
pub const BODY_COMMITMENTS: usize = 11;
pub const BODY_REQUESTS: usize = 12;
pub const BODY_BID: usize = 10;
pub const PAYLOAD_BLOCK_HASH: usize = 12;
pub const BID_PARENT_HASH: usize = 0;
pub const BID_BLOCK_HASH: usize = 2;
pub const BID_COMMITMENTS: usize = 10;

pub struct Types {
    pub fork: Fork,
    pub preset: Preset,
    pub schema: Schema,
    pub header: TypeId,
    pub signed_header: TypeId,
    pub committee: TypeId,
    pub aggregate: TypeId,
    pub light_header: TypeId,
    pub execution_header: Option<TypeId>,
    pub bootstrap: TypeId,
    pub update: TypeId,
    pub finality_update: TypeId,
    pub optimistic_update: TypeId,
    pub payload: TypeId,
    pub transactions: TypeId,
    pub withdrawals: TypeId,
    pub requests: TypeId,
    pub commitments: TypeId,
    pub body: Option<TypeId>,
    pub block: Option<TypeId>,
    pub signed_block: Option<TypeId>,
    pub bid: Option<TypeId>,
    pub signed_bid: Option<TypeId>,
    pub envelope: Option<TypeId>,
    pub signed_envelope: Option<TypeId>,
    pub column: TypeId,
    pub column_sidecar: TypeId,
    pub columns_by_root: TypeId,
}

struct Lists {
    progressive: bool,
}

impl Lists {
    fn list(&self, schema: &mut Schema, element: TypeId, limit: u64) -> TypeId {
        if self.progressive { schema.add(Kind::ProgressiveList(element, limit)) } else { schema.add(Kind::List(element, limit)) }
    }

    fn unbounded(&self, schema: &mut Schema, element: TypeId, limit: u64) -> TypeId {
        self.list(schema, element, if self.progressive { UNLIMITED } else { limit })
    }

    fn bytes(&self, schema: &mut Schema, limit: u64) -> TypeId {
        if self.progressive { schema.add(Kind::ProgressiveBytes(UNLIMITED)) } else { schema.add(Kind::ByteList(limit)) }
    }

    fn bits(&self, schema: &mut Schema, limit: u64) -> TypeId {
        if self.progressive { schema.add(Kind::ProgressiveBitList(limit)) } else { schema.add(Kind::BitList(limit)) }
    }

    fn container(&self, schema: &mut Schema, fields: &[TypeId]) -> TypeId {
        if self.progressive { schema.progressive_container(fields) } else { schema.container(fields) }
    }
}

pub fn finality_depth(fork: Fork) -> usize {
    if fork.at_least(Fork::Gloas) {
        9
    } else if fork.at_least(Fork::Electra) {
        7
    } else {
        6
    }
}

pub fn committee_depth(fork: Fork) -> usize {
    if fork.at_least(Fork::Gloas) {
        11
    } else if fork.at_least(Fork::Electra) {
        6
    } else {
        5
    }
}

impl Types {
    pub fn new(preset: Preset, fork: Fork) -> Types {
        let mut schema = Schema::new();
        let s = &mut schema;
        let gloas = fork.at_least(Fork::Gloas);
        let lists = Lists { progressive: gloas };
        let number = s.add(Kind::Uint(8));
        let wide = s.add(Kind::Uint(32));
        let flag = s.add(Kind::Bool);
        let hash = s.add(Kind::Bytes(32));
        let address = s.add(Kind::Bytes(20));
        let key = s.add(Kind::Bytes(48));
        let signature = s.add(Kind::Bytes(96));
        let bloom = s.add(Kind::Bytes(256));
        let extra = s.add(Kind::ByteList(32));

        let header = s.container(&[number, number, hash, hash, hash]);
        let signed_header = s.container(&[header, signature]);
        let keys = s.add(Kind::Vector(key, preset.committee_size));
        let committee = s.container(&[keys, key]);
        let committee_bits = s.add(Kind::BitVector(preset.committee_size));
        let aggregate = s.container(&[committee_bits, signature]);

        let mut execution_fields: Vec<TypeId> = Vec::new();
        execution_fields.extend_from_slice(&[
            hash, address, hash, hash, bloom, hash, number, number, number, number, extra, wide, hash, hash, hash,
        ]);
        if fork.at_least(Fork::Deneb) {
            execution_fields.push(number);
            execution_fields.push(number);
        }
        let execution_header =
            if fork.at_least(Fork::Capella) && !gloas { Some(s.container(execution_fields.as_slice())) } else { None };
        let light_header = match execution_header {
            Some(execution) => {
                let branch = s.add(Kind::Vector(hash, 4));
                s.container(&[header, execution, branch])
            }
            None => {
                if gloas {
                    let branch = s.add(Kind::Vector(hash, 11));
                    s.container(&[header, hash, branch])
                } else {
                    s.container(&[header])
                }
            }
        };
        let finality_branch = s.add(Kind::Vector(hash, finality_depth(fork)));
        let committee_branch = s.add(Kind::Vector(hash, committee_depth(fork)));
        let bootstrap = s.container(&[light_header, committee, committee_branch]);
        let update =
            s.container(&[light_header, committee, committee_branch, light_header, finality_branch, aggregate, number]);
        let finality_update = s.container(&[light_header, light_header, finality_branch, aggregate, number]);
        let optimistic_update = s.container(&[light_header, aggregate, number]);

        let transaction = lists.bytes(s, MAX_TRANSACTION_BYTES);
        let transactions = lists.list(s, transaction, MAX_TRANSACTIONS);
        let withdrawal = s.container(&[number, number, address, number]);
        let withdrawals = lists.list(s, withdrawal, preset.withdrawals_per_payload);
        let mut payload_fields: Vec<TypeId> = Vec::new();
        payload_fields.extend_from_slice(&[
            hash, address, hash, hash, bloom, hash, number, number, number, number, extra, wide, hash, transactions, withdrawals, number,
            number,
        ]);
        if gloas {
            let access_list = s.add(Kind::ProgressiveBytes(UNLIMITED));
            payload_fields.push(access_list);
            payload_fields.push(number);
        }
        let payload = lists.container(s, payload_fields.as_slice());

        let deposit_request = s.container(&[key, hash, number, signature, number]);
        let deposit_requests = lists.unbounded(s, deposit_request, 8192);
        let withdrawal_request = s.container(&[address, key, number]);
        let withdrawal_requests = lists.list(s, withdrawal_request, 16);
        let consolidation_request = s.container(&[address, key, key]);
        let consolidation_requests = lists.list(s, consolidation_request, 2);
        let requests = if gloas {
            let builder_deposit = s.container(&[key, hash, number, signature]);
            let builder_deposits = lists.list(s, builder_deposit, 64);
            let builder_exit = s.container(&[address, key]);
            let builder_exits = lists.list(s, builder_exit, 16);
            s.progressive_container(&[deposit_requests, withdrawal_requests, consolidation_requests, builder_deposits, builder_exits])
        } else {
            s.container(&[deposit_requests, withdrawal_requests, consolidation_requests])
        };
        let commitments = lists.list(s, key, MAX_COMMITMENTS);

        let mut body: Option<TypeId> = None;
        let mut block: Option<TypeId> = None;
        let mut signed_block: Option<TypeId> = None;
        let mut bid: Option<TypeId> = None;
        let mut signed_bid: Option<TypeId> = None;
        let mut envelope: Option<TypeId> = None;
        let mut signed_envelope: Option<TypeId> = None;
        if fork.at_least(Fork::Electra) {
            let deposits_data = s.container(&[hash, number, hash]);
            let checkpoint = s.container(&[number, hash]);
            let vote = s.container(&[number, number, hash, checkpoint, checkpoint]);
            let voters = MAX_VALIDATORS_PER_COMMITTEE.saturating_mul(preset.committees_per_slot as u64);
            let voter_bits = lists.bits(s, voters);
            let committees = s.add(Kind::BitVector(preset.committees_per_slot));
            let attestation = lists.container(s, &[voter_bits, vote, signature, committees]);
            let voter_list = lists.list(s, number, voters);
            let indexed = lists.container(s, &[voter_list, vote, signature]);
            let proposer_slashing = s.container(&[signed_header, signed_header]);
            let proposer_slashings = lists.list(s, proposer_slashing, 16);
            let attester_slashing = s.container(&[indexed, indexed]);
            let attester_slashings = lists.list(s, attester_slashing, 1);
            let attestations = lists.list(s, attestation, 8);
            let deposit_proof = s.add(Kind::Vector(hash, 33));
            let deposit_data = s.container(&[key, hash, number, signature]);
            let deposit = s.container(&[deposit_proof, deposit_data]);
            let deposits = lists.list(s, deposit, if gloas { 0 } else { 16 });
            let exit = s.container(&[number, number]);
            let signed_exit = s.container(&[exit, signature]);
            let exits = lists.list(s, signed_exit, 16);
            let change = s.container(&[number, key, address]);
            let signed_change = s.container(&[change, signature]);
            let changes = lists.list(s, signed_change, 16);
            let whole = if gloas {
                let offer = s.progressive_container(&[
                    hash, hash, hash, hash, address, number, number, number, number, number, commitments, hash,
                ]);
                let signed_offer = s.container(&[offer, signature]);
                let timely = s.add(Kind::BitVector(preset.timeliness_committee_size));
                let payload_vote = s.container(&[hash, number, flag, flag]);
                let payload_attestation = s.progressive_container(&[timely, payload_vote, signature]);
                let payload_attestations = lists.list(s, payload_attestation, 4);
                bid = Some(offer);
                signed_bid = Some(signed_offer);
                let sent = s.progressive_container(&[payload, requests, number, hash, hash]);
                envelope = Some(sent);
                signed_envelope = Some(s.container(&[sent, signature]));
                s.progressive_container(&[
                    signature,
                    deposits_data,
                    hash,
                    proposer_slashings,
                    attester_slashings,
                    attestations,
                    deposits,
                    exits,
                    aggregate,
                    changes,
                    signed_offer,
                    payload_attestations,
                    requests,
                ])
            } else {
                s.container(&[
                    signature,
                    deposits_data,
                    hash,
                    proposer_slashings,
                    attester_slashings,
                    attestations,
                    deposits,
                    exits,
                    aggregate,
                    payload,
                    changes,
                    commitments,
                    requests,
                ])
            };
            let unsigned = s.container(&[number, number, hash, hash, whole]);
            body = Some(whole);
            block = Some(unsigned);
            signed_block = Some(s.container(&[unsigned, signature]));
        }

        let cell = s.add(Kind::Bytes(CELL_BYTES));
        let column = lists.list(s, cell, MAX_COMMITMENTS);
        let proofs = lists.list(s, key, MAX_COMMITMENTS);
        let column_sidecar = if gloas {
            s.container(&[number, column, proofs, number, hash])
        } else {
            let inclusion = s.add(Kind::Vector(hash, 4));
            s.container(&[number, column, commitments, proofs, signed_header, inclusion])
        };
        let indices = s.add(Kind::List(number, COLUMNS as u64));
        let columns_by_root = s.container(&[hash, indices]);

        Types {
            fork: fork,
            preset: preset,
            schema: schema,
            header: header,
            signed_header: signed_header,
            committee: committee,
            aggregate: aggregate,
            light_header: light_header,
            execution_header: execution_header,
            bootstrap: bootstrap,
            update: update,
            finality_update: finality_update,
            optimistic_update: optimistic_update,
            payload: payload,
            transactions: transactions,
            withdrawals: withdrawals,
            requests: requests,
            commitments: commitments,
            body: body,
            block: block,
            signed_block: signed_block,
            bid: bid,
            signed_bid: signed_bid,
            envelope: envelope,
            signed_envelope: signed_envelope,
            column: column,
            column_sidecar: column_sidecar,
            columns_by_root: columns_by_root,
        }
    }
}
