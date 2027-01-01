use crate::config::Fork;
use crate::preset::Preset;
use crate::schema::Kind;
use crate::schema::Schema;
use crate::schema::TypeId;
use crate::schema::UNLIMITED;

pub const COLUMNS: usize = 128;
pub const CELL_BYTES: usize = 2048;
pub const MAX_COMMITMENTS: u64 = 4096;
pub const MAX_REQUEST_BLOCKS: u64 = 128;
const DEPOSIT_PROOF_LENGTH: usize = 33;

pub const BODY_SYNC_AGGREGATE: usize = 8;
pub const BODY_PAYLOAD: usize = 9;
pub const BODY_COMMITMENTS: usize = 11;
pub const BODY_REQUESTS: usize = 12;
pub const BODY_BID: usize = 10;
pub const PAYLOAD_BLOCK_HASH: usize = 12;
pub const BID_PARENT_HASH: usize = 0;
pub const BID_BLOCK_HASH: usize = 2;
pub const BID_COMMITMENTS: usize = 10;

#[derive(Clone, Copy, Debug)]
pub struct Blocks {
    pub checkpoint: TypeId,
    pub attestation_data: TypeId,
    pub indexed_attestation: TypeId,
    pub eth1_data: TypeId,
    pub proposer_slashing: TypeId,
    pub attester_slashing: TypeId,
    pub attestation: TypeId,
    pub aggregate_and_proof: TypeId,
    pub voluntary_exit: TypeId,
    pub signed_voluntary_exit: TypeId,
    pub bls_change: TypeId,
    pub signed_bls_change: TypeId,
    pub body: TypeId,
    pub block: TypeId,
    pub signed_block: TypeId,
}

#[derive(Clone, Copy, Debug)]
pub struct Bids {
    pub builder_deposit_request: TypeId,
    pub builder_exit_request: TypeId,
    pub payload_attestation_data: TypeId,
    pub payload_attestation: TypeId,
    pub payload_attestation_message: TypeId,
    pub bid: TypeId,
    pub signed_bid: TypeId,
    pub envelope: TypeId,
    pub signed_envelope: TypeId,
}

pub struct Types {
    pub fork: Fork,
    pub preset: Preset,
    pub schema: Schema,
    pub number: TypeId,
    pub hash: TypeId,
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
    pub withdrawal: TypeId,
    pub withdrawals: TypeId,
    pub deposit_request: TypeId,
    pub withdrawal_request: TypeId,
    pub consolidation_request: TypeId,
    pub requests: TypeId,
    pub commitments: TypeId,
    pub blocks: Blocks,
    pub bids: Option<Bids>,
    pub column: TypeId,
    pub column_sidecar: TypeId,
    pub columns_by_root: TypeId,
}

pub struct Lists {
    pub progressive: bool,
}

impl Lists {
    pub fn list(&self, schema: &mut Schema, element: TypeId, limit: u64) -> TypeId {
        if self.progressive { schema.add(Kind::ProgressiveList(element, limit)) } else { schema.add(Kind::List(element, limit)) }
    }

    pub fn unbounded(&self, schema: &mut Schema, element: TypeId, limit: u64) -> TypeId {
        self.list(schema, element, if self.progressive { UNLIMITED } else { limit })
    }

    pub fn bytes(&self, schema: &mut Schema, limit: u64) -> TypeId {
        if self.progressive { schema.add(Kind::ProgressiveBytes(UNLIMITED)) } else { schema.add(Kind::ByteList(limit)) }
    }

    pub fn bits(&self, schema: &mut Schema, limit: u64) -> TypeId {
        if self.progressive { schema.add(Kind::ProgressiveBitList(limit)) } else { schema.add(Kind::BitList(limit)) }
    }

    pub fn container(&self, schema: &mut Schema, fields: &[TypeId]) -> TypeId {
        if self.progressive { schema.progressive_container(fields) } else { schema.container(fields) }
    }
}

pub fn finality_depth(fork: Fork) -> usize {
    match fork {
        Fork::Fulu => 7,
        Fork::Gloas => 9,
    }
}

pub fn committee_depth(fork: Fork) -> usize {
    match fork {
        Fork::Fulu => 6,
        Fork::Gloas => 11,
    }
}

impl Types {
    pub fn new(preset: Preset, fork: Fork) -> Types {
        let mut schema = Schema::new();
        let s = &mut schema;
        let gloas = fork.is_gloas();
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
        let keys = s.add(Kind::Vector(key, preset.sync_committee_size as usize));
        let committee = s.container(&[keys, key]);
        let committee_bits = s.add(Kind::BitVector(preset.sync_committee_size as usize));
        let aggregate = s.container(&[committee_bits, signature]);

        let execution_header = match fork {
            Fork::Fulu => Some(s.container(&[
                hash, address, hash, hash, bloom, hash, number, number, number, number, extra, wide, hash, hash, hash, number, number,
            ])),
            Fork::Gloas => None,
        };
        let execution_branch = s.add(Kind::Vector(hash, if gloas { 11 } else { 4 }));
        let light_header = s.container(&[header, execution_header.unwrap_or(hash), execution_branch]);
        let finality_branch = s.add(Kind::Vector(hash, finality_depth(fork)));
        let committee_branch = s.add(Kind::Vector(hash, committee_depth(fork)));
        let bootstrap = s.container(&[light_header, committee, committee_branch]);
        let update =
            s.container(&[light_header, committee, committee_branch, light_header, finality_branch, aggregate, number]);
        let finality_update = s.container(&[light_header, light_header, finality_branch, aggregate, number]);
        let optimistic_update = s.container(&[light_header, aggregate, number]);

        let transaction = lists.bytes(s, preset.max_bytes_per_transaction);
        let transactions = lists.list(s, transaction, preset.max_transactions_per_payload);
        let withdrawal = s.container(&[number, number, address, number]);
        let withdrawals = lists.list(s, withdrawal, preset.max_withdrawals_per_payload);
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
        let deposit_requests = lists.unbounded(s, deposit_request, preset.max_deposit_requests_per_payload);
        let withdrawal_request = s.container(&[address, key, number]);
        let withdrawal_requests = lists.list(s, withdrawal_request, preset.max_withdrawal_requests_per_payload);
        let consolidation_request = s.container(&[address, key, key]);
        let consolidation_requests = lists.list(s, consolidation_request, preset.max_consolidation_requests_per_payload);
        let commitments = lists.list(s, key, MAX_COMMITMENTS);
        let builder_deposit_request = s.container(&[key, hash, number, signature]);
        let builder_exit_request = s.container(&[address, key]);
        let mut asked = vec![deposit_requests, withdrawal_requests, consolidation_requests];
        if gloas {
            asked.push(lists.list(s, builder_deposit_request, preset.max_builder_deposit_requests_per_payload));
            asked.push(lists.list(s, builder_exit_request, preset.max_builder_exit_requests_per_payload));
        }
        let requests = lists.container(s, asked.as_slice());
        let bids = if gloas {
            let bid = s.progressive_container(&[
                hash, hash, hash, hash, address, number, number, number, number, number, commitments, hash,
            ]);
            let signed_bid = s.container(&[bid, signature]);
            let timely = s.add(Kind::BitVector(preset.ptc_size as usize));
            let payload_attestation_data = s.container(&[hash, number, flag, flag]);
            let payload_attestation = s.progressive_container(&[timely, payload_attestation_data, signature]);
            let payload_attestation_message = s.container(&[number, payload_attestation_data, signature]);
            let envelope = s.progressive_container(&[payload, requests, number, hash, hash]);
            let signed_envelope = s.container(&[envelope, signature]);
            Some(Bids {
                builder_deposit_request,
                builder_exit_request,
                payload_attestation_data,
                payload_attestation,
                payload_attestation_message,
                bid,
                signed_bid,
                envelope,
                signed_envelope,
            })
        } else {
            None
        };

        let eth1_data = s.container(&[hash, number, hash]);
        let checkpoint = s.container(&[number, hash]);
        let attestation_data = s.container(&[number, number, hash, checkpoint, checkpoint]);
        let voters = preset.max_validators_per_committee.saturating_mul(preset.max_committees_per_slot);
        let voter_bits = lists.bits(s, voters);
        let committees = s.add(Kind::BitVector(preset.max_committees_per_slot as usize));
        let attestation = lists.container(s, &[voter_bits, attestation_data, signature, committees]);
        let voter_list = lists.list(s, number, voters);
        let indexed_attestation = lists.container(s, &[voter_list, attestation_data, signature]);
        let proposer_slashing = s.container(&[signed_header, signed_header]);
        let proposer_slashings = lists.list(s, proposer_slashing, preset.max_proposer_slashings);
        let attester_slashing = s.container(&[indexed_attestation, indexed_attestation]);
        let attester_slashings = lists.list(s, attester_slashing, preset.max_attester_slashings_electra);
        let attestations = lists.list(s, attestation, preset.max_attestations_electra);
        let deposit_proof = s.add(Kind::Vector(hash, DEPOSIT_PROOF_LENGTH));
        let deposit_data = s.container(&[key, hash, number, signature]);
        let deposit = s.container(&[deposit_proof, deposit_data]);
        let deposits = lists.list(s, deposit, if gloas { 0 } else { preset.max_deposits });
        let voluntary_exit = s.container(&[number, number]);
        let signed_voluntary_exit = s.container(&[voluntary_exit, signature]);
        let exits = lists.list(s, signed_voluntary_exit, preset.max_voluntary_exits);
        let bls_change = s.container(&[number, key, address]);
        let signed_bls_change = s.container(&[bls_change, signature]);
        let changes = lists.list(s, signed_bls_change, preset.max_bls_to_execution_changes);
        let body = match &bids {
            Some(bids) => {
                let payload_attestations = lists.list(s, bids.payload_attestation, preset.max_payload_attestations);
                s.progressive_container(&[
                    signature,
                    eth1_data,
                    hash,
                    proposer_slashings,
                    attester_slashings,
                    attestations,
                    deposits,
                    exits,
                    aggregate,
                    changes,
                    bids.signed_bid,
                    payload_attestations,
                    requests,
                ])
            }
            None => s.container(&[
                signature,
                eth1_data,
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
            ]),
        };
        let aggregate_and_proof = s.container(&[number, attestation, signature]);
        let block = s.container(&[number, number, hash, hash, body]);
        let signed_block = s.container(&[block, signature]);
        let blocks = Blocks {
            checkpoint,
            attestation_data,
            indexed_attestation,
            eth1_data,
            proposer_slashing,
            attester_slashing,
            attestation,
            aggregate_and_proof,
            voluntary_exit,
            signed_voluntary_exit,
            bls_change,
            signed_bls_change,
            body,
            block,
            signed_block,
        };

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
            fork,
            preset,
            schema,
            number,
            hash,
            header,
            signed_header,
            committee,
            aggregate,
            light_header,
            execution_header,
            bootstrap,
            update,
            finality_update,
            optimistic_update,
            payload,
            transactions,
            withdrawal,
            withdrawals,
            deposit_request,
            withdrawal_request,
            consolidation_request,
            requests,
            commitments,
            blocks,
            bids,
            column,
            column_sidecar,
            columns_by_root,
        }
    }
}
