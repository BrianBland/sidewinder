use beacon::schema::Kind;
use beacon::schema::Schema;
use beacon::schema::TypeId;
use beacon::schema::UNLIMITED;

use crate::config::Fork;
use crate::preset::Preset;

pub const VALIDATOR_BYTES: usize = 121;
pub const PENDING_DEPOSIT_BYTES: usize = 192;
pub const PENDING_PARTIAL_WITHDRAWAL_BYTES: usize = 24;
pub const PENDING_CONSOLIDATION_BYTES: usize = 16;
pub const ETH1_DATA_BYTES: usize = 72;
pub const HISTORICAL_SUMMARY_BYTES: usize = 64;
pub const BUILDER_BYTES: usize = 93;
pub const BUILDER_PENDING_WITHDRAWAL_BYTES: usize = 36;
pub const BUILDER_PENDING_PAYMENT_BYTES: usize = 52;
pub const WITHDRAWAL_BYTES: usize = 44;
pub const HEADER_BYTES: usize = 112;
pub const CHECKPOINT_BYTES: usize = 40;
pub const ATTESTATION_DATA_BYTES: usize = 128;
const CELL_BYTES: usize = 2048;
const DEPOSIT_PROOF_LENGTH: usize = 33;

pub struct Forms {
    pub fork: Fork,
    pub preset: Preset,
    pub schema: Schema,
    pub named: Vec<(&'static str, TypeId)>,
    pub number: TypeId,
    pub root: TypeId,
    pub fork_data: TypeId,
    pub checkpoint: TypeId,
    pub validator: TypeId,
    pub attestation_data: TypeId,
    pub indexed_attestation: TypeId,
    pub eth1_data: TypeId,
    pub deposit_message: TypeId,
    pub header: TypeId,
    pub signed_header: TypeId,
    pub signing_data: TypeId,
    pub proposer_slashing: TypeId,
    pub attester_slashing: TypeId,
    pub attestation: TypeId,
    pub voluntary_exit: TypeId,
    pub signed_voluntary_exit: TypeId,
    pub sync_aggregate: TypeId,
    pub sync_committee: TypeId,
    pub payload: TypeId,
    pub payload_header: Option<TypeId>,
    pub transactions: TypeId,
    pub withdrawal: TypeId,
    pub withdrawals: TypeId,
    pub bls_change: TypeId,
    pub signed_bls_change: TypeId,
    pub historical_summary: TypeId,
    pub pending_deposit: TypeId,
    pub pending_partial_withdrawal: TypeId,
    pub pending_consolidation: TypeId,
    pub deposit_request: TypeId,
    pub withdrawal_request: TypeId,
    pub consolidation_request: TypeId,
    pub requests: TypeId,
    pub commitments: TypeId,
    pub body: TypeId,
    pub block: TypeId,
    pub signed_block: TypeId,
    pub state: TypeId,
    pub builder: Option<TypeId>,
    pub builder_pending_payment: Option<TypeId>,
    pub builder_pending_withdrawal: Option<TypeId>,
    pub builder_deposit_request: Option<TypeId>,
    pub builder_exit_request: Option<TypeId>,
    pub payload_attestation_data: Option<TypeId>,
    pub payload_attestation: Option<TypeId>,
    pub bid: Option<TypeId>,
    pub signed_bid: Option<TypeId>,
    pub envelope: Option<TypeId>,
    pub signed_envelope: Option<TypeId>,
}

struct Maker {
    progressive: bool,
}

impl Maker {
    fn list(&self, schema: &mut Schema, element: TypeId, limit: u64) -> TypeId {
        if self.progressive { schema.add(Kind::ProgressiveList(element, limit)) } else { schema.add(Kind::List(element, limit)) }
    }

    fn open_list(&self, schema: &mut Schema, element: TypeId, limit: u64) -> TypeId {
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

fn branch_depths(fork: Fork) -> (usize, usize, usize) {
    match fork {
        Fork::Fulu => (7, 6, 4),
        Fork::Gloas => (9, 11, 11),
    }
}

impl Forms {
    pub fn new(preset: &Preset, fork: Fork) -> Forms {
        let mut schema = Schema::new();
        let s = &mut schema;
        let gloas = fork.is_gloas();
        let maker = Maker { progressive: gloas };
        let mut named: Vec<(&'static str, TypeId)> = Vec::new();

        let byte = s.add(Kind::Uint(1));
        let number = s.add(Kind::Uint(8));
        let wide = s.add(Kind::Uint(32));
        let flag = s.add(Kind::Bool);
        let version = s.add(Kind::Bytes(4));
        let address = s.add(Kind::Bytes(20));
        let root = s.add(Kind::Bytes(32));
        let key = s.add(Kind::Bytes(48));
        let signature = s.add(Kind::Bytes(96));
        let bloom = s.add(Kind::Bytes(preset.bytes_per_logs_bloom as usize));
        let extra = s.add(Kind::ByteList(preset.max_extra_data_bytes));
        let slots = preset.slots_per_epoch;

        let fork_form = s.container(&[version, version, number]);
        named.push(("Fork", fork_form));
        let fork_data = s.container(&[version, root]);
        named.push(("ForkData", fork_data));
        let checkpoint = s.container(&[number, root]);
        named.push(("Checkpoint", checkpoint));
        let validator = s.container(&[key, root, number, flag, number, number, number, number]);
        named.push(("Validator", validator));
        let attestation_data = s.container(&[number, number, root, checkpoint, checkpoint]);
        named.push(("AttestationData", attestation_data));
        let voters = preset.max_validators_per_committee.saturating_mul(preset.max_committees_per_slot);
        let attesting_indices = maker.list(s, number, voters);
        let indexed_attestation = maker.container(s, &[attesting_indices, attestation_data, signature]);
        named.push(("IndexedAttestation", indexed_attestation));
        let eth1_data = s.container(&[root, number, root]);
        named.push(("Eth1Data", eth1_data));
        let deposit_message = s.container(&[key, root, number]);
        named.push(("DepositMessage", deposit_message));
        let deposit_data = s.container(&[key, root, number, signature]);
        named.push(("DepositData", deposit_data));
        let header = s.container(&[number, number, root, root, root]);
        named.push(("BeaconBlockHeader", header));
        let signing_data = s.container(&[root, root]);
        named.push(("SigningData", signing_data));
        let signed_header = s.container(&[header, signature]);
        named.push(("SignedBeaconBlockHeader", signed_header));
        let proposer_slashing = s.container(&[signed_header, signed_header]);
        named.push(("ProposerSlashing", proposer_slashing));
        let attester_slashing = s.container(&[indexed_attestation, indexed_attestation]);
        named.push(("AttesterSlashing", attester_slashing));
        let aggregation_bits = maker.bits(s, voters);
        let committee_bits = s.add(Kind::BitVector(preset.max_committees_per_slot as usize));
        let attestation = maker.container(s, &[aggregation_bits, attestation_data, signature, committee_bits]);
        named.push(("Attestation", attestation));
        let deposit_proof = s.add(Kind::Vector(root, DEPOSIT_PROOF_LENGTH));
        let deposit = s.container(&[deposit_proof, deposit_data]);
        named.push(("Deposit", deposit));
        let voluntary_exit = s.container(&[number, number]);
        named.push(("VoluntaryExit", voluntary_exit));
        let signed_voluntary_exit = s.container(&[voluntary_exit, signature]);
        named.push(("SignedVoluntaryExit", signed_voluntary_exit));
        let sync_bits = s.add(Kind::BitVector(preset.sync_committee_size as usize));
        let sync_aggregate = s.container(&[sync_bits, signature]);
        named.push(("SyncAggregate", sync_aggregate));
        let sync_keys = s.add(Kind::Vector(key, preset.sync_committee_size as usize));
        let sync_committee = s.container(&[sync_keys, key]);
        named.push(("SyncCommittee", sync_committee));

        let transaction = maker.bytes(s, preset.max_bytes_per_transaction);
        let transactions = maker.list(s, transaction, preset.max_transactions_per_payload);
        let withdrawal = s.container(&[number, number, address, number]);
        named.push(("Withdrawal", withdrawal));
        let withdrawals = maker.list(s, withdrawal, preset.max_withdrawals_per_payload);
        let mut payload_fields: Vec<TypeId> = Vec::new();
        payload_fields.extend_from_slice(&[
            root, address, root, root, bloom, root, number, number, number, number, extra, wide, root, transactions,
            withdrawals, number, number,
        ]);
        if gloas {
            let access_list = s.add(Kind::ProgressiveBytes(UNLIMITED));
            payload_fields.push(access_list);
            payload_fields.push(number);
        }
        let payload = maker.container(s, payload_fields.as_slice());
        named.push(("ExecutionPayload", payload));
        let payload_header = if gloas {
            None
        } else {
            let form = s.container(&[
                root, address, root, root, bloom, root, number, number, number, number, extra, wide, root, root, root,
                number, number,
            ]);
            named.push(("ExecutionPayloadHeader", form));
            Some(form)
        };
        let bls_change = s.container(&[number, key, address]);
        named.push(("BLSToExecutionChange", bls_change));
        let signed_bls_change = s.container(&[bls_change, signature]);
        named.push(("SignedBLSToExecutionChange", signed_bls_change));
        let historical_summary = s.container(&[root, root]);
        named.push(("HistoricalSummary", historical_summary));
        let pending_deposit = s.container(&[key, root, number, signature, number]);
        named.push(("PendingDeposit", pending_deposit));
        let pending_partial_withdrawal = s.container(&[number, number, number]);
        named.push(("PendingPartialWithdrawal", pending_partial_withdrawal));
        let pending_consolidation = s.container(&[number, number]);
        named.push(("PendingConsolidation", pending_consolidation));
        let deposit_request = s.container(&[key, root, number, signature, number]);
        named.push(("DepositRequest", deposit_request));
        let withdrawal_request = s.container(&[address, key, number]);
        named.push(("WithdrawalRequest", withdrawal_request));
        let consolidation_request = s.container(&[address, key, key]);
        named.push(("ConsolidationRequest", consolidation_request));
        let deposit_requests = maker.open_list(s, deposit_request, preset.max_deposit_requests_per_payload);
        let withdrawal_requests = maker.list(s, withdrawal_request, preset.max_withdrawal_requests_per_payload);
        let consolidation_requests = maker.list(s, consolidation_request, preset.max_consolidation_requests_per_payload);

        let mut builder: Option<TypeId> = None;
        let mut builder_pending_payment: Option<TypeId> = None;
        let mut builder_pending_withdrawal: Option<TypeId> = None;
        let mut builder_deposit_request: Option<TypeId> = None;
        let mut builder_exit_request: Option<TypeId> = None;
        let mut payload_attestation_data: Option<TypeId> = None;
        let mut payload_attestation: Option<TypeId> = None;
        let mut bid: Option<TypeId> = None;
        let mut signed_bid: Option<TypeId> = None;
        let mut envelope: Option<TypeId> = None;
        let mut signed_envelope: Option<TypeId> = None;

        let requests = if gloas {
            let builder_deposit = s.container(&[key, root, number, signature]);
            named.push(("BuilderDepositRequest", builder_deposit));
            let builder_deposits = maker.list(s, builder_deposit, preset.max_builder_deposit_requests_per_payload);
            named.push(("BuilderDepositRequests", builder_deposits));
            let builder_exit = s.container(&[address, key]);
            named.push(("BuilderExitRequest", builder_exit));
            let builder_exits = maker.list(s, builder_exit, preset.max_builder_exit_requests_per_payload);
            named.push(("BuilderExitRequests", builder_exits));
            builder_deposit_request = Some(builder_deposit);
            builder_exit_request = Some(builder_exit);
            s.progressive_container(&[deposit_requests, withdrawal_requests, consolidation_requests, builder_deposits, builder_exits])
        } else {
            s.container(&[deposit_requests, withdrawal_requests, consolidation_requests])
        };
        named.push(("ExecutionRequests", requests));
        let single_attestation = s.container(&[number, number, attestation_data, signature]);
        named.push(("SingleAttestation", single_attestation));
        let commitments = maker.list(s, key, preset.max_blob_commitments_per_block);

        let proposer_slashings = maker.list(s, proposer_slashing, preset.max_proposer_slashings);
        let attester_slashings = maker.list(s, attester_slashing, preset.max_attester_slashings_electra);
        let attestations = maker.list(s, attestation, preset.max_attestations_electra);
        let deposits = maker.list(s, deposit, if gloas { 0 } else { preset.max_deposits });
        let voluntary_exits = maker.list(s, signed_voluntary_exit, preset.max_voluntary_exits);
        let bls_changes = maker.list(s, signed_bls_change, preset.max_bls_to_execution_changes);

        let body = if gloas {
            let offer = s.progressive_container(&[
                root, root, root, root, address, number, number, number, number, number, commitments, root,
            ]);
            named.push(("ExecutionPayloadBid", offer));
            let signed_offer = s.container(&[offer, signature]);
            named.push(("SignedExecutionPayloadBid", signed_offer));
            let timely_bits = s.add(Kind::BitVector(preset.ptc_size as usize));
            let payload_vote = s.container(&[root, number, flag, flag]);
            named.push(("PayloadAttestationData", payload_vote));
            let payload_attest = s.progressive_container(&[timely_bits, payload_vote, signature]);
            named.push(("PayloadAttestation", payload_attest));
            let payload_attestations = maker.list(s, payload_attest, preset.max_payload_attestations);
            named.push(("PayloadAttestations", payload_attestations));
            let payload_message = s.container(&[number, payload_vote, signature]);
            named.push(("PayloadAttestationMessage", payload_message));
            let timely_indices = s.add(Kind::List(number, preset.ptc_size));
            let indexed_payload = s.progressive_container(&[timely_indices, payload_vote, signature]);
            named.push(("IndexedPayloadAttestation", indexed_payload));
            let sent = s.progressive_container(&[payload, requests, number, root, root]);
            named.push(("ExecutionPayloadEnvelope", sent));
            let signed_sent = s.container(&[sent, signature]);
            named.push(("SignedExecutionPayloadEnvelope", signed_sent));
            bid = Some(offer);
            signed_bid = Some(signed_offer);
            payload_attestation_data = Some(payload_vote);
            payload_attestation = Some(payload_attest);
            envelope = Some(sent);
            signed_envelope = Some(signed_sent);
            named.push(("AggregationBits", aggregation_bits));
            named.push(("Attestations", attestations));
            named.push(("AttesterSlashings", attester_slashings));
            named.push(("AttestingIndices", attesting_indices));
            named.push(("BlobKZGCommitments", commitments));
            named.push(("BLSToExecutionChanges", bls_changes));
            named.push(("ConsolidationRequests", consolidation_requests));
            named.push(("Deposits", deposits));
            named.push(("ProposerSlashings", proposer_slashings));
            named.push(("Transactions", transactions));
            named.push(("VoluntaryExits", voluntary_exits));
            named.push(("WithdrawalRequests", withdrawal_requests));
            named.push(("Withdrawals", withdrawals));
            s.progressive_container(&[
                signature,
                eth1_data,
                root,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                bls_changes,
                signed_offer,
                payload_attestations,
                requests,
            ])
        } else {
            s.container(&[
                signature,
                eth1_data,
                root,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                payload,
                bls_changes,
                commitments,
                requests,
            ])
        };
        named.push(("BeaconBlockBody", body));
        let block = s.container(&[number, number, root, root, body]);
        named.push(("BeaconBlock", block));
        let signed_block = s.container(&[block, signature]);
        named.push(("SignedBeaconBlock", signed_block));

        let block_roots = s.add(Kind::Vector(root, preset.slots_per_historical_root as usize));
        let historical_roots = s.add(Kind::List(root, preset.historical_roots_limit));
        let votes = s.add(Kind::List(eth1_data, preset.epochs_per_eth1_voting_period.saturating_mul(slots)));
        let validators = maker.open_list(s, validator, preset.validator_registry_limit);
        let balances = maker.open_list(s, number, preset.validator_registry_limit);
        let mixes = s.add(Kind::Vector(root, preset.epochs_per_historical_vector as usize));
        let slashings = s.add(Kind::Vector(number, preset.epochs_per_slashings_vector as usize));
        let participation = maker.open_list(s, byte, preset.validator_registry_limit);
        let justification = s.add(Kind::BitVector(4));
        let summaries = s.add(Kind::List(historical_summary, preset.historical_roots_limit));
        let pending_deposits = maker.open_list(s, pending_deposit, preset.pending_deposits_limit);
        let pending_partials = maker.open_list(s, pending_partial_withdrawal, preset.pending_partial_withdrawals_limit);
        let pending_consolidations = maker.open_list(s, pending_consolidation, preset.pending_consolidations_limit);
        let lookahead = s.add(Kind::Vector(number, preset.min_seed_lookahead.saturating_add(1).saturating_mul(slots) as usize));
        let state = if gloas {
            let builder_form = s.container(&[key, byte, address, number, number, number]);
            named.push(("Builder", builder_form));
            let builders = s.add(Kind::ProgressiveList(builder_form, UNLIMITED));
            let availability = s.add(Kind::BitVector(preset.slots_per_historical_root as usize));
            let pending_withdrawal = s.container(&[address, number, number]);
            named.push(("BuilderPendingWithdrawal", pending_withdrawal));
            let pending_payment = s.container(&[number, pending_withdrawal, number]);
            named.push(("BuilderPendingPayment", pending_payment));
            let payments = s.add(Kind::Vector(pending_payment, slots.saturating_mul(2) as usize));
            let builder_withdrawals = s.add(Kind::ProgressiveList(pending_withdrawal, UNLIMITED));
            let committee = s.add(Kind::Vector(number, preset.ptc_size as usize));
            let window = s.add(Kind::Vector(committee, preset.min_seed_lookahead.saturating_add(2).saturating_mul(slots) as usize));
            builder = Some(builder_form);
            builder_pending_payment = Some(pending_payment);
            builder_pending_withdrawal = Some(pending_withdrawal);
            let offer = match bid {
                Some(form) => form,
                None => root,
            };
            s.progressive_container(&[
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
                sync_committee,
                sync_committee,
                root,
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
                builders,
                number,
                availability,
                payments,
                builder_withdrawals,
                offer,
                withdrawals,
                window,
            ])
        } else {
            let held = match payload_header {
                Some(form) => form,
                None => root,
            };
            s.container(&[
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
                sync_committee,
                sync_committee,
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
            ])
        };
        named.push(("BeaconState", state));

        let hashes = s.add(Kind::List(root, preset.max_blob_commitments_per_block));
        let new_payload = maker.container(s, &[payload, hashes, root, requests]);
        named.push(("NewPayloadRequest", new_payload));
        let aggregate_and_proof = s.container(&[number, attestation, signature]);
        named.push(("AggregateAndProof", aggregate_and_proof));
        let signed_aggregate = s.container(&[aggregate_and_proof, signature]);
        named.push(("SignedAggregateAndProof", signed_aggregate));
        let subcommittee_bits = s.add(Kind::BitVector((preset.sync_committee_size / 4) as usize));
        let contribution = s.container(&[number, root, number, subcommittee_bits, signature]);
        named.push(("SyncCommitteeContribution", contribution));
        let contribution_and_proof = s.container(&[number, contribution, signature]);
        named.push(("ContributionAndProof", contribution_and_proof));
        let signed_contribution = s.container(&[contribution_and_proof, signature]);
        named.push(("SignedContributionAndProof", signed_contribution));
        let sync_message = s.container(&[number, root, number, signature]);
        named.push(("SyncCommitteeMessage", sync_message));
        let selection = s.container(&[number, number]);
        named.push(("SyncAggregatorSelectionData", selection));
        let eth1_block = s.container(&[number, root, number]);
        named.push(("Eth1Block", eth1_block));
        let pow_block = s.container(&[root, root, wide]);
        named.push(("PowBlock", pow_block));

        let (finality_depth, committee_depth, execution_depth) = branch_depths(fork);
        let execution_branch = s.add(Kind::Vector(root, execution_depth));
        let light_header = match payload_header {
            Some(held) => s.container(&[header, held, execution_branch]),
            None => s.container(&[header, root, execution_branch]),
        };
        named.push(("LightClientHeader", light_header));
        let committee_branch = s.add(Kind::Vector(root, committee_depth));
        let finality_branch = s.add(Kind::Vector(root, finality_depth));
        let bootstrap = s.container(&[light_header, sync_committee, committee_branch]);
        named.push(("LightClientBootstrap", bootstrap));
        let update = s.container(&[
            light_header,
            sync_committee,
            committee_branch,
            light_header,
            finality_branch,
            sync_aggregate,
            number,
        ]);
        named.push(("LightClientUpdate", update));
        let finality_update = s.container(&[light_header, light_header, finality_branch, sync_aggregate, number]);
        named.push(("LightClientFinalityUpdate", finality_update));
        let optimistic_update = s.container(&[light_header, sync_aggregate, number]);
        named.push(("LightClientOptimisticUpdate", optimistic_update));

        let cell = s.add(Kind::Bytes(CELL_BYTES));
        let column = maker.list(s, cell, preset.max_blob_commitments_per_block);
        let proofs = maker.list(s, key, preset.max_blob_commitments_per_block);
        let cell_bits = maker.bits(s, preset.max_blob_commitments_per_block);
        let column_indices = s.add(Kind::List(number, preset.number_of_columns));
        let by_root = s.container(&[root, column_indices]);
        named.push(("DataColumnsByRootIdentifier", by_root));
        let matrix_entry = s.container(&[cell, key, number, number]);
        named.push(("MatrixEntry", matrix_entry));
        let parts = s.container(&[cell_bits, cell_bits]);
        named.push(("PartialDataColumnPartsMetadata", parts));
        if gloas {
            named.push(("CellsBitList", cell_bits));
            named.push(("DataColumn", column));
            named.push(("KZGProofs", proofs));
            let sidecar = s.container(&[number, column, proofs, number, root]);
            named.push(("DataColumnSidecar", sidecar));
            let group = s.container(&[root, number]);
            named.push(("PartialDataColumnGroupID", group));
            let partial = s.container(&[cell_bits, column, proofs]);
            named.push(("PartialDataColumnSidecar", partial));
            let preferences = s.container(&[root, number, number, address, number]);
            named.push(("ProposerPreferences", preferences));
            let signed_preferences = s.container(&[preferences, signature]);
            named.push(("SignedProposerPreferences", signed_preferences));
        } else {
            let inclusion = s.add(Kind::Vector(root, preset.kzg_commitments_inclusion_proof_depth as usize));
            let sidecar = s.container(&[number, column, commitments, proofs, signed_header, inclusion]);
            named.push(("DataColumnSidecar", sidecar));
            let group = s.container(&[root]);
            named.push(("PartialDataColumnGroupID", group));
            let partial_header = s.container(&[commitments, signed_header, inclusion]);
            named.push(("PartialDataColumnHeader", partial_header));
            let optional_header = s.add(Kind::List(partial_header, 1));
            let partial = s.container(&[cell_bits, column, proofs, optional_header]);
            named.push(("PartialDataColumnSidecar", partial));
        }

        Forms {
            fork: fork,
            preset: *preset,
            schema: schema,
            named: named,
            number: number,
            root: root,
            fork_data: fork_data,
            checkpoint: checkpoint,
            validator: validator,
            attestation_data: attestation_data,
            indexed_attestation: indexed_attestation,
            eth1_data: eth1_data,
            deposit_message: deposit_message,
            header: header,
            signed_header: signed_header,
            signing_data: signing_data,
            proposer_slashing: proposer_slashing,
            attester_slashing: attester_slashing,
            attestation: attestation,
            voluntary_exit: voluntary_exit,
            signed_voluntary_exit: signed_voluntary_exit,
            sync_aggregate: sync_aggregate,
            sync_committee: sync_committee,
            payload: payload,
            payload_header: payload_header,
            transactions: transactions,
            withdrawal: withdrawal,
            withdrawals: withdrawals,
            bls_change: bls_change,
            signed_bls_change: signed_bls_change,
            historical_summary: historical_summary,
            pending_deposit: pending_deposit,
            pending_partial_withdrawal: pending_partial_withdrawal,
            pending_consolidation: pending_consolidation,
            deposit_request: deposit_request,
            withdrawal_request: withdrawal_request,
            consolidation_request: consolidation_request,
            requests: requests,
            commitments: commitments,
            body: body,
            block: block,
            signed_block: signed_block,
            state: state,
            builder: builder,
            builder_pending_payment: builder_pending_payment,
            builder_pending_withdrawal: builder_pending_withdrawal,
            builder_deposit_request: builder_deposit_request,
            builder_exit_request: builder_exit_request,
            payload_attestation_data: payload_attestation_data,
            payload_attestation: payload_attestation,
            bid: bid,
            signed_bid: signed_bid,
            envelope: envelope,
            signed_envelope: signed_envelope,
        }
    }

    pub fn by_name(&self, name: &str) -> Option<TypeId> {
        let mut index: usize = 0;
        while index < self.named.len() {
            if self.named[index].0 == name {
                return Some(self.named[index].1);
            }
            index += 1;
        }
        None
    }
}
