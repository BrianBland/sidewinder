use beacon::schema::{Kind, TypeId, UNLIMITED};
use beacon::types::Lists;
use beaconstate::{Forms, Fork, Preset};

const CELL_BYTES: usize = 2048;

pub fn named(preset: &Preset, fork: Fork) -> (Forms, Vec<(&'static str, TypeId)>) {
    let mut forms = Forms::new(preset, fork);
    let gloas = fork.is_gloas();
    let lists = Lists { progressive: gloas };
    let mut out = vec![
        ("ForkData", forms.fork_data),
        ("Validator", forms.validator),
        ("DepositMessage", forms.deposit_message),
        ("SigningData", forms.signing_data),
        ("BeaconState", forms.state),
    ];
    let blocks = forms.types.blocks;
    out.extend([
        ("Checkpoint", blocks.checkpoint),
        ("AttestationData", blocks.attestation_data),
        ("IndexedAttestation", blocks.indexed_attestation),
        ("Eth1Data", blocks.eth1_data),
        ("ProposerSlashing", blocks.proposer_slashing),
        ("AttesterSlashing", blocks.attester_slashing),
        ("Attestation", blocks.attestation),
        ("AggregateAndProof", blocks.aggregate_and_proof),
        ("VoluntaryExit", blocks.voluntary_exit),
        ("SignedVoluntaryExit", blocks.signed_voluntary_exit),
        ("BLSToExecutionChange", blocks.bls_change),
        ("SignedBLSToExecutionChange", blocks.signed_bls_change),
        ("BeaconBlockBody", blocks.body),
        ("BeaconBlock", blocks.block),
        ("SignedBeaconBlock", blocks.signed_block),
    ]);
    let types = &mut forms.types;
    out.extend([
        ("BeaconBlockHeader", types.header),
        ("SignedBeaconBlockHeader", types.signed_header),
        ("SyncAggregate", types.aggregate),
        ("SyncCommittee", types.committee),
        ("Withdrawal", types.withdrawal),
        ("ExecutionPayload", types.payload),
        ("DepositRequest", types.deposit_request),
        ("WithdrawalRequest", types.withdrawal_request),
        ("ConsolidationRequest", types.consolidation_request),
        ("ExecutionRequests", types.requests),
        ("LightClientHeader", types.light_header),
        ("LightClientBootstrap", types.bootstrap),
        ("LightClientUpdate", types.update),
        ("LightClientFinalityUpdate", types.finality_update),
        ("LightClientOptimisticUpdate", types.optimistic_update),
        ("DataColumnSidecar", types.column_sidecar),
        ("DataColumnsByRootIdentifier", types.columns_by_root),
    ]);
    out.extend(types.execution_header.map(|header| ("ExecutionPayloadHeader", header)));
    let (number, root, payload, requests, commitments) = (types.number, types.hash, types.payload, types.requests, types.commitments);
    let (signed_header, column, bids) = (types.signed_header, types.column, types.bids);
    let (withdrawal_request, consolidation_request, withdrawals) = (types.withdrawal_request, types.consolidation_request, types.withdrawals);
    let s = &mut types.schema;
    let byte = s.add(Kind::Uint(1));
    let wide = s.add(Kind::Uint(32));
    let version = s.add(Kind::Bytes(4));
    let address = s.add(Kind::Bytes(20));
    let key = s.add(Kind::Bytes(48));
    let signature = s.add(Kind::Bytes(96));
    let cell = s.add(Kind::Bytes(CELL_BYTES));
    let deposit_data = s.container(&[key, root, number, signature]);
    let proof = s.add(Kind::Vector(root, 33));
    let deposit = s.container(&[proof, deposit_data]);
    let hashes = s.add(Kind::List(root, preset.max_blob_commitments_per_block));
    let subcommittee = s.add(Kind::BitVector((preset.sync_committee_size / 4) as usize));
    let contribution = s.container(&[number, root, number, subcommittee, signature]);
    let contribution_and_proof = s.container(&[number, contribution, signature]);
    let cell_bits = if gloas { s.add(Kind::ProgressiveBitList(preset.max_blob_commitments_per_block)) } else { s.add(Kind::BitList(preset.max_blob_commitments_per_block)) };
    let proofs = lists.list(s, key, preset.max_blob_commitments_per_block);
    out.extend([
        ("Fork", s.container(&[version, version, number])),
        ("DepositData", deposit_data),
        ("Deposit", deposit),
        ("HistoricalSummary", s.container(&[root, root])),
        ("PendingDeposit", s.container(&[key, root, number, signature, number])),
        ("PendingPartialWithdrawal", s.container(&[number, number, number])),
        ("PendingConsolidation", s.container(&[number, number])),
        ("SingleAttestation", s.container(&[number, number, blocks.attestation_data, signature])),
        ("NewPayloadRequest", if gloas { s.progressive_container(&[payload, hashes, root, requests]) } else { s.container(&[payload, hashes, root, requests]) }),
        ("SignedAggregateAndProof", s.container(&[blocks.aggregate_and_proof, signature])),
        ("SyncCommitteeContribution", contribution),
        ("ContributionAndProof", contribution_and_proof),
        ("SignedContributionAndProof", s.container(&[contribution_and_proof, signature])),
        ("SyncCommitteeMessage", s.container(&[number, root, number, signature])),
        ("SyncAggregatorSelectionData", s.container(&[number, number])),
        ("Eth1Block", s.container(&[number, root, number])),
        ("PowBlock", s.container(&[root, root, wide])),
        ("MatrixEntry", s.container(&[cell, key, number, number])),
        ("PartialDataColumnPartsMetadata", s.container(&[cell_bits, cell_bits])),
    ]);
    let Some(bids) = bids else {
        let inclusion = s.add(Kind::Vector(root, preset.kzg_commitments_inclusion_proof_depth as usize));
        let partial_header = s.container(&[commitments, signed_header, inclusion]);
        let optional_header = s.add(Kind::List(partial_header, 1));
        out.extend([
            ("PartialDataColumnGroupID", s.container(&[root])),
            ("PartialDataColumnHeader", partial_header),
            ("PartialDataColumnSidecar", s.container(&[cell_bits, column, proofs, optional_header])),
        ]);
        return (forms, out);
    };
    let timely_indices = s.add(Kind::List(number, preset.ptc_size));
    let pending_withdrawal = s.container(&[address, number, number]);
    let preferences = s.container(&[root, number, number, address, number]);
    let voters = preset.max_validators_per_committee * preset.max_committees_per_slot;
    let transaction = s.add(Kind::ProgressiveBytes(UNLIMITED));
    out.extend([
        ("BuilderDepositRequest", bids.builder_deposit_request),
        ("BuilderExitRequest", bids.builder_exit_request),
        ("PayloadAttestationData", bids.payload_attestation_data),
        ("PayloadAttestation", bids.payload_attestation),
        ("PayloadAttestationMessage", bids.payload_attestation_message),
        ("ExecutionPayloadBid", bids.bid),
        ("SignedExecutionPayloadBid", bids.signed_bid),
        ("ExecutionPayloadEnvelope", bids.envelope),
        ("SignedExecutionPayloadEnvelope", bids.signed_envelope),
        ("BuilderDepositRequests", s.add(Kind::ProgressiveList(bids.builder_deposit_request, preset.max_builder_deposit_requests_per_payload))),
        ("BuilderExitRequests", s.add(Kind::ProgressiveList(bids.builder_exit_request, preset.max_builder_exit_requests_per_payload))),
        ("PayloadAttestations", s.add(Kind::ProgressiveList(bids.payload_attestation, preset.max_payload_attestations))),
        ("IndexedPayloadAttestation", s.progressive_container(&[timely_indices, bids.payload_attestation_data, signature])),
        ("AggregationBits", s.add(Kind::ProgressiveBitList(voters))),
        ("Attestations", s.add(Kind::ProgressiveList(blocks.attestation, preset.max_attestations_electra))),
        ("AttesterSlashings", s.add(Kind::ProgressiveList(blocks.attester_slashing, preset.max_attester_slashings_electra))),
        ("AttestingIndices", s.add(Kind::ProgressiveList(number, voters))),
        ("BlobKZGCommitments", commitments),
        ("BLSToExecutionChanges", s.add(Kind::ProgressiveList(blocks.signed_bls_change, preset.max_bls_to_execution_changes))),
        ("Builder", s.container(&[key, byte, address, number, number, number])),
        ("BuilderPendingWithdrawal", pending_withdrawal),
        ("BuilderPendingPayment", s.container(&[number, pending_withdrawal, number])),
        ("CellsBitList", cell_bits),
        ("ConsolidationRequests", s.add(Kind::ProgressiveList(consolidation_request, preset.max_consolidation_requests_per_payload))),
        ("DataColumn", column),
        ("Deposits", s.add(Kind::ProgressiveList(deposit, 0))),
        ("KZGProofs", proofs),
        ("PartialDataColumnGroupID", s.container(&[root, number])),
        ("PartialDataColumnSidecar", s.container(&[cell_bits, column, proofs])),
        ("ProposerPreferences", preferences),
        ("SignedProposerPreferences", s.container(&[preferences, signature])),
        ("ProposerSlashings", s.add(Kind::ProgressiveList(blocks.proposer_slashing, preset.max_proposer_slashings))),
        ("Transactions", s.add(Kind::ProgressiveList(transaction, preset.max_transactions_per_payload))),
        ("VoluntaryExits", s.add(Kind::ProgressiveList(blocks.signed_voluntary_exit, preset.max_voluntary_exits))),
        ("WithdrawalRequests", s.add(Kind::ProgressiveList(withdrawal_request, preset.max_withdrawal_requests_per_payload))),
        ("Withdrawals", withdrawals),
    ]);
    (forms, out)
}
