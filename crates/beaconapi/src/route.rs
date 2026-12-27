use crate::ask::same;
use crate::ask::until;

pub const MOST_PARTS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockPart {
    Header,
    Root,
    Attestations,
    Whole,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StatePart<'a> {
    Root,
    Fork,
    FinalityCheckpoints,
    Validators,
    Validator(&'a [u8]),
    ValidatorBalances,
    ValidatorIdentities,
    Committees,
    SyncCommittees,
    Randao,
    PendingDeposits,
    PendingPartialWithdrawals,
    PendingConsolidations,
    ProposerLookahead,
    BuilderPendingPayments,
    BuilderPendingWithdrawals,
    Ptc,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route<'a> {
    Node { version: &'a [u8], what: &'a [u8] },
    Peer(&'a [u8]),
    Events,
    Pool { version: &'a [u8], what: &'a [u8] },
    Config(&'a [u8]),
    Genesis,
    Headers,
    Block(&'a [u8], BlockPart),
    Blocks,
    State(&'a [u8], StatePart<'a>),
    Blobs(&'a [u8]),
    BlobSidecars(&'a [u8]),
    Envelope(&'a [u8]),
    Payloads,
    ColumnSidecars(&'a [u8]),
    Heads,
    DebugState(&'a [u8]),
    ForkChoice,
    Validator,
    Unknown,
}

struct Parts<'a> {
    held: [&'a [u8]; MOST_PARTS],
    count: usize,
}

fn parts<'a>(path: &'a [u8]) -> Parts<'a> {
    let empty: &[u8] = &[];
    let mut held = [empty; MOST_PARTS];
    let mut count: usize = 0;
    let mut from: usize = 0;
    while from <= path.len() {
        let to = until(path, from, b'/');
        match held.get_mut(count) {
            Some(slot) => *slot = &path[from..to],
            None => {}
        }
        count += 1;
        from = to + 1;
    }
    Parts { held, count }
}

fn state_part<'a>(more: usize, name: &'a [u8], one: &'a [u8]) -> StatePart<'a> {
    if more == 2 && same(name, b"validators") {
        return StatePart::Validator(one);
    }
    if more != 1 {
        return StatePart::Unknown;
    }
    if same(name, b"root") {
        return StatePart::Root;
    }
    if same(name, b"fork") {
        return StatePart::Fork;
    }
    if same(name, b"finality_checkpoints") {
        return StatePart::FinalityCheckpoints;
    }
    if same(name, b"validators") {
        return StatePart::Validators;
    }
    if same(name, b"validator_balances") {
        return StatePart::ValidatorBalances;
    }
    if same(name, b"validator_identities") {
        return StatePart::ValidatorIdentities;
    }
    if same(name, b"committees") {
        return StatePart::Committees;
    }
    if same(name, b"sync_committees") {
        return StatePart::SyncCommittees;
    }
    if same(name, b"randao") {
        return StatePart::Randao;
    }
    if same(name, b"pending_deposits") {
        return StatePart::PendingDeposits;
    }
    if same(name, b"pending_partial_withdrawals") {
        return StatePart::PendingPartialWithdrawals;
    }
    if same(name, b"pending_consolidations") {
        return StatePart::PendingConsolidations;
    }
    if same(name, b"proposer_lookahead") {
        return StatePart::ProposerLookahead;
    }
    if same(name, b"builder_pending_payments") {
        return StatePart::BuilderPendingPayments;
    }
    if same(name, b"builder_pending_withdrawals") {
        return StatePart::BuilderPendingWithdrawals;
    }
    if same(name, b"ptc") {
        return StatePart::Ptc;
    }
    StatePart::Unknown
}

fn beacon<'a>(v1: bool, v2: bool, version: &'a [u8], more: usize, held: &[&'a [u8]; MOST_PARTS]) -> Route<'a> {
    let (first, second, third, fourth) = (held[4], held[5], held[6], held[7]);
    if (v1 || v2) && more == 2 && same(first, b"pool") {
        return Route::Pool { version, what: second };
    }
    if (v1 || v2) && more == 1 && (same(first, b"blocks") || same(first, b"blinded_blocks")) {
        return Route::Blocks;
    }
    if v2 && same(first, b"blocks") {
        if more == 2 {
            return Route::Block(second, BlockPart::Whole);
        }
        if more == 3 && same(third, b"attestations") {
            return Route::Block(second, BlockPart::Attestations);
        }
    }
    if !v1 {
        return Route::Unknown;
    }
    if more == 1 && same(first, b"genesis") {
        return Route::Genesis;
    }
    if more == 1 && same(first, b"headers") {
        return Route::Headers;
    }
    if more == 2 && same(first, b"headers") {
        return Route::Block(second, BlockPart::Header);
    }
    if more == 3 && same(first, b"blocks") && same(third, b"root") {
        return Route::Block(second, BlockPart::Root);
    }
    if more >= 2 && same(first, b"states") {
        return Route::State(second, state_part(more - 2, third, fourth));
    }
    if more == 2 && same(first, b"blobs") {
        return Route::Blobs(second);
    }
    if more == 2 && same(first, b"blob_sidecars") {
        return Route::BlobSidecars(second);
    }
    if more == 2 && same(first, b"execution_payload_envelopes") {
        return Route::Envelope(second);
    }
    if more == 1 && (same(first, b"execution_payload_envelopes") || same(first, b"execution_payload_bids")) {
        return Route::Payloads;
    }
    Route::Unknown
}

pub fn route<'a>(path: &'a [u8]) -> Route<'a> {
    let parts = parts(path);
    let held = &parts.held;
    if parts.count < 4 || !held[0].is_empty() || !same(held[1], b"eth") {
        return Route::Unknown;
    }
    let version = held[2];
    let group = held[3];
    let more = parts.count - 4;
    let v1 = same(version, b"v1");
    let v2 = same(version, b"v2");
    if same(group, b"node") {
        if more == 1 {
            return Route::Node { version, what: held[4] };
        }
        if v1 && more == 2 && same(held[4], b"peers") {
            return Route::Peer(held[5]);
        }
        return Route::Unknown;
    }
    if same(group, b"events") {
        return if v1 && more == 0 { Route::Events } else { Route::Unknown };
    }
    if same(group, b"config") {
        return if v1 && more == 1 { Route::Config(held[4]) } else { Route::Unknown };
    }
    if same(group, b"validator") {
        return Route::Validator;
    }
    if same(group, b"debug") {
        if v1 && more == 3 && same(held[4], b"beacon") && same(held[5], b"data_column_sidecars") {
            return Route::ColumnSidecars(held[6]);
        }
        if v2 && more == 2 && same(held[4], b"beacon") && same(held[5], b"heads") {
            return Route::Heads;
        }
        if v2 && more == 3 && same(held[4], b"beacon") && same(held[5], b"states") {
            return Route::DebugState(held[6]);
        }
        if (v1 || v2) && more == 1 && same(held[4], b"fork_choice") {
            return Route::ForkChoice;
        }
        return Route::Unknown;
    }
    if same(group, b"beacon") {
        return beacon(v1, v2, version, more, held);
    }
    Route::Unknown
}
