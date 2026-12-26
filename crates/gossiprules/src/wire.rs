pub const DATA_BYTES: usize = 128;
pub const SIGNATURE_BYTES: usize = 96;
pub const KEY_BYTES: usize = 48;
pub const HEADER_BYTES: usize = 112;
pub const SIGNED_HEADER_BYTES: usize = 208;
pub const SINGLE_ATTESTATION_BYTES: usize = 240;
pub const SYNC_MESSAGE_BYTES: usize = 144;
pub const SIGNED_EXIT_BYTES: usize = 112;
pub const PROPOSER_SLASHING_BYTES: usize = 416;
pub const SIGNED_BLS_CHANGE_BYTES: usize = 172;
pub const CELL_BYTES: usize = 2048;
pub const MAX_BIT_WORDS: usize = 32;

pub fn number(bytes: &[u8], at: usize) -> u64 {
    let mut value: u64 = 0;
    let mut index: usize = 8;
    while index > 0 {
        index -= 1;
        value = (value << 8) | (bytes[at + index] as u64);
    }
    value
}

pub fn offset(bytes: &[u8], at: usize) -> usize {
    (bytes[at] as usize) | ((bytes[at + 1] as usize) << 8) | ((bytes[at + 2] as usize) << 16) | ((bytes[at + 3] as usize) << 24)
}

pub fn root(bytes: &[u8], at: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[at..at + 32]);
    out
}

pub fn signature(bytes: &[u8], at: usize) -> [u8; 96] {
    let mut out = [0u8; 96];
    out.copy_from_slice(&bytes[at..at + 96]);
    out
}

pub fn key(bytes: &[u8], at: usize) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(&bytes[at..at + 48]);
    out
}

#[derive(Clone, Copy)]
pub struct Data<'a> {
    pub bytes: &'a [u8],
    pub slot: u64,
    pub index: u64,
    pub block_root: [u8; 32],
    pub source_epoch: u64,
    pub target_epoch: u64,
    pub target_root: [u8; 32],
}

pub fn data(bytes: &[u8]) -> Option<Data> {
    if bytes.len() != DATA_BYTES {
        return None;
    }
    Some(Data {
        bytes: bytes,
        slot: number(bytes, 0),
        index: number(bytes, 8),
        block_root: root(bytes, 16),
        source_epoch: number(bytes, 48),
        target_epoch: number(bytes, 88),
        target_root: root(bytes, 96),
    })
}

pub struct SingleAttestation<'a> {
    pub committee_index: u64,
    pub attester_index: u64,
    pub data: Data<'a>,
    pub signature: &'a [u8],
}

pub fn single_attestation(bytes: &[u8]) -> Option<SingleAttestation> {
    if bytes.len() != SINGLE_ATTESTATION_BYTES {
        return None;
    }
    Some(SingleAttestation { committee_index: number(bytes, 0), attester_index: number(bytes, 8), data: data(&bytes[16..144])?, signature: &bytes[144..240] })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bits {
    pub words: [u64; MAX_BIT_WORDS],
    pub len: u32,
}

impl Bits {
    pub fn word_count(&self) -> usize {
        ((self.len as usize) + 63) / 64
    }

    pub fn get(&self, at: usize) -> bool {
        at < self.len as usize && (self.words[at / 64] >> (at % 64)) & 1 == 1
    }

    pub fn count(&self) -> u32 {
        let mut total: u32 = 0;
        let mut at: usize = 0;
        while at < MAX_BIT_WORDS {
            total += self.words[at].count_ones();
            at += 1;
        }
        total
    }
}

pub fn bitlist_len(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let last = bytes[bytes.len() - 1];
    if last == 0 {
        return None;
    }
    Some((bytes.len() - 1) * 8 + (7 - last.leading_zeros() as usize))
}

pub fn bits_of(bytes: &[u8], len: usize) -> Option<Bits> {
    if len > MAX_BIT_WORDS * 64 || bytes.len() * 8 < len {
        return None;
    }
    let mut words = [0u64; MAX_BIT_WORDS];
    let whole = (len + 7) / 8;
    let mut at: usize = 0;
    while at < whole {
        words[at / 8] |= (bytes[at] as u64) << ((at % 8) * 8);
        at += 1;
    }
    if len % 64 != 0 {
        let keep = (1u64 << (len % 64)) - 1;
        words[len / 64] &= keep;
    }
    Some(Bits { words: words, len: len as u32 })
}

pub fn bitvector(bytes: &[u8], len: usize) -> Option<Bits> {
    if bytes.len() != (len + 7) / 8 {
        return None;
    }
    if len % 8 != 0 && (bytes[bytes.len() - 1] >> (len % 8)) != 0 {
        return None;
    }
    bits_of(bytes, len)
}

pub struct Attestation<'a> {
    pub bytes: &'a [u8],
    pub bits: &'a [u8],
    pub bit_count: usize,
    pub data: Data<'a>,
    pub signature: &'a [u8],
    pub committee_bits: &'a [u8],
}

pub fn attestation(bytes: &[u8], committee_slots: usize, bit_limit: usize) -> Option<Attestation> {
    let vector = (committee_slots + 7) / 8;
    let fixed = 4 + DATA_BYTES + SIGNATURE_BYTES + vector;
    if bytes.len() <= fixed || offset(bytes, 0) != fixed {
        return None;
    }
    let committee_bits = &bytes[228..fixed];
    if committee_slots % 8 != 0 && (committee_bits[vector - 1] >> (committee_slots % 8)) != 0 {
        return None;
    }
    let bits = &bytes[fixed..];
    let bit_count = bitlist_len(bits)?;
    if bit_count > bit_limit {
        return None;
    }
    Some(Attestation { bytes: bytes, bits: bits, bit_count: bit_count, data: data(&bytes[4..132])?, signature: &bytes[132..228], committee_bits: committee_bits })
}

pub struct SignedAggregate<'a> {
    pub message: &'a [u8],
    pub signature: &'a [u8],
    pub aggregator_index: u64,
    pub selection_proof: &'a [u8],
    pub aggregate: Attestation<'a>,
}

pub fn signed_aggregate(bytes: &[u8], committee_slots: usize, bit_limit: usize) -> Option<SignedAggregate> {
    if bytes.len() < 100 + 108 || offset(bytes, 0) != 100 {
        return None;
    }
    let message = &bytes[100..];
    if offset(message, 8) != 108 {
        return None;
    }
    Some(SignedAggregate {
        message: message,
        signature: &bytes[4..100],
        aggregator_index: number(message, 0),
        selection_proof: &message[12..108],
        aggregate: attestation(&message[108..], committee_slots, bit_limit)?,
    })
}

pub struct SyncMessage<'a> {
    pub slot: u64,
    pub block_root: [u8; 32],
    pub validator_index: u64,
    pub signature: &'a [u8],
}

pub fn sync_message(bytes: &[u8]) -> Option<SyncMessage> {
    if bytes.len() != SYNC_MESSAGE_BYTES {
        return None;
    }
    Some(SyncMessage { slot: number(bytes, 0), block_root: root(bytes, 8), validator_index: number(bytes, 40), signature: &bytes[48..144] })
}

pub struct SignedContribution<'a> {
    pub message: &'a [u8],
    pub signature: &'a [u8],
    pub aggregator_index: u64,
    pub selection_proof: &'a [u8],
    pub contribution: &'a [u8],
    pub slot: u64,
    pub block_root: [u8; 32],
    pub subcommittee_index: u64,
    pub bits: &'a [u8],
    pub contribution_signature: &'a [u8],
}

pub fn signed_contribution(bytes: &[u8], subcommittee_size: usize) -> Option<SignedContribution> {
    let vector = (subcommittee_size + 7) / 8;
    let contribution = 48 + vector + SIGNATURE_BYTES;
    let message = 8 + contribution + SIGNATURE_BYTES;
    if bytes.len() != message + SIGNATURE_BYTES {
        return None;
    }
    let bits = &bytes[56..56 + vector];
    if subcommittee_size % 8 != 0 && (bits[vector - 1] >> (subcommittee_size % 8)) != 0 {
        return None;
    }
    Some(SignedContribution {
        message: &bytes[0..message],
        signature: &bytes[message..],
        aggregator_index: number(bytes, 0),
        selection_proof: &bytes[8 + contribution..message],
        contribution: &bytes[8..8 + contribution],
        slot: number(bytes, 8),
        block_root: root(bytes, 16),
        subcommittee_index: number(bytes, 48),
        bits: bits,
        contribution_signature: &bytes[56 + vector..8 + contribution],
    })
}

pub struct SignedExit<'a> {
    pub epoch: u64,
    pub validator_index: u64,
    pub signature: &'a [u8],
}

pub fn signed_exit(bytes: &[u8]) -> Option<SignedExit> {
    if bytes.len() != SIGNED_EXIT_BYTES {
        return None;
    }
    Some(SignedExit { epoch: number(bytes, 0), validator_index: number(bytes, 8), signature: &bytes[16..112] })
}

#[derive(Clone, Copy)]
pub struct Header<'a> {
    pub bytes: &'a [u8],
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: [u8; 32],
    pub body_root: [u8; 32],
    pub signature: &'a [u8],
}

pub fn signed_header(bytes: &[u8]) -> Option<Header> {
    if bytes.len() != SIGNED_HEADER_BYTES {
        return None;
    }
    Some(Header {
        bytes: &bytes[0..HEADER_BYTES],
        slot: number(bytes, 0),
        proposer_index: number(bytes, 8),
        parent_root: root(bytes, 16),
        body_root: root(bytes, 80),
        signature: &bytes[112..208],
    })
}

pub struct ProposerSlashing<'a> {
    pub first: Header<'a>,
    pub second: Header<'a>,
}

pub fn proposer_slashing(bytes: &[u8]) -> Option<ProposerSlashing> {
    if bytes.len() != PROPOSER_SLASHING_BYTES {
        return None;
    }
    Some(ProposerSlashing { first: signed_header(&bytes[0..208])?, second: signed_header(&bytes[208..416])? })
}

pub struct Indexed<'a> {
    pub indices: &'a [u8],
    pub data: Data<'a>,
    pub signature: &'a [u8],
}

impl<'a> Indexed<'a> {
    pub fn count(&self) -> usize {
        self.indices.len() / 8
    }

    pub fn index(&self, at: usize) -> u64 {
        number(self.indices, at * 8)
    }
}

pub fn indexed(bytes: &[u8], limit: usize) -> Option<Indexed> {
    let fixed = 4 + DATA_BYTES + SIGNATURE_BYTES;
    if bytes.len() < fixed || offset(bytes, 0) != fixed {
        return None;
    }
    let indices = &bytes[fixed..];
    if indices.len() % 8 != 0 || indices.len() / 8 > limit {
        return None;
    }
    Some(Indexed { indices: indices, data: data(&bytes[4..132])?, signature: &bytes[132..228] })
}

pub struct AttesterSlashing<'a> {
    pub first: Indexed<'a>,
    pub second: Indexed<'a>,
}

pub fn attester_slashing(bytes: &[u8], limit: usize) -> Option<AttesterSlashing> {
    if bytes.len() < 8 || offset(bytes, 0) != 8 {
        return None;
    }
    let second = offset(bytes, 4);
    if second < 8 || second > bytes.len() {
        return None;
    }
    Some(AttesterSlashing { first: indexed(&bytes[8..second], limit)?, second: indexed(&bytes[second..], limit)? })
}

pub struct SignedBlsChange<'a> {
    pub message: &'a [u8],
    pub validator_index: u64,
    pub from_key: &'a [u8],
    pub signature: &'a [u8],
}

pub fn signed_bls_change(bytes: &[u8]) -> Option<SignedBlsChange> {
    if bytes.len() != SIGNED_BLS_CHANGE_BYTES {
        return None;
    }
    Some(SignedBlsChange { message: &bytes[0..76], validator_index: number(bytes, 0), from_key: &bytes[8..56], signature: &bytes[76..172] })
}

pub struct ColumnSidecar<'a> {
    pub index: u64,
    pub cells: &'a [u8],
    pub cells_at: usize,
    pub commitments: &'a [u8],
    pub proofs: &'a [u8],
    pub proofs_at: usize,
    pub header: Header<'a>,
    pub branch: &'a [u8],
}

pub fn column_sidecar(bytes: &[u8], branch_depth: usize, most: usize) -> Option<ColumnSidecar> {
    let fixed = 8 + 12 + SIGNED_HEADER_BYTES + 32 * branch_depth;
    if bytes.len() < fixed {
        return None;
    }
    let cells = offset(bytes, 8);
    let commitments = offset(bytes, 12);
    let proofs = offset(bytes, 16);
    if cells != fixed || commitments < cells || proofs < commitments || proofs > bytes.len() {
        return None;
    }
    if (commitments - cells) % CELL_BYTES != 0 || (proofs - commitments) % KEY_BYTES != 0 || (bytes.len() - proofs) % KEY_BYTES != 0 {
        return None;
    }
    if (commitments - cells) / CELL_BYTES > most || (proofs - commitments) / KEY_BYTES > most || (bytes.len() - proofs) / KEY_BYTES > most {
        return None;
    }
    Some(ColumnSidecar {
        index: number(bytes, 0),
        cells: &bytes[cells..commitments],
        cells_at: cells,
        commitments: &bytes[commitments..proofs],
        proofs: &bytes[proofs..],
        proofs_at: proofs,
        header: signed_header(&bytes[20..228])?,
        branch: &bytes[228..fixed],
    })
}
