use beacon::schema::Span;

pub const DATA_BYTES: usize = 128;
pub const SIGNATURE_BYTES: usize = 96;
pub const KEY_BYTES: usize = 48;
pub const HEADER_BYTES: usize = 112;
pub const SIGNED_HEADER_BYTES: usize = 208;
pub const CELL_BYTES: usize = 2048;
pub const MAX_BIT_WORDS: usize = 32;

pub fn taken<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    match bytes.get(at..).and_then(|rest| rest.first_chunk::<N>()) {
        Some(found) => *found,
        None => [0u8; N],
    }
}

pub fn part<'a>(parts: &[&'a [u8]], index: usize) -> &'a [u8] {
    match parts.get(index) {
        Some(found) => found,
        None => &[],
    }
}

pub fn span(parts: &[Span], index: usize) -> Span {
    match parts.get(index) {
        Some(found) => *found,
        None => Span { start: 0, end: 0 },
    }
}

pub fn number(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(taken::<8>(bytes, at))
}

pub fn offset(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(taken::<4>(bytes, at)) as usize
}

pub fn root(bytes: &[u8], at: usize) -> [u8; 32] {
    taken::<32>(bytes, at)
}

pub fn signature(bytes: &[u8], at: usize) -> [u8; 96] {
    taken::<96>(bytes, at)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bits {
    pub words: [u64; MAX_BIT_WORDS],
    pub len: u32,
}

impl Bits {
    pub fn word_count(&self) -> usize {
        (self.len as usize).div_ceil(64)
    }

    pub fn get(&self, at: usize) -> bool {
        at < self.len as usize
            && match self.words.get(at / 64) {
                Some(word) => (*word >> (at % 64)) & 1 == 1,
                None => false,
            }
    }

    pub fn count(&self) -> u32 {
        let mut total: u32 = 0;
        let mut at: usize = 0;
        while at < MAX_BIT_WORDS {
            total = total.wrapping_add(self.words[at].count_ones());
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
    Some((bytes.len() - 1).saturating_mul(8).saturating_add(7usize.saturating_sub(last.leading_zeros() as usize)))
}

pub fn bits_of(bytes: &[u8], len: usize) -> Option<Bits> {
    let whole = len.div_ceil(8);
    if len > MAX_BIT_WORDS * 64 || bytes.len() < whole {
        return None;
    }
    let mut words = [0u64; MAX_BIT_WORDS];
    let mut at: usize = 0;
    while at < whole {
        words[at / 8] |= (bytes[at] as u64) << ((at % 8) * 8);
        at += 1;
    }
    if len % 64 != 0 {
        let keep = u64::MAX >> (64 - len % 64);
        words[len / 64] &= keep;
    }
    Some(Bits { words: words, len: len as u32 })
}

pub fn bitvector(bytes: &[u8], len: usize) -> Option<Bits> {
    if bytes.len() != len.div_ceil(8) {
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
    let vector = committee_slots.div_ceil(8);
    let fixed = 4 + DATA_BYTES + SIGNATURE_BYTES + vector;
    if bytes.len() <= fixed || offset(bytes, 0) != fixed {
        return None;
    }
    let committee_bits = &bytes[228..fixed];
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

#[derive(Clone, Copy)]
pub struct Part<'a> {
    pub bytes: &'a [u8],
    pub at: usize,
}

pub fn whole(bytes: &[u8], size: usize, most: usize) -> bool {
    bytes.len().is_multiple_of(size) && bytes.len() <= most.saturating_mul(size)
}

pub struct ColumnSidecar<'a> {
    pub index: u64,
    pub cells: Part<'a>,
    pub commitments: &'a [u8],
    pub proofs: Part<'a>,
    pub header: Header<'a>,
    pub branch: &'a [u8],
}

pub fn column_sidecar(bytes: &[u8], branch_depth: usize, most: usize) -> Option<ColumnSidecar> {
    let fixed = branch_depth.saturating_mul(32).saturating_add(8 + 12 + SIGNED_HEADER_BYTES);
    if bytes.len() < fixed {
        return None;
    }
    let cells = offset(bytes, 8);
    let commitments = offset(bytes, 12);
    let proofs = offset(bytes, 16);
    if cells != fixed || commitments < cells || proofs < commitments || proofs > bytes.len() {
        return None;
    }
    let (held, points, shown) = (&bytes[cells..commitments], &bytes[commitments..proofs], &bytes[proofs..]);
    if !whole(held, CELL_BYTES, most) || !whole(points, KEY_BYTES, most) || !whole(shown, KEY_BYTES, most) {
        return None;
    }
    Some(ColumnSidecar {
        index: number(bytes, 0),
        cells: Part { bytes: held, at: cells },
        commitments: points,
        proofs: Part { bytes: shown, at: proofs },
        header: signed_header(&bytes[20..228])?,
        branch: &bytes[228..fixed],
    })
}
