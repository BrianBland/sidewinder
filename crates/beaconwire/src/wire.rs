use snappy::frame;
use snappy::frame::Decoder;

pub const STATUS_V2: &[u8] = b"/eth2/beacon_chain/req/status/2/ssz_snappy";
pub const STATUS_V1: &[u8] = b"/eth2/beacon_chain/req/status/1/ssz_snappy";
pub const GOODBYE: &[u8] = b"/eth2/beacon_chain/req/goodbye/1/ssz_snappy";
pub const PING: &[u8] = b"/eth2/beacon_chain/req/ping/1/ssz_snappy";
pub const METADATA_V3: &[u8] = b"/eth2/beacon_chain/req/metadata/3/ssz_snappy";
pub const METADATA_V2: &[u8] = b"/eth2/beacon_chain/req/metadata/2/ssz_snappy";
pub const METADATA_V1: &[u8] = b"/eth2/beacon_chain/req/metadata/1/ssz_snappy";
pub const BOOTSTRAP: &[u8] = b"/eth2/beacon_chain/req/light_client_bootstrap/1/ssz_snappy";
pub const UPDATES_BY_RANGE: &[u8] = b"/eth2/beacon_chain/req/light_client_updates_by_range/1/ssz_snappy";
pub const FINALITY_UPDATE: &[u8] = b"/eth2/beacon_chain/req/light_client_finality_update/1/ssz_snappy";
pub const OPTIMISTIC_UPDATE: &[u8] = b"/eth2/beacon_chain/req/light_client_optimistic_update/1/ssz_snappy";
pub const COLUMNS_BY_ROOT: &[u8] = b"/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy";
pub const COLUMNS_BY_RANGE: &[u8] = b"/eth2/beacon_chain/req/data_column_sidecars_by_range/1/ssz_snappy";
pub const BLOCKS_BY_ROOT: &[u8] = b"/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy";
pub const BLOCKS_BY_RANGE: &[u8] = b"/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy";
pub const ENVELOPES_BY_RANGE: &[u8] = b"/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy";
pub const ENVELOPES_BY_ROOT: &[u8] = b"/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy";

pub static SERVED: [&[u8]; 11] = [
    STATUS_V2,
    STATUS_V1,
    GOODBYE,
    PING,
    METADATA_V3,
    METADATA_V2,
    METADATA_V1,
    BLOCKS_BY_ROOT,
    BLOCKS_BY_RANGE,
    COLUMNS_BY_ROOT,
    COLUMNS_BY_RANGE,
];
pub const SERVED_STATUS_V2: usize = 0;
pub const SERVED_STATUS_V1: usize = 1;
pub const SERVED_GOODBYE: usize = 2;
pub const SERVED_PING: usize = 3;
pub const SERVED_METADATA_V3: usize = 4;
pub const SERVED_METADATA_V2: usize = 5;
pub const SERVED_METADATA_V1: usize = 6;

pub const SUCCESS: u8 = 0;
pub const INVALID_REQUEST: u8 = 1;
pub const SERVER_ERROR: u8 = 2;
pub const UNAVAILABLE: u8 = 3;
const MAX_ERROR_BYTES: usize = 256;
pub const MAX_PAYLOAD_BYTES: usize = 10 * 1_048_576;
pub const MAX_REQUEST_BLOCKS: usize = 128;
pub const MAX_REQUEST_PAYLOADS: usize = 128;
pub const COLUMN_COUNT: usize = 128;
pub const STATUS_BYTES: usize = 92;
pub const METADATA_BYTES: usize = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireFault {
    Length,
    TooLarge,
    Frame,
    Padding,
    Budget,
}

fn put_length(out: &mut Vec<u8>, value: usize) {
    let mut rest = value;
    while rest >= 0x80 {
        out.push(rest as u8 & 0x7f | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

fn length_at(bytes: &[u8], from: usize) -> Result<Option<(usize, usize)>, WireFault> {
    let mut value: usize = 0;
    let mut index: usize = 0;
    while index < 5 {
        if from + index >= bytes.len() {
            return Ok(None);
        }
        let byte = bytes[from + index];
        value |= (byte as usize & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return if index > 0 && byte == 0 { Err(WireFault::Length) } else { Ok(Some((value, from + index + 1))) };
        }
        index += 1;
    }
    Err(WireFault::Length)
}

pub fn request(plain: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(plain.len() + 32);
    if !plain.is_empty() {
        put_length(&mut out, plain.len());
        frame::encode(plain, &mut out);
    }
    out
}

pub fn read_request(bytes: &[u8], most: usize) -> Result<Vec<u8>, WireFault> {
    let (length, at) = match length_at(bytes, 0)? {
        Some(found) => found,
        None => return Err(WireFault::Length),
    };
    if length > most || length == 0 {
        return Err(WireFault::TooLarge);
    }
    let mut decoder = Decoder::new(length);
    let used = match decoder.feed(&bytes[at..]) {
        Ok(used) => used,
        Err(_) => return Err(WireFault::Frame),
    };
    if !decoder.is_done() {
        return Err(WireFault::Frame);
    }
    if at + used != bytes.len() { Err(WireFault::Padding) } else { Ok(core::mem::take(&mut decoder.plain)) }
}

pub fn answer(code: u8, plain: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(plain.len() + 32);
    out.push(code);
    put_length(&mut out, plain.len());
    frame::encode(plain, &mut out);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub code: u8,
    pub digest: [u8; 4],
    pub plain: Vec<u8>,
}

pub struct Reading {
    context: bool,
    most: usize,
    held: Vec<u8>,
    code: u8,
    digest: [u8; 4],
    allowance: usize,
    room: usize,
    decoder: Option<Decoder>,
}

impl Reading {
    pub fn new(context: bool, most: usize) -> Reading {
        Reading { context: context, most: most, held: Vec::new(), code: SUCCESS, digest: [0; 4], allowance: 0, room: usize::MAX, decoder: None }
    }

    pub fn within(context: bool, most: usize, room: usize) -> Reading {
        let mut reading = Reading::new(context, most);
        reading.room = room;
        reading
    }

    pub fn room(&self) -> usize {
        self.room
    }

    pub fn is_clean(&self) -> bool {
        self.held.is_empty() && self.decoder.is_none()
    }

    fn open(&mut self) -> Result<bool, WireFault> {
        if self.held.is_empty() {
            return Ok(false);
        }
        let code = self.held[0];
        let framed = self.context && code == SUCCESS;
        let start: usize = if framed { 5 } else { 1 };
        if self.held.len() < start {
            return Ok(false);
        }
        let (length, at) = match length_at(self.held.as_slice(), start)? {
            Some(found) => found,
            None => return Ok(false),
        };
        if length > if code == SUCCESS { self.most } else { MAX_ERROR_BYTES } {
            return Err(WireFault::TooLarge);
        }
        if code == SUCCESS {
            if length > self.room {
                return Err(WireFault::Budget);
            }
            self.room -= length;
        }
        self.code = code;
        self.digest = if framed { [self.held[1], self.held[2], self.held[3], self.held[4]] } else { [0; 4] };
        self.decoder = Some(Decoder::new(length));
        self.allowance = snappy::max_compressed_len(length) + 1024;
        clnet::connection::drop_front(&mut self.held, at);
        Ok(true)
    }

    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<Chunk>) -> Result<(), WireFault> {
        self.held.extend_from_slice(bytes);
        loop {
            if self.decoder.is_none() && !self.open()? {
                return Ok(());
            }
            let mut finished = false;
            let mut used: usize = 0;
            if let Some(decoder) = &mut self.decoder {
                used = match decoder.feed(self.held.as_slice()) {
                    Ok(used) => used,
                    Err(_) => return Err(WireFault::Frame),
                };
                finished = decoder.is_done();
            }
            if used > self.allowance {
                return Err(WireFault::Padding);
            }
            self.allowance -= used;
            clnet::connection::drop_front(&mut self.held, used);
            if !finished {
                return if self.held.len() > frame::MAX_CHUNK_BYTES * 2 { Err(WireFault::Frame) } else { Ok(()) };
            }
            if let Some(mut decoder) = self.decoder.take() {
                out.push(Chunk { code: self.code, digest: self.digest, plain: core::mem::take(&mut decoder.plain) });
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub digest: [u8; 4],
    pub finalized_root: [u8; 32],
    pub finalized_epoch: u64,
    pub head_root: [u8; 32],
    pub head_slot: u64,
    pub earliest_slot: u64,
}

fn number(bytes: &[u8], at: usize) -> u64 {
    beacon::light::number(&bytes[at..at + 8])
}

impl Status {
    pub fn encode(&self, second: bool) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(92);
        out.extend_from_slice(self.digest.as_slice());
        out.extend_from_slice(self.finalized_root.as_slice());
        out.extend_from_slice(self.finalized_epoch.to_le_bytes().as_slice());
        out.extend_from_slice(self.head_root.as_slice());
        out.extend_from_slice(self.head_slot.to_le_bytes().as_slice());
        if second {
            out.extend_from_slice(self.earliest_slot.to_le_bytes().as_slice());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Status> {
        if bytes.len() != 84 && bytes.len() != 92 {
            return None;
        }
        Some(Status {
            digest: [bytes[0], bytes[1], bytes[2], bytes[3]],
            finalized_root: beacon::hash::array32(&bytes[4..36]),
            finalized_epoch: number(bytes, 36),
            head_root: beacon::hash::array32(&bytes[44..76]),
            head_slot: number(bytes, 76),
            earliest_slot: if bytes.len() == 92 { number(bytes, 84) } else { 0 },
        })
    }
}

pub fn metadata(version: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(25);
    out.extend_from_slice(1u64.to_le_bytes().as_slice());
    out.extend_from_slice([0u8; 8].as_slice());
    if version >= 2 {
        out.push(0);
    }
    if version >= 3 {
        out.extend_from_slice(0u64.to_le_bytes().as_slice());
    }
    out
}

pub fn custody_in(metadata: &[u8]) -> Option<u64> {
    if metadata.len() == 25 { Some(number(metadata, 17)) } else { None }
}

pub fn columns_request(root: &[u8; 32], columns: &[usize]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(40 + 8 * columns.len());
    out.extend_from_slice(4u32.to_le_bytes().as_slice());
    out.extend_from_slice(root.as_slice());
    out.extend_from_slice(36u32.to_le_bytes().as_slice());
    let mut index: usize = 0;
    while index < columns.len() {
        out.extend_from_slice((columns[index] as u64).to_le_bytes().as_slice());
        index += 1;
    }
    out
}

pub fn topic(digest: [u8; 4], name: &[u8]) -> Vec<u8> {
    let digits = b"0123456789abcdef";
    let mut out: Vec<u8> = Vec::with_capacity(64);
    out.extend_from_slice(b"/eth2/");
    let mut index: usize = 0;
    while index < 4 {
        out.push(digits[(digest[index] >> 4) as usize]);
        out.push(digits[(digest[index] & 15) as usize]);
        index += 1;
    }
    out.push(b'/');
    out.extend_from_slice(name);
    out.extend_from_slice(b"/ssz_snappy");
    out
}

pub fn stored(digest: [u8; 4], plain: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(plain.len() / 2 + 64);
    out.extend_from_slice(digest.as_slice());
    put_length(&mut out, plain.len());
    frame::encode(plain, &mut out);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub seq: u64,
    pub attnets: u64,
    pub syncnets: u8,
    pub custody: u64,
}

impl Metadata {
    pub fn encode(&self, version: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(METADATA_BYTES);
        out.extend_from_slice(self.seq.to_le_bytes().as_slice());
        out.extend_from_slice(self.attnets.to_le_bytes().as_slice());
        if version >= 2 {
            out.push(self.syncnets);
        }
        if version >= 3 {
            out.extend_from_slice(self.custody.to_le_bytes().as_slice());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Metadata> {
        if bytes.len() != 16 && bytes.len() != 17 && bytes.len() != METADATA_BYTES {
            return None;
        }
        Some(Metadata {
            seq: number(bytes, 0),
            attnets: number(bytes, 8),
            syncnets: if bytes.len() >= 17 { bytes[16] } else { 0 },
            custody: if bytes.len() == METADATA_BYTES { number(bytes, 17) } else { 0 },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    BlocksByRange { start: u64, count: u64 },
    BlocksByRoot { roots: Vec<[u8; 32]> },
    ColumnsByRange { start: u64, count: u64, columns: Vec<u64> },
    ColumnsByRoot { wanted: Vec<([u8; 32], Vec<u64>)> },
    EnvelopesByRange { start: u64, count: u64 },
    EnvelopesByRoot { roots: Vec<[u8; 32]> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskedKind {
    BlocksByRange,
    BlocksByRoot,
    ColumnsByRange,
    ColumnsByRoot,
    EnvelopesByRange,
    EnvelopesByRoot,
}

fn offset(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize
}

fn roots_of(bytes: &[u8], most: usize) -> Option<Vec<[u8; 32]>> {
    if bytes.len() % 32 != 0 || bytes.len() / 32 > most {
        return None;
    }
    let mut roots: Vec<[u8; 32]> = Vec::with_capacity(bytes.len() / 32);
    let mut at: usize = 0;
    while at < bytes.len() {
        roots.push(beacon::hash::array32(&bytes[at..at + 32]));
        at += 32;
    }
    Some(roots)
}

fn columns_of(bytes: &[u8]) -> Option<Vec<u64>> {
    if bytes.len() % 8 != 0 || bytes.len() / 8 > COLUMN_COUNT {
        return None;
    }
    let mut columns: Vec<u64> = Vec::with_capacity(bytes.len() / 8);
    let mut seen: u128 = 0;
    let mut at: usize = 0;
    while at < bytes.len() {
        let column = number(bytes, at);
        if column >= COLUMN_COUNT as u64 || seen >> column & 1 == 1 {
            return None;
        }
        seen |= 1u128 << column;
        columns.push(column);
        at += 8;
    }
    Some(columns)
}

fn put_roots(out: &mut Vec<u8>, roots: &[[u8; 32]]) {
    let mut index: usize = 0;
    while index < roots.len() {
        out.extend_from_slice(roots[index].as_slice());
        index += 1;
    }
}

fn put_columns(out: &mut Vec<u8>, columns: &[u64]) {
    let mut index: usize = 0;
    while index < columns.len() {
        out.extend_from_slice(columns[index].to_le_bytes().as_slice());
        index += 1;
    }
}

impl AskedKind {
    pub fn protocol(self) -> &'static [u8] {
        match self {
            AskedKind::BlocksByRange => BLOCKS_BY_RANGE,
            AskedKind::BlocksByRoot => BLOCKS_BY_ROOT,
            AskedKind::ColumnsByRange => COLUMNS_BY_RANGE,
            AskedKind::ColumnsByRoot => COLUMNS_BY_ROOT,
            AskedKind::EnvelopesByRange => ENVELOPES_BY_RANGE,
            AskedKind::EnvelopesByRoot => ENVELOPES_BY_ROOT,
        }
    }

    pub fn most_request_bytes(self) -> usize {
        match self {
            AskedKind::BlocksByRange => 24,
            AskedKind::BlocksByRoot => 32 * MAX_REQUEST_BLOCKS,
            AskedKind::ColumnsByRange => 20 + 8 * COLUMN_COUNT,
            AskedKind::ColumnsByRoot => MAX_REQUEST_BLOCKS * (40 + 8 * COLUMN_COUNT),
            AskedKind::EnvelopesByRange => 16,
            AskedKind::EnvelopesByRoot => 32 * MAX_REQUEST_PAYLOADS,
        }
    }
}

impl Asked {
    pub fn kind(&self) -> AskedKind {
        match self {
            Asked::BlocksByRange { .. } => AskedKind::BlocksByRange,
            Asked::BlocksByRoot { .. } => AskedKind::BlocksByRoot,
            Asked::ColumnsByRange { .. } => AskedKind::ColumnsByRange,
            Asked::ColumnsByRoot { .. } => AskedKind::ColumnsByRoot,
            Asked::EnvelopesByRange { .. } => AskedKind::EnvelopesByRange,
            Asked::EnvelopesByRoot { .. } => AskedKind::EnvelopesByRoot,
        }
    }

    pub fn most_chunks(&self) -> u64 {
        match self {
            Asked::BlocksByRange { count, .. } | Asked::EnvelopesByRange { count, .. } => *count,
            Asked::BlocksByRoot { roots } | Asked::EnvelopesByRoot { roots } => roots.len() as u64,
            Asked::ColumnsByRange { count, columns, .. } => count.saturating_mul(columns.len() as u64),
            Asked::ColumnsByRoot { wanted } => {
                let mut total: u64 = 0;
                let mut index: usize = 0;
                while index < wanted.len() {
                    total += wanted[index].1.len() as u64;
                    index += 1;
                }
                total
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        match self {
            Asked::BlocksByRange { start, count } => {
                out.extend_from_slice(start.to_le_bytes().as_slice());
                out.extend_from_slice(count.to_le_bytes().as_slice());
                out.extend_from_slice(1u64.to_le_bytes().as_slice());
            }
            Asked::BlocksByRoot { roots } | Asked::EnvelopesByRoot { roots } => put_roots(&mut out, roots.as_slice()),
            Asked::ColumnsByRange { start, count, columns } => {
                out.extend_from_slice(start.to_le_bytes().as_slice());
                out.extend_from_slice(count.to_le_bytes().as_slice());
                out.extend_from_slice(20u32.to_le_bytes().as_slice());
                put_columns(&mut out, columns.as_slice());
            }
            Asked::ColumnsByRoot { wanted } => {
                let mut at = 4 * wanted.len();
                let mut index: usize = 0;
                while index < wanted.len() {
                    out.extend_from_slice((at as u32).to_le_bytes().as_slice());
                    at += 36 + 8 * wanted[index].1.len();
                    index += 1;
                }
                index = 0;
                while index < wanted.len() {
                    out.extend_from_slice(wanted[index].0.as_slice());
                    out.extend_from_slice(36u32.to_le_bytes().as_slice());
                    put_columns(&mut out, wanted[index].1.as_slice());
                    index += 1;
                }
            }
            Asked::EnvelopesByRange { start, count } => {
                out.extend_from_slice(start.to_le_bytes().as_slice());
                out.extend_from_slice(count.to_le_bytes().as_slice());
            }
        }
        out
    }

    pub fn decode(kind: AskedKind, bytes: &[u8]) -> Option<Asked> {
        if bytes.len() > kind.most_request_bytes() {
            return None;
        }
        match kind {
            AskedKind::BlocksByRange => {
                if bytes.len() != 24 {
                    return None;
                }
                Some(Asked::BlocksByRange { start: number(bytes, 0), count: number(bytes, 8) })
            }
            AskedKind::BlocksByRoot => Some(Asked::BlocksByRoot { roots: roots_of(bytes, MAX_REQUEST_BLOCKS)? }),
            AskedKind::EnvelopesByRoot => Some(Asked::EnvelopesByRoot { roots: roots_of(bytes, MAX_REQUEST_PAYLOADS)? }),
            AskedKind::EnvelopesByRange => {
                if bytes.len() != 16 {
                    return None;
                }
                Some(Asked::EnvelopesByRange { start: number(bytes, 0), count: number(bytes, 8) })
            }
            AskedKind::ColumnsByRange => {
                if bytes.len() < 20 || offset(bytes, 16) != 20 {
                    return None;
                }
                Some(Asked::ColumnsByRange { start: number(bytes, 0), count: number(bytes, 8), columns: columns_of(&bytes[20..])? })
            }
            AskedKind::ColumnsByRoot => {
                let mut wanted: Vec<([u8; 32], Vec<u64>)> = Vec::new();
                if bytes.is_empty() {
                    return Some(Asked::ColumnsByRoot { wanted: wanted });
                }
                if bytes.len() < 4 {
                    return None;
                }
                let first = offset(bytes, 0);
                if first % 4 != 0 || first == 0 || first > bytes.len() || first / 4 > MAX_REQUEST_BLOCKS {
                    return None;
                }
                let count = first / 4;
                let mut index: usize = 0;
                while index < count {
                    let from = offset(bytes, 4 * index);
                    let to = if index + 1 < count { offset(bytes, 4 * index + 4) } else { bytes.len() };
                    if from > to || to > bytes.len() || to - from < 36 || (index == 0 && from != first) {
                        return None;
                    }
                    let one = &bytes[from..to];
                    if offset(one, 32) != 36 {
                        return None;
                    }
                    wanted.push((beacon::hash::array32(&one[0..32]), columns_of(&one[36..])?));
                    index += 1;
                }
                Some(Asked::ColumnsByRoot { wanted: wanted })
            }
        }
    }
}
