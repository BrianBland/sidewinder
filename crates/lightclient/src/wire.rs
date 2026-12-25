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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireFault {
    Length,
    TooLarge,
    Frame,
    Padding,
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
    decoder: Option<Decoder>,
}

impl Reading {
    pub fn new(context: bool, most: usize) -> Reading {
        Reading { context: context, most: most, held: Vec::new(), code: SUCCESS, digest: [0; 4], allowance: 0, decoder: None }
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
