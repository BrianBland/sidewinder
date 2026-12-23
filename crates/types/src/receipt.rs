use crate::deps;

pub struct Log<'a> {
    pub address: [u8; 20],
    pub topics: &'a [[u8; 32]],
    pub data: &'a [u8],
}

pub struct Receipt<'a> {
    pub type_byte: u8,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs: &'a [Log<'a>],
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
}

pub fn bloom_add(bloom: &mut [u8; 256], member: &[u8]) {
    bloom_set(bloom, &deps::keccak256(member));
}

pub fn bloom_bits(member: &[u8]) -> [u16; 3] {
    bits_of(&deps::keccak256(member))
}

pub fn bloom_has(bloom: &[u8; 256], bits: &[u16; 3]) -> bool {
    let mut index: usize = 0;
    while index < 3 {
        let bit = bits[index] as usize & 2047;
        if (bloom[255 - bit / 8] >> ((bit % 8) as u32)) & 1 == 0 {
            return false;
        }
        index += 1;
    }
    true
}

fn bits_of(digest: &[u8; 32]) -> [u16; 3] {
    let mut bits = [0u16; 3];
    let mut pair: usize = 0;
    while pair < 3 {
        bits[pair] = (((digest[pair * 2] as u16) << 8) | digest[pair * 2 + 1] as u16) & 2047;
        pair += 1;
    }
    bits
}

fn bloom_set(bloom: &mut [u8; 256], digest: &[u8; 32]) {
    let bits = bits_of(digest);
    let mut index: usize = 0;
    while index < 3 {
        let bit = bits[index] as usize & 2047;
        bloom[255 - bit / 8] |= 1u8 << ((bit % 8) as u32);
        index += 1;
    }
}

pub fn bloom_add_many(bloom: &mut [u8; 256], members: &[&[u8]]) {
    let mut digests: Vec<[u8; 32]> = vec![[0u8; 32]; members.len()];
    deps::keccak256_many(members, digests.as_mut_slice());
    let mut index: usize = 0;
    while index < digests.len() {
        bloom_set(bloom, &digests[index]);
        index += 1;
    }
}

pub fn bloom_add_log<'a>(bloom: &mut [u8; 256], log: &Log<'a>) {
    bloom_add(bloom, log.address.as_slice());
    let mut i: usize = 0;
    while i < log.topics.len() {
        bloom_add(bloom, log.topics[i].as_slice());
        i += 1;
    }
}

pub fn logs_bloom<'a>(logs: &[Log<'a>]) -> [u8; 256] {
    let mut members: Vec<&[u8]> = Vec::new();
    let mut i: usize = 0;
    while i < logs.len() {
        members.push(logs[i].address.as_slice());
        let mut topic: usize = 0;
        while topic < logs[i].topics.len() {
            members.push(logs[i].topics[topic].as_slice());
            topic += 1;
        }
        i += 1;
    }
    let mut bloom = [0u8; 256];
    bloom_add_many(&mut bloom, members.as_slice());
    bloom
}

pub fn bloom_union(into: &mut [u8; 256], other: &[u8; 256]) {
    let mut i: usize = 0;
    while i < 256 {
        into[i] |= other[i];
        i += 1;
    }
}

pub fn encode_log<'a>(log: &Log<'a>, out: &mut Vec<u8>) {
    let mut topics: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < log.topics.len() {
        deps::put_bytes(&mut topics, log.topics[i].as_slice());
        i += 1;
    }
    let mut payload: Vec<u8> = Vec::new();
    deps::put_bytes(&mut payload, log.address.as_slice());
    deps::put_list(&mut payload, topics.as_slice());
    deps::put_bytes(&mut payload, log.data);
    deps::put_list(out, payload.as_slice());
}

const NO_LOGS: usize = 256;

pub fn encode_logs_list<'a>(logs: &[Log<'a>], out: &mut Vec<u8>) {
    if logs.is_empty() {
        out.push(0xc0);
        return;
    }
    let mut items: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < logs.len() {
        encode_log(&logs[i], &mut items);
        i += 1;
    }
    deps::put_list(out, items.as_slice());
}

pub fn encode_receipt_with_encoded_logs(
    type_byte: u8,
    success: bool,
    cumulative_gas_used: u64,
    bloom: &[u8; 256],
    encoded_logs: &[u8],
    deposit_nonce: Option<u64>,
    deposit_receipt_version: Option<u64>,
    out: &mut Vec<u8>,
) {
    let logs_len = if encoded_logs.is_empty() { 1 } else { encoded_logs.len() };
    let mut payload_len = 1 + deps::u64_len(cumulative_gas_used) + 3 + NO_LOGS + logs_len;
    if let Some(version) = deposit_receipt_version {
        if let Some(nonce) = deposit_nonce {
            payload_len += deps::u64_len(nonce);
        }
        payload_len += deps::u64_len(version);
    }
    if type_byte != 0 {
        out.push(type_byte);
    }
    deps::put_list_header(out, payload_len);
    out.push(if success { 1 } else { 0x80 });
    deps::put_u64(out, cumulative_gas_used);
    out.extend_from_slice(&[0xb9, 1, 0]);
    out.extend_from_slice(bloom.as_slice());
    if encoded_logs.is_empty() {
        out.push(0xc0);
    } else {
        out.extend_from_slice(encoded_logs);
    }
    if let Some(version) = deposit_receipt_version {
        if let Some(nonce) = deposit_nonce {
            deps::put_u64(out, nonce);
        }
        deps::put_u64(out, version);
    }
}

pub fn encode_transfer_receipt(type_byte: u8, cumulative_gas_used: u64, out: &mut Vec<u8>) {
    if type_byte != 0 {
        out.push(type_byte);
    }
    deps::put_list_header(out, 1 + deps::u64_len(cumulative_gas_used) + 3 + NO_LOGS + 1);
    out.push(1);
    deps::put_u64(out, cumulative_gas_used);
    out.extend_from_slice(&[0xb9, 1, 0]);
    out.extend_from_slice(&[0u8; NO_LOGS]);
    out.push(0xc0);
}

impl<'a> Receipt<'a> {
    pub fn bloom(&self) -> [u8; 256] {
        logs_bloom(self.logs)
    }

    pub fn encode_for_root_with_bloom(&self, bloom: &[u8; 256], out: &mut Vec<u8>) {
        let mut logs: Vec<u8> = Vec::new();
        let mut i: usize = 0;
        while i < self.logs.len() {
            encode_log(&self.logs[i], &mut logs);
            i += 1;
        }
        let mut payload: Vec<u8> = Vec::new();
        let status: u64 = if self.success { 1 } else { 0 };
        deps::put_u64(&mut payload, status);
        deps::put_u64(&mut payload, self.cumulative_gas_used);
        deps::put_bytes(&mut payload, bloom.as_slice());
        deps::put_list(&mut payload, logs.as_slice());
        match self.deposit_receipt_version {
            None => {}
            Some(version) => {
                match self.deposit_nonce {
                    None => {}
                    Some(nonce) => {
                        deps::put_u64(&mut payload, nonce);
                    }
                }
                deps::put_u64(&mut payload, version);
            }
        }
        if self.type_byte != 0 {
            out.push(self.type_byte);
        }
        deps::put_list(out, payload.as_slice());
    }

    pub fn encode_for_root(&self, out: &mut Vec<u8>) {
        let bloom = self.bloom();
        self.encode_for_root_with_bloom(&bloom, out);
    }
}
