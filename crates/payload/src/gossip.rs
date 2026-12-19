use crate::error::Error;
use crate::payload::Payload;
use crate::payload::Version;

pub const MAX_GOSSIP_SIZE: usize = 10 * (1 << 20);
pub const SIGNATURE_BYTES: usize = 65;
pub const BASE_MAINNET_CHAIN_ID: u64 = 8453;
pub const BASE_MAINNET_UNSAFE_BLOCK_SIGNER: [u8; 20] = [
    0xaf, 0x6e, 0x19, 0xbe, 0x0f, 0x9c, 0xe7, 0xf8, 0xaf, 0xd4, 0x9a, 0x18, 0x24, 0x85, 0x10, 0x23, 0xa8, 0x24,
    0x9e, 0x8a,
];

const TOPIC_PREFIX: &[u8] = b"/optimism/";
const TOPIC_SUFFIX: &[u8] = b"/blocks";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EnvelopeSignature {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub recovery_id: u8,
}

#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    pub signature: EnvelopeSignature,
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub signed_bytes: &'a [u8],
    pub payload: Payload<'a>,
}

fn push_decimal(out: &mut Vec<u8>, value: u64) {
    let mut digits = [0u8; 20];
    let mut count: usize = 0;
    let mut rest = value;
    loop {
        digits[count] = 0x30 + (rest % 10) as u8;
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

pub fn topic(version: Version, chain_id: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(TOPIC_PREFIX);
    push_decimal(out, chain_id);
    out.push(0x2f);
    out.push(0x30 + version.topic_index());
    out.extend_from_slice(TOPIC_SUFFIX);
}

pub fn topic_version(candidate: &[u8], chain_id: u64) -> Option<Version> {
    let mut index: u8 = 0;
    while index < 4 {
        let version = match Version::from_topic_index(index) {
            Some(version) => version,
            None => return None,
        };
        let mut expected: Vec<u8> = Vec::with_capacity(32);
        topic(version, chain_id, &mut expected);
        if expected.as_slice() == candidate {
            return Some(version);
        }
        index += 1;
    }
    None
}

pub fn decompress(compressed: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let declared = match snappy::decompressed_len(compressed) {
        Ok(declared) => declared,
        Err(error) => return Err(Error::Snappy(error)),
    };
    if declared > MAX_GOSSIP_SIZE {
        return Err(Error::DecompressedTooLarge);
    }
    match snappy::decompress(compressed, MAX_GOSSIP_SIZE, out) {
        Ok(()) => Ok(()),
        Err(error) => Err(Error::Snappy(error)),
    }
}

fn normalize_recovery_id(v: u8) -> Option<u8> {
    if v <= 1 {
        return Some(v);
    }
    if v == 27 || v == 28 {
        return Some(v - 27);
    }
    if v >= 35 {
        return Some((v - 35) % 2);
    }
    None
}

pub fn signing_hash(chain_id: u64, payload_hash: &[u8; 32]) -> [u8; 32] {
    let mut message = [0u8; 96];
    let chain = chain_id.to_be_bytes();
    let mut index: usize = 0;
    while index < 8 {
        message[56 + index] = chain[index];
        index += 1;
    }
    index = 0;
    while index < 32 {
        message[64 + index] = payload_hash[index];
        index += 1;
    }
    keccak::keccak256(message.as_slice())
}

impl<'a> Envelope<'a> {
    pub fn decode(version: Version, decompressed: &'a [u8]) -> Result<Envelope<'a>, Error> {
        let payload_at = if version.has_parent_beacon_block_root() {
            SIGNATURE_BYTES + 32
        } else {
            SIGNATURE_BYTES
        };
        if decompressed.len() <= payload_at {
            return Err(Error::EnvelopeTooShort);
        }
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        let mut index: usize = 0;
        while index < 32 {
            r[index] = decompressed[index];
            s[index] = decompressed[32 + index];
            index += 1;
        }
        let recovery_id = match normalize_recovery_id(decompressed[64]) {
            Some(recovery_id) => recovery_id,
            None => return Err(Error::InvalidSignatureV),
        };
        let parent_beacon_block_root = if version.has_parent_beacon_block_root() {
            let mut root = [0u8; 32];
            index = 0;
            while index < 32 {
                root[index] = decompressed[SIGNATURE_BYTES + index];
                index += 1;
            }
            Some(root)
        } else {
            None
        };
        let payload = Payload::decode(version, &decompressed[payload_at..])?;
        Ok(Envelope {
            signature: EnvelopeSignature { r, s, recovery_id },
            parent_beacon_block_root,
            signed_bytes: &decompressed[SIGNATURE_BYTES..],
            payload,
        })
    }

    pub fn payload_hash(&self) -> [u8; 32] {
        keccak::keccak256(self.signed_bytes)
    }

    pub fn signing_hash(&self, chain_id: u64) -> [u8; 32] {
        signing_hash(chain_id, &self.payload_hash())
    }

    pub fn recover_signer(&self, chain_id: u64) -> Option<[u8; 20]> {
        let message = self.signing_hash(chain_id);
        secp256k1::recover_address(&message, &self.signature.r, &self.signature.s, self.signature.recovery_id)
    }

    pub fn check_signer(&self, chain_id: u64, expected: &[u8; 20]) -> Result<(), Error> {
        match self.recover_signer(chain_id) {
            None => Err(Error::SignatureUnrecoverable),
            Some(signer) => {
                if signer != *expected {
                    return Err(Error::WrongSigner);
                }
                Ok(())
            }
        }
    }

    pub fn check_block_hash(&self) -> Result<(), Error> {
        self.payload.check_block_hash(self.parent_beacon_block_root)
    }

    pub fn validate(&self, chain_id: u64, expected_signer: &[u8; 20], da_footprint_active: bool) -> Result<(), Error> {
        self.check_signer(chain_id, expected_signer)?;
        self.check_block_hash()?;
        self.payload.check_version_rules(da_footprint_active)
    }
}

pub fn encode_envelope(
    version: Version,
    signature: &[u8; 65],
    parent_beacon_block_root: Option<[u8; 32]>,
    payload_ssz: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    out.extend_from_slice(signature.as_slice());
    if version.has_parent_beacon_block_root() {
        match parent_beacon_block_root {
            Some(root) => out.extend_from_slice(root.as_slice()),
            None => return Err(Error::MissingParentBeaconBlockRoot),
        }
    } else if parent_beacon_block_root.is_some() {
        return Err(Error::UnexpectedParentBeaconBlockRoot);
    }
    out.extend_from_slice(payload_ssz);
    Ok(())
}

pub fn compress_envelope(envelope: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if envelope.len() > MAX_GOSSIP_SIZE {
        return Err(Error::DecompressedTooLarge);
    }
    match snappy::compress(envelope, out) {
        Ok(()) => Ok(()),
        Err(error) => Err(Error::Snappy(error)),
    }
}
