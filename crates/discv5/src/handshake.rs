use crate::keys;
use crate::util::array16;
use sha256::Sha256;

const KEY_AGREEMENT_LABEL: &[u8] = b"discovery v5 key agreement";
const IDENTITY_PROOF_LABEL: &[u8] = b"discovery v5 identity proof";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionKeys {
    pub initiator_key: [u8; 16],
    pub recipient_key: [u8; 16],
}

pub struct Initiation {
    pub keys: SessionKeys,
    pub signature: [u8; 64],
    pub ephemeral_pubkey: [u8; 33],
}

pub fn derive_keys(
    shared_secret: &[u8; 33],
    challenge_data: &[u8],
    initiator_id: &[u8; 32],
    recipient_id: &[u8; 32],
) -> SessionKeys {
    let mut info: Vec<u8> = Vec::with_capacity(KEY_AGREEMENT_LABEL.len() + 64);
    info.extend_from_slice(KEY_AGREEMENT_LABEL);
    info.extend_from_slice(initiator_id.as_slice());
    info.extend_from_slice(recipient_id.as_slice());
    let mut key_data = [0u8; 32];
    let filled = hmac::hkdf(challenge_data, shared_secret.as_slice(), info.as_slice(), key_data.as_mut_slice());
    assert!(filled);
    SessionKeys {
        initiator_key: array16(&key_data.as_slice()[0..16]),
        recipient_key: array16(&key_data.as_slice()[16..32]),
    }
}

pub fn id_signature_digest(challenge_data: &[u8], ephemeral_pubkey: &[u8; 33], recipient_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(IDENTITY_PROOF_LABEL);
    hasher.update(challenge_data);
    hasher.update(ephemeral_pubkey.as_slice());
    hasher.update(recipient_id.as_slice());
    hasher.finalize()
}

pub fn sign_id(
    static_secret: &[u8; 32],
    challenge_data: &[u8],
    ephemeral_pubkey: &[u8; 33],
    recipient_id: &[u8; 32],
) -> Option<[u8; 64]> {
    let digest = id_signature_digest(challenge_data, ephemeral_pubkey, recipient_id);
    match secp256k1::sign_recoverable(static_secret, &digest) {
        Some((signature, _)) => Some(signature),
        None => None,
    }
}

pub fn verify_id(
    static_pubkey: &[u8; 64],
    signature: &[u8; 64],
    challenge_data: &[u8],
    ephemeral_pubkey: &[u8; 33],
    recipient_id: &[u8; 32],
) -> bool {
    let mut s_half = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        s_half[index] = signature[32 + index];
        index += 1;
    }
    if !secp256k1::is_low_s(&s_half) {
        return false;
    }
    let digest = id_signature_digest(challenge_data, ephemeral_pubkey, recipient_id);
    secp256k1::verify(&digest, signature, static_pubkey)
}

pub fn initiate(
    local_secret: &[u8; 32],
    local_id: &[u8; 32],
    remote_pubkey: &[u8; 64],
    remote_id: &[u8; 32],
    challenge_data: &[u8],
    ephemeral_secret: &[u8; 32],
) -> Option<Initiation> {
    let ephemeral_public = match secp256k1::public_key(ephemeral_secret) {
        Some(point) => point,
        None => return None,
    };
    let ephemeral_pubkey = match keys::compress(&ephemeral_public) {
        Some(bytes) => bytes,
        None => return None,
    };
    let shared = match keys::ecdh_compressed(ephemeral_secret, remote_pubkey) {
        Some(point) => point,
        None => return None,
    };
    let signature = match sign_id(local_secret, challenge_data, &ephemeral_pubkey, remote_id) {
        Some(bytes) => bytes,
        None => return None,
    };
    Some(Initiation {
        keys: derive_keys(&shared, challenge_data, local_id, remote_id),
        signature: signature,
        ephemeral_pubkey: ephemeral_pubkey,
    })
}

pub fn accept(
    local_secret: &[u8; 32],
    local_id: &[u8; 32],
    remote_pubkey: &[u8; 64],
    remote_id: &[u8; 32],
    challenge_data: &[u8],
    signature: &[u8; 64],
    ephemeral_pubkey: &[u8; 33],
) -> Option<SessionKeys> {
    if !verify_id(remote_pubkey, signature, challenge_data, ephemeral_pubkey, local_id) {
        return None;
    }
    let ephemeral_public = match keys::decompress(ephemeral_pubkey) {
        Some(point) => point,
        None => return None,
    };
    let shared = match keys::ecdh_compressed(local_secret, &ephemeral_public) {
        Some(point) => point,
        None => return None,
    };
    Some(derive_keys(&shared, challenge_data, remote_id, local_id))
}
