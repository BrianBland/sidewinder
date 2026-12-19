use crate::Error;
use aes::Aes128Ctr;
use hmac::HmacSha256;

pub const PUBLIC_KEY_BYTES: usize = 65;
pub const IV_BYTES: usize = 16;
pub const TAG_BYTES: usize = 32;
pub const OVERHEAD_BYTES: usize = PUBLIC_KEY_BYTES + IV_BYTES + TAG_BYTES;

struct Keys {
    encryption: [u8; 16],
    authentication: [u8; 32],
}

fn derive_keys(shared: &[u8; 32]) -> Keys {
    let mut input = [0u8; 36];
    input[3] = 1;
    let mut index: usize = 0;
    while index < 32 {
        input[4 + index] = shared[index];
        index += 1;
    }
    let block = sha256::sha256(&input);
    let mut encryption = [0u8; 16];
    encryption.copy_from_slice(&block[0..16]);
    Keys { encryption: encryption, authentication: sha256::sha256(&block[16..32]) }
}

fn tag(keys: &Keys, iv_and_ciphertext: &[u8], shared_mac_data: &[u8]) -> [u8; 32] {
    let mut running = HmacSha256::new(&keys.authentication);
    running.update(iv_and_ciphertext);
    running.update(shared_mac_data);
    running.finalize()
}

pub fn encrypt(
    remote_key: &[u8; 64],
    ephemeral_secret: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
    shared_mac_data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let ephemeral_key = match secp256k1::public_key(ephemeral_secret) {
        Some(key) => key,
        None => return Err(Error::InvalidSecret),
    };
    let shared = match secp256k1::ecdh(ephemeral_secret, remote_key) {
        Some(shared) => shared,
        None => return Err(Error::InvalidKey),
    };
    let keys = derive_keys(&shared);
    out.push(4);
    out.extend_from_slice(&ephemeral_key);
    let iv_start = out.len();
    out.extend_from_slice(iv);
    let body_start = out.len();
    out.extend_from_slice(plaintext);
    let mut cipher = Aes128Ctr::new(&keys.encryption, iv);
    cipher.apply_keystream(&mut out.as_mut_slice()[body_start..]);
    let authentication = tag(&keys, &out.as_slice()[iv_start..], shared_mac_data);
    out.extend_from_slice(&authentication);
    Ok(())
}

pub fn decrypt(secret: &[u8; 32], message: &[u8], shared_mac_data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if message.len() < OVERHEAD_BYTES || message[0] != 4 {
        return Err(Error::MalformedCiphertext);
    }
    let mut remote_key = [0u8; 64];
    remote_key.copy_from_slice(&message[1..PUBLIC_KEY_BYTES]);
    let shared = match secp256k1::ecdh(secret, &remote_key) {
        Some(shared) => shared,
        None => return Err(Error::InvalidKey),
    };
    let keys = derive_keys(&shared);
    let tag_start = message.len() - TAG_BYTES;
    let expected = tag(&keys, &message[PUBLIC_KEY_BYTES..tag_start], shared_mac_data);
    let mut difference: u8 = 0;
    let mut index: usize = 0;
    while index < TAG_BYTES {
        difference |= expected[index] ^ message[tag_start + index];
        index += 1;
    }
    if difference != 0 {
        return Err(Error::MacMismatch);
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&message[PUBLIC_KEY_BYTES..PUBLIC_KEY_BYTES + IV_BYTES]);
    let start = out.len();
    out.extend_from_slice(&message[PUBLIC_KEY_BYTES + IV_BYTES..tag_start]);
    let mut cipher = Aes128Ctr::new(&keys.encryption, &iv);
    cipher.apply_keystream(&mut out.as_mut_slice()[start..]);
    Ok(())
}
