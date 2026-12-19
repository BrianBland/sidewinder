mod chacha20;
mod poly1305;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use chacha20::{chacha20_block, chacha20_xor};
pub use poly1305::{poly1305, Poly1305};

pub const TAG_BYTES: usize = 16;

pub struct AuthenticationFailed;

pub fn tags_equal(left: &[u8; 16], right: &[u8; 16]) -> bool {
    let mut difference = 0u8;
    for index in 0..16 {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

fn one_time_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let mut block = [0u8; 64];
    chacha20_block(key, 0, nonce, &mut block);
    let mut derived = [0u8; 32];
    for index in 0..32 {
        derived[index] = block[index];
    }
    derived
}

fn authenticate(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let zeros = [0u8; 16];
    let mac_key = one_time_key(key, nonce);
    let mut mac = Poly1305::new(&mac_key);
    mac.update(aad);
    let aad_tail = aad.len() % 16;
    if aad_tail != 0 {
        mac.update(&zeros[0..16 - aad_tail]);
    }
    mac.update(ciphertext);
    let ciphertext_tail = ciphertext.len() % 16;
    if ciphertext_tail != 0 {
        mac.update(&zeros[0..16 - ciphertext_tail]);
    }
    let aad_length = (aad.len() as u64).to_le_bytes();
    let ciphertext_length = (ciphertext.len() as u64).to_le_bytes();
    mac.update(&aad_length);
    mac.update(&ciphertext_length);
    mac.finish()
}

pub fn seal_in_place(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, data);
    authenticate(key, nonce, aad, data)
}

pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AuthenticationFailed> {
    let expected = authenticate(key, nonce, aad, data);
    if !tags_equal(&expected, tag) {
        return Err(AuthenticationFailed);
    }
    chacha20_xor(key, 1, nonce, data);
    Ok(())
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    for index in 0..plaintext.len() {
        out.push(plaintext[index]);
    }
    let end = out.len();
    let tag = seal_in_place(key, nonce, aad, &mut out[start..end]);
    for index in 0..16 {
        out.push(tag[index]);
    }
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), AuthenticationFailed> {
    if sealed.len() < TAG_BYTES {
        return Err(AuthenticationFailed);
    }
    let length = sealed.len() - TAG_BYTES;
    let mut tag = [0u8; 16];
    for index in 0..16 {
        tag[index] = sealed[length + index];
    }
    let expected = authenticate(key, nonce, aad, &sealed[0..length]);
    if !tags_equal(&expected, &tag) {
        return Err(AuthenticationFailed);
    }
    let start = out.len();
    for index in 0..length {
        out.push(sealed[index]);
    }
    let end = out.len();
    chacha20_xor(key, 1, nonce, &mut out[start..end]);
    Ok(())
}
