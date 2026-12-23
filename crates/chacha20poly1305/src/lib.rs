mod chacha20;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod ifma;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f")))]
mod narrow;
mod poly1305;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f"))]
mod wide;

pub use chacha20::{chacha20_block, chacha20_xor};
pub use poly1305::{poly1305, Poly1305};

use chacha20::Pad;

pub const TAG_BYTES: usize = 16;

pub struct AuthenticationFailed;

pub fn tags_equal(left: &[u8; 16], right: &[u8; 16]) -> bool {
    let mut difference = 0u8;
    for index in 0..16 {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

fn authenticate(mac_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let zeros = [0u8; 16];
    let mut mac = Poly1305::new(mac_key);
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
    let mut pad = Pad::new(key, 0, nonce);
    let mac_key = pad.one_time_key();
    pad.mix(data);
    authenticate(&mac_key, aad, data)
}

pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AuthenticationFailed> {
    let mut pad = Pad::new(key, 0, nonce);
    let expected = authenticate(&pad.one_time_key(), aad, data);
    if !tags_equal(&expected, tag) {
        return Err(AuthenticationFailed);
    }
    pad.mix(data);
    Ok(())
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(plaintext);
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
    let mut pad = Pad::new(key, 0, nonce);
    let expected = authenticate(&pad.one_time_key(), aad, &sealed[0..length]);
    if !tags_equal(&expected, &tag) {
        return Err(AuthenticationFailed);
    }
    let start = out.len();
    out.extend_from_slice(&sealed[0..length]);
    let end = out.len();
    pad.mix(&mut out[start..end]);
    Ok(())
}
