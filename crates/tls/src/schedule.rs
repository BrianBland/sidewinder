use hmac::hkdf_expand;
use hmac::hkdf_extract;
use hmac::hmac_sha256;
use sha256::sha256;

const LABEL_PREFIX: &[u8] = b"tls13 ";

pub(crate) fn expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut info = Vec::with_capacity(4 + LABEL_PREFIX.len() + label.len() + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((LABEL_PREFIX.len() + label.len()) as u8);
    info.extend_from_slice(LABEL_PREFIX);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, info.as_slice(), out);
}

pub(crate) fn derived(secret: &[u8; 32], label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand_label(secret, label, context, &mut out);
    out
}

pub(crate) fn handshake_secret(shared: &[u8; 32]) -> [u8; 32] {
    let early = hkdf_extract(&[], &[0u8; 32]);
    hkdf_extract(&derived(&early, b"derived", &sha256(&[])), shared)
}

pub(crate) fn master_secret(handshake: &[u8; 32]) -> [u8; 32] {
    hkdf_extract(&derived(handshake, b"derived", &sha256(&[])), &[0u8; 32])
}

pub(crate) fn finished(secret: &[u8; 32], transcript: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(&derived(secret, b"finished", &[]), transcript)
}
