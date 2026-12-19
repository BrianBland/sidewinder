use keccak::keccak256_64;

pub fn node_id(pubkey: &[u8; 64]) -> [u8; 32] {
    keccak256_64(pubkey)
}

pub fn compress(pubkey: &[u8; 64]) -> Option<[u8; 33]> {
    secp256k1::compress_pubkey(pubkey)
}

pub fn decompress(compressed: &[u8; 33]) -> Option<[u8; 64]> {
    secp256k1::decompress_pubkey(compressed)
}

pub fn ecdh_compressed(secret: &[u8; 32], pubkey: &[u8; 64]) -> Option<[u8; 33]> {
    secp256k1::ecdh_compressed(secret, pubkey)
}
