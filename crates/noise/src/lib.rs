mod der;
mod identity;
mod payload;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use der::{decode_ecdsa_signature, encode_ecdsa_signature};
pub use identity::{encode_identity_payload, verify_identity_payload};
pub use payload::{
    decode_handshake_payload, encode_handshake_payload, static_key_signing_digest, static_key_signing_message, HandshakePayloadView,
    MAX_STREAM_MUXERS, SIGNING_MESSAGE_BYTES, STATIC_KEY_DOMAIN,
};

pub const PROTOCOL_NAME: &[u8; 32] = b"Noise_XX_25519_ChaChaPoly_SHA256";
pub const MULTISTREAM_PROTOCOL: &[u8] = b"/noise";
pub const LENGTH_PREFIX_BYTES: usize = 2;
pub const MAX_MESSAGE_BYTES: usize = 65535;
pub const TAG_BYTES: usize = 16;
pub const MAX_PLAINTEXT_BYTES: usize = MAX_MESSAGE_BYTES - TAG_BYTES;
pub const KEY_BYTES: usize = 32;
pub const MAX_INITIATOR_PAYLOAD_BYTES: usize = MAX_MESSAGE_BYTES - KEY_BYTES - 2 * TAG_BYTES;
pub const MAX_RESPONDER_PAYLOAD_BYTES: usize = MAX_MESSAGE_BYTES - 2 * KEY_BYTES - 2 * TAG_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    MessageTooShort,
    DecryptionFailed,
    InvalidPublicKey,
    InvalidPayload,
    PayloadTooLarge,
    WrongState,
    NonceExhausted,
    InvalidIdentity,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub consumed: usize,
    pub complete: bool,
}

fn frame_at(input: &[u8], at: usize) -> Option<(usize, usize)> {
    if input.len() - at < LENGTH_PREFIX_BYTES {
        return None;
    }
    let length = ((input[at] as usize) << 8) | input[at + 1] as usize;
    let start = at + LENGTH_PREFIX_BYTES;
    if input.len() - start < length {
        return None;
    }
    Some((start, start + length))
}

fn put_frame(out: &mut Vec<u8>, body: &[u8]) {
    out.push((body.len() >> 8) as u8);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
}

fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let encoded = counter.to_le_bytes();
    for index in 0..8 {
        nonce[4 + index] = encoded[index];
    }
    nonce
}

fn key_at(input: &[u8], at: usize) -> [u8; 32] {
    let mut key = [0u8; 32];
    for index in 0..32 {
        key[index] = input[at + index];
    }
    key
}

fn split_keys(chaining: &[u8; 32], material: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut derived = [0u8; 64];
    hmac::hkdf(chaining, material, &[], &mut derived);
    (key_at(&derived, 0), key_at(&derived, 32))
}

struct Symmetric {
    chaining: [u8; 32],
    hash: [u8; 32],
    key: [u8; 32],
    has_key: bool,
    nonce: u64,
}

impl Symmetric {
    fn new() -> Symmetric {
        let mut state = Symmetric { chaining: *PROTOCOL_NAME, hash: *PROTOCOL_NAME, key: [0u8; 32], has_key: false, nonce: 0 };
        state.mix_hash(&[]);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = sha256::Sha256::new();
        hasher.update(&self.hash);
        hasher.update(data);
        self.hash = hasher.finalize();
    }

    fn mix_key(&mut self, material: &[u8; 32]) {
        let (chaining, key) = split_keys(&self.chaining, material);
        self.chaining = chaining;
        self.key = key;
        self.has_key = true;
        self.nonce = 0;
    }

    fn mix_shared(&mut self, secret: &[u8; 32], public: &[u8; 32]) -> Result<(), Error> {
        match x25519::shared_secret(secret, public) {
            Some(shared) => {
                self.mix_key(&shared);
                Ok(())
            }
            None => Err(Error::InvalidPublicKey),
        }
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        if self.has_key {
            chacha20poly1305::seal(&self.key, &nonce_bytes(self.nonce), &self.hash, plaintext, out);
            self.nonce += 1;
        } else {
            out.extend_from_slice(plaintext);
        }
        let mut hasher = sha256::Sha256::new();
        hasher.update(&self.hash);
        hasher.update(&out[start..]);
        self.hash = hasher.finalize();
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if self.has_key {
            match chacha20poly1305::open(&self.key, &nonce_bytes(self.nonce), &self.hash, ciphertext, out) {
                Ok(()) => {}
                Err(_) => return Err(Error::DecryptionFailed),
            }
            self.nonce += 1;
        } else {
            out.extend_from_slice(ciphertext);
        }
        self.mix_hash(ciphertext);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    InitiatorIdle,
    InitiatorAwaitingSecond,
    ResponderAwaitingFirst,
    ResponderAwaitingThird,
    Complete,
    Failed,
}

pub struct Handshake {
    symmetric: Symmetric,
    stage: Stage,
    initiator: bool,
    static_secret: [u8; 32],
    static_public: [u8; 32],
    ephemeral_secret: [u8; 32],
    ephemeral_public: [u8; 32],
    remote_ephemeral: [u8; 32],
    remote_static: [u8; 32],
    local_payload: Vec<u8>,
    remote_payload: Vec<u8>,
}

impl Handshake {
    fn new(static_secret: &[u8; 32], ephemeral_secret: &[u8; 32], payload: &[u8], initiator: bool) -> Result<Handshake, Error> {
        let limit = if initiator { MAX_INITIATOR_PAYLOAD_BYTES } else { MAX_RESPONDER_PAYLOAD_BYTES };
        if payload.len() > limit {
            return Err(Error::PayloadTooLarge);
        }
        let mut local_payload = Vec::new();
        local_payload.extend_from_slice(payload);
        Ok(Handshake {
            symmetric: Symmetric::new(),
            stage: if initiator { Stage::InitiatorIdle } else { Stage::ResponderAwaitingFirst },
            initiator,
            static_secret: *static_secret,
            static_public: x25519::public_key(static_secret),
            ephemeral_secret: *ephemeral_secret,
            ephemeral_public: x25519::public_key(ephemeral_secret),
            remote_ephemeral: [0u8; 32],
            remote_static: [0u8; 32],
            local_payload,
            remote_payload: Vec::new(),
        })
    }

    pub fn initiator(static_secret: &[u8; 32], ephemeral_secret: &[u8; 32], payload: &[u8]) -> Result<Handshake, Error> {
        Handshake::new(static_secret, ephemeral_secret, payload, true)
    }

    pub fn responder(static_secret: &[u8; 32], ephemeral_secret: &[u8; 32], payload: &[u8]) -> Result<Handshake, Error> {
        Handshake::new(static_secret, ephemeral_secret, payload, false)
    }

    pub fn static_public(&self) -> [u8; 32] {
        self.static_public
    }

    pub fn is_complete(&self) -> bool {
        self.stage == Stage::Complete
    }

    pub fn remote_static(&self) -> Option<[u8; 32]> {
        if self.stage == Stage::Complete {
            Some(self.remote_static)
        } else {
            None
        }
    }

    pub fn remote_payload(&self) -> &[u8] {
        &self.remote_payload
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.symmetric.hash
    }

    pub fn start(&mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.stage != Stage::InitiatorIdle {
            return Err(Error::WrongState);
        }
        let mut message = Vec::new();
        message.extend_from_slice(&self.ephemeral_public);
        self.symmetric.mix_hash(&self.ephemeral_public);
        self.symmetric.encrypt_and_hash(&[], &mut message);
        put_frame(out, &message);
        self.stage = Stage::InitiatorAwaitingSecond;
        Ok(())
    }

    fn read_remote_static(&mut self, message: &[u8], at: usize) -> Result<(), Error> {
        let mut decrypted = Vec::new();
        self.symmetric.decrypt_and_hash(&message[at..at + KEY_BYTES + TAG_BYTES], &mut decrypted)?;
        self.remote_static = key_at(&decrypted, 0);
        Ok(())
    }

    fn on_second(&mut self, message: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if message.len() < 2 * KEY_BYTES + 2 * TAG_BYTES {
            return Err(Error::MessageTooShort);
        }
        self.remote_ephemeral = key_at(message, 0);
        self.symmetric.mix_hash(&self.remote_ephemeral);
        self.symmetric.mix_shared(&self.ephemeral_secret, &self.remote_ephemeral)?;
        self.read_remote_static(message, KEY_BYTES)?;
        self.symmetric.mix_shared(&self.ephemeral_secret, &self.remote_static)?;
        self.symmetric.decrypt_and_hash(&message[2 * KEY_BYTES + TAG_BYTES..], &mut self.remote_payload)?;
        let mut reply = Vec::new();
        self.symmetric.encrypt_and_hash(&self.static_public, &mut reply);
        self.symmetric.mix_shared(&self.static_secret, &self.remote_ephemeral)?;
        self.symmetric.encrypt_and_hash(&self.local_payload, &mut reply);
        put_frame(out, &reply);
        Ok(())
    }

    fn on_first(&mut self, message: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if message.len() < KEY_BYTES {
            return Err(Error::MessageTooShort);
        }
        self.remote_ephemeral = key_at(message, 0);
        self.symmetric.mix_hash(&self.remote_ephemeral);
        let mut early = Vec::new();
        self.symmetric.decrypt_and_hash(&message[KEY_BYTES..], &mut early)?;
        let mut reply = Vec::new();
        reply.extend_from_slice(&self.ephemeral_public);
        self.symmetric.mix_hash(&self.ephemeral_public);
        self.symmetric.mix_shared(&self.ephemeral_secret, &self.remote_ephemeral)?;
        self.symmetric.encrypt_and_hash(&self.static_public, &mut reply);
        self.symmetric.mix_shared(&self.static_secret, &self.remote_ephemeral)?;
        self.symmetric.encrypt_and_hash(&self.local_payload, &mut reply);
        put_frame(out, &reply);
        Ok(())
    }

    fn on_third(&mut self, message: &[u8]) -> Result<(), Error> {
        if message.len() < KEY_BYTES + 2 * TAG_BYTES {
            return Err(Error::MessageTooShort);
        }
        self.read_remote_static(message, 0)?;
        self.symmetric.mix_shared(&self.ephemeral_secret, &self.remote_static)?;
        self.symmetric.decrypt_and_hash(&message[KEY_BYTES + TAG_BYTES..], &mut self.remote_payload)?;
        Ok(())
    }

    pub fn receive(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Step, Error> {
        if self.stage == Stage::Failed {
            return Err(Error::Failed);
        }
        if self.stage == Stage::Complete || self.stage == Stage::InitiatorIdle {
            return Err(Error::WrongState);
        }
        let mut at = 0;
        loop {
            let (start, end) = match frame_at(input, at) {
                Some(found) => found,
                None => return Ok(Step { consumed: at, complete: false }),
            };
            let message = &input[start..end];
            let stage = self.stage;
            let result = if stage == Stage::InitiatorAwaitingSecond {
                self.on_second(message, out)
            } else if stage == Stage::ResponderAwaitingFirst {
                self.on_first(message, out)
            } else {
                self.on_third(message)
            };
            if let Err(error) = result {
                self.stage = Stage::Failed;
                return Err(error);
            }
            at = end;
            if stage == Stage::ResponderAwaitingFirst {
                self.stage = Stage::ResponderAwaitingThird;
            } else {
                self.stage = Stage::Complete;
                return Ok(Step { consumed: at, complete: true });
            }
        }
    }

    pub fn into_transport(self) -> Result<Transport, Error> {
        if self.stage != Stage::Complete {
            return Err(Error::WrongState);
        }
        let (to_responder, to_initiator) = split_keys(&self.symmetric.chaining, &[]);
        let (send_key, receive_key) = if self.initiator { (to_responder, to_initiator) } else { (to_initiator, to_responder) };
        Ok(Transport { send_key, receive_key, send_nonce: 0, receive_nonce: 0, failed: false })
    }
}

pub struct Transport {
    send_key: [u8; 32],
    receive_key: [u8; 32],
    send_nonce: u64,
    receive_nonce: u64,
    failed: bool,
}

impl Transport {
    pub fn from_keys(send_key: [u8; 32], receive_key: [u8; 32]) -> Transport {
        Transport { send_key, receive_key, send_nonce: 0, receive_nonce: 0, failed: false }
    }

    pub fn sealed_len(plaintext_len: usize) -> usize {
        let full = plaintext_len / MAX_PLAINTEXT_BYTES;
        let tail = plaintext_len % MAX_PLAINTEXT_BYTES;
        let frames = full + if tail > 0 || plaintext_len == 0 { 1 } else { 0 };
        plaintext_len + frames * (LENGTH_PREFIX_BYTES + TAG_BYTES)
    }

    pub fn seal(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let mut at = 0;
        loop {
            let rest = plaintext.len() - at;
            let size = if rest < MAX_PLAINTEXT_BYTES { rest } else { MAX_PLAINTEXT_BYTES };
            if self.send_nonce == u64::MAX {
                return Err(Error::NonceExhausted);
            }
            let sealed = size + TAG_BYTES;
            out.push((sealed >> 8) as u8);
            out.push(sealed as u8);
            chacha20poly1305::seal(&self.send_key, &nonce_bytes(self.send_nonce), &[], &plaintext[at..at + size], out);
            self.send_nonce += 1;
            at += size;
            if at == plaintext.len() {
                return Ok(());
            }
        }
    }

    pub fn open(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<usize, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        let mut at = 0;
        loop {
            let (start, end) = match frame_at(input, at) {
                Some(found) => found,
                None => return Ok(at),
            };
            if self.receive_nonce == u64::MAX {
                self.failed = true;
                return Err(Error::NonceExhausted);
            }
            if end - start < TAG_BYTES {
                self.failed = true;
                return Err(Error::MessageTooShort);
            }
            match chacha20poly1305::open(&self.receive_key, &nonce_bytes(self.receive_nonce), &[], &input[start..end], out) {
                Ok(()) => {}
                Err(_) => {
                    self.failed = true;
                    return Err(Error::DecryptionFailed);
                }
            }
            self.receive_nonce += 1;
            at = end;
        }
    }
}
