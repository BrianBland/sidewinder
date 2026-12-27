use crate::Error;
use crate::schedule::derived;
use crate::schedule::expand_label;
use aesgcm::Aes128Gcm;

pub const MAX_PLAIN_BYTES: usize = 1 << 14;
pub(crate) const MAX_SEALED_BYTES: usize = MAX_PLAIN_BYTES + 256;
pub(crate) const HEADER_BYTES: usize = 5;
pub(crate) const TAG_BYTES: usize = 16;

pub(crate) const CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const ALERT: u8 = 21;
pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APPLICATION_DATA: u8 = 23;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Suite {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl Suite {
    pub fn of(code: u16) -> Option<Suite> {
        match code {
            0x1301 => Some(Suite::Aes128Gcm),
            0x1303 => Some(Suite::ChaCha20Poly1305),
            _ => None,
        }
    }
}

enum Cipher {
    Aes(Aes128Gcm),
    ChaCha([u8; 32]),
}

pub(crate) struct Traffic {
    pub secret: [u8; 32],
    suite: Suite,
    cipher: Cipher,
    iv: [u8; 12],
    count: u64,
}

pub(crate) fn put_record(kind: u8, body: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&header(kind, body.len()));
    out.extend_from_slice(body);
}

fn header(kind: u8, length: usize) -> [u8; HEADER_BYTES] {
    [kind, 3, 3, (length >> 8) as u8, length as u8]
}

impl Traffic {
    pub fn new(suite: Suite, secret: [u8; 32]) -> Traffic {
        let mut iv = [0u8; 12];
        expand_label(&secret, b"iv", &[], &mut iv);
        let cipher = match suite {
            Suite::Aes128Gcm => {
                let mut key = [0u8; 16];
                expand_label(&secret, b"key", &[], &mut key);
                Cipher::Aes(Aes128Gcm::new(&key))
            }
            Suite::ChaCha20Poly1305 => Cipher::ChaCha(derived(&secret, b"key", &[])),
        };
        Traffic { secret, suite, cipher, iv, count: 0 }
    }

    pub fn next(&self) -> Traffic {
        Traffic::new(self.suite, derived(&self.secret, b"traffic upd", &[]))
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (byte, count) in nonce[4..].iter_mut().zip(self.count.to_be_bytes()) {
            *byte ^= count;
        }
        self.count += 1;
        nonce
    }

    pub fn open(&mut self, aad: &[u8], sealed: &mut [u8]) -> Result<(u8, usize), Error> {
        let Some(length) = sealed.len().checked_sub(TAG_BYTES) else { return Err(Error::AuthenticationFailed) };
        let nonce = self.nonce();
        let (data, end) = sealed.split_at_mut(length);
        let mut tag = [0u8; TAG_BYTES];
        tag.copy_from_slice(end);
        let holds = match &self.cipher {
            Cipher::Aes(cipher) => cipher.open_in_place(&nonce, aad, data, &tag).is_ok(),
            Cipher::ChaCha(key) => chacha20poly1305::open_in_place(key, &nonce, aad, data, &tag).is_ok(),
        };
        if !holds {
            return Err(Error::AuthenticationFailed);
        }
        let mut end = length;
        while end > 0 && data[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(Error::Unexpected);
        }
        if end - 1 > MAX_PLAIN_BYTES {
            return Err(Error::TooLong);
        }
        Ok((data[end - 1], end - 1))
    }

    pub fn seal(&mut self, kind: u8, plain: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if plain.len() > MAX_PLAIN_BYTES {
            return Err(Error::TooLong);
        }
        let before = out.len();
        let aad = header(APPLICATION_DATA, plain.len() + 1 + TAG_BYTES);
        out.extend_from_slice(&aad);
        let start = out.len();
        out.extend_from_slice(plain);
        out.push(kind);
        let nonce = self.nonce();
        let tag = match &self.cipher {
            Cipher::Aes(cipher) => cipher.seal_in_place(&nonce, &aad, &mut out[start..]),
            Cipher::ChaCha(key) => chacha20poly1305::seal_in_place(key, &nonce, &aad, &mut out[start..]),
        };
        match tag {
            Some(tag) => {
                out.extend_from_slice(&tag);
                Ok(())
            }
            None => {
                out.truncate(before);
                Err(Error::TooLong)
            }
        }
    }
}
