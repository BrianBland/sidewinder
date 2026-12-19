use crate::handshake::Secrets;
use crate::mac::KeccakState;
use crate::Error;
use aes::Aes256;
use aes::Aes256Ctr;

pub const HEADER_BYTES: usize = 32;
pub const MAC_BYTES: usize = 16;
pub const MAX_FRAME_BYTES: usize = 0xff_ffff;

pub struct FrameCodec {
    egress_cipher: Aes256Ctr,
    ingress_cipher: Aes256Ctr,
    mac_cipher: Aes256,
    egress_mac: KeccakState,
    ingress_mac: KeccakState,
}

pub fn padded_len(payload_len: usize) -> usize {
    (payload_len + 15) & !15usize
}

pub fn body_wire_len(payload_len: usize) -> usize {
    padded_len(payload_len) + MAC_BYTES
}

pub fn frame_wire_len(payload_len: usize) -> usize {
    HEADER_BYTES + body_wire_len(payload_len)
}

fn first16(digest: &[u8; 32]) -> [u8; 16] {
    let mut head = [0u8; 16];
    head.copy_from_slice(&digest[0..16]);
    head
}

fn header_mac(mac: &mut KeccakState, cipher: &Aes256, header_ciphertext: &[u8]) -> [u8; 16] {
    let mut seed = first16(&mac.digest());
    cipher.encrypt_block(&mut seed);
    let mut index: usize = 0;
    while index < 16 {
        seed[index] ^= header_ciphertext[index];
        index += 1;
    }
    mac.update(&seed);
    first16(&mac.digest())
}

fn body_mac(mac: &mut KeccakState, cipher: &Aes256, body_ciphertext: &[u8]) -> [u8; 16] {
    mac.update(body_ciphertext);
    let digest = first16(&mac.digest());
    let mut seed = digest;
    cipher.encrypt_block(&mut seed);
    let mut index: usize = 0;
    while index < 16 {
        seed[index] ^= digest[index];
        index += 1;
    }
    mac.update(&seed);
    first16(&mac.digest())
}

fn matches(expected: &[u8; 16], found: &[u8]) -> bool {
    let mut difference: u8 = 0;
    let mut index: usize = 0;
    while index < 16 {
        difference |= expected[index] ^ found[index];
        index += 1;
    }
    difference == 0
}

impl FrameCodec {
    pub fn new(secrets: &Secrets) -> FrameCodec {
        let iv = [0u8; 16];
        FrameCodec {
            egress_cipher: Aes256Ctr::new(&secrets.aes_secret, &iv),
            ingress_cipher: Aes256Ctr::new(&secrets.aes_secret, &iv),
            mac_cipher: Aes256::new(&secrets.mac_secret),
            egress_mac: secrets.egress_mac,
            ingress_mac: secrets.ingress_mac,
        }
    }

    pub fn begin_frame(&self, out: &mut Vec<u8>) -> usize {
        let start = out.len();
        let mut index: usize = 0;
        while index < HEADER_BYTES {
            out.push(0);
            index += 1;
        }
        start
    }

    pub fn finish_frame(&mut self, out: &mut Vec<u8>, start: usize) -> Result<(), Error> {
        let payload_len = out.len() - start - HEADER_BYTES;
        if payload_len > MAX_FRAME_BYTES {
            out.truncate(start);
            return Err(Error::FrameTooLarge);
        }
        let mut fill = padded_len(payload_len) + MAC_BYTES - payload_len;
        while fill > 0 {
            out.push(0);
            fill -= 1;
        }
        let frame = &mut out.as_mut_slice()[start..];
        frame[0] = (payload_len >> 16) as u8;
        frame[1] = (payload_len >> 8) as u8;
        frame[2] = payload_len as u8;
        frame[3] = 0xc2;
        frame[4] = 0x80;
        frame[5] = 0x80;
        self.egress_cipher.apply_keystream(&mut frame[0..16]);
        let header_tag = header_mac(&mut self.egress_mac, &self.mac_cipher, &frame[0..16]);
        frame[16..32].copy_from_slice(&header_tag);
        let body_end = HEADER_BYTES + padded_len(payload_len);
        self.egress_cipher.apply_keystream(&mut frame[HEADER_BYTES..body_end]);
        let body_tag = body_mac(&mut self.egress_mac, &self.mac_cipher, &frame[HEADER_BYTES..body_end]);
        frame[body_end..body_end + MAC_BYTES].copy_from_slice(&body_tag);
        Ok(())
    }

    pub fn write_frame(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let start = self.begin_frame(out);
        out.extend_from_slice(payload);
        self.finish_frame(out, start)
    }

    pub fn read_header(&mut self, header: &mut [u8; 32]) -> Result<usize, Error> {
        let expected = header_mac(&mut self.ingress_mac, &self.mac_cipher, &header[0..16]);
        if !matches(&expected, &header[16..32]) {
            return Err(Error::MacMismatch);
        }
        self.ingress_cipher.apply_keystream(&mut header[0..16]);
        let payload_len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | (header[2] as usize);
        if payload_len == 0 {
            return Err(Error::InvalidFrameHeader);
        }
        Ok(payload_len)
    }

    pub fn read_body(&mut self, body: &mut [u8], payload_len: usize) -> Result<(), Error> {
        let padded = padded_len(payload_len);
        if body.len() != padded + MAC_BYTES {
            return Err(Error::NeedMore(padded + MAC_BYTES));
        }
        let expected = body_mac(&mut self.ingress_mac, &self.mac_cipher, &body[0..padded]);
        if !matches(&expected, &body[padded..padded + MAC_BYTES]) {
            return Err(Error::MacMismatch);
        }
        self.ingress_cipher.apply_keystream(&mut body[0..padded]);
        Ok(())
    }
}
