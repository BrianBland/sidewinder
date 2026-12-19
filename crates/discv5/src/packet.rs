use crate::util::array16;
use crate::util::array32;
use crate::util::copy_into;
use aes::Aes128Ctr;
use aesgcm::Aes128Gcm;

pub const MIN_PACKET_BYTES: usize = 63;
pub const MAX_PACKET_BYTES: usize = 1280;
pub const IV_BYTES: usize = 16;
pub const STATIC_HEADER_BYTES: usize = 23;
pub const NONCE_BYTES: usize = 12;
pub const ID_NONCE_BYTES: usize = 16;
pub const MESSAGE_AUTHDATA_BYTES: usize = 32;
pub const WHOAREYOU_AUTHDATA_BYTES: usize = 24;
pub const HANDSHAKE_AUTHDATA_HEAD_BYTES: usize = 34;
pub const ID_SIGNATURE_BYTES: usize = 64;
pub const EPHEMERAL_KEY_BYTES: usize = 33;
pub const FLAG_MESSAGE: u8 = 0;
pub const FLAG_WHOAREYOU: u8 = 1;
pub const FLAG_HANDSHAKE: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProtocolIdentity {
    pub protocol_id: [u8; 6],
    pub version: [u8; 2],
}

pub const DISCV5: ProtocolIdentity = ProtocolIdentity { protocol_id: *b"discv5", version: [0, 1] };
pub const BASE_V0: ProtocolIdentity = ProtocolIdentity { protocol_id: *b"basev0", version: [0, 1] };

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PacketError {
    TooShort,
    TooLong,
    Protocol,
    Version,
    Flag,
    AuthDataSize,
    Truncated,
    HandshakeSizes,
    UnexpectedMessage,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PacketKind {
    Message { src_id: [u8; 32] },
    WhoAreYou { id_nonce: [u8; 16], enr_seq: u64 },
    Handshake { src_id: [u8; 32], signature: [u8; 64], ephemeral_pubkey: [u8; 33] },
}

pub struct Packet {
    pub nonce: [u8; 12],
    pub kind: PacketKind,
    authenticated: Vec<u8>,
    record_start: usize,
    message: Vec<u8>,
}

impl Packet {
    pub fn iv(&self) -> [u8; 16] {
        array16(&self.authenticated.as_slice()[0..IV_BYTES])
    }

    pub fn authenticated(&self) -> &[u8] {
        self.authenticated.as_slice()
    }

    pub fn record(&self) -> &[u8] {
        &self.authenticated.as_slice()[self.record_start..]
    }

    pub fn message(&self) -> &[u8] {
        self.message.as_slice()
    }
}

fn masking_key(dest_id: &[u8; 32]) -> [u8; 16] {
    array16(&dest_id.as_slice()[0..16])
}

pub fn decode(local_id: &[u8; 32], identity: &ProtocolIdentity, datagram: &[u8]) -> Result<Packet, PacketError> {
    let total = datagram.len();
    if total < MIN_PACKET_BYTES {
        return Err(PacketError::TooShort);
    }
    if total > MAX_PACKET_BYTES {
        return Err(PacketError::TooLong);
    }
    let iv = array16(&datagram[0..IV_BYTES]);
    let mut stream = Aes128Ctr::new(&masking_key(local_id), &iv);
    let mut fixed = [0u8; STATIC_HEADER_BYTES];
    copy_into(fixed.as_mut_slice(), &datagram[IV_BYTES..IV_BYTES + STATIC_HEADER_BYTES]);
    stream.apply_keystream(fixed.as_mut_slice());
    let mut index: usize = 0;
    while index < 6 {
        if fixed[index] != identity.protocol_id[index] {
            return Err(PacketError::Protocol);
        }
        index += 1;
    }
    if fixed[6] != identity.version[0] || fixed[7] != identity.version[1] {
        return Err(PacketError::Version);
    }
    let flag = fixed[8];
    let mut nonce = [0u8; 12];
    copy_into(nonce.as_mut_slice(), &fixed.as_slice()[9..21]);
    let authdata_size = ((fixed[21] as usize) << 8) | (fixed[22] as usize);
    let authdata_start = IV_BYTES + STATIC_HEADER_BYTES;
    if authdata_size > total - authdata_start {
        return Err(PacketError::Truncated);
    }
    let message_start = authdata_start + authdata_size;
    let mut authenticated: Vec<u8> = Vec::with_capacity(message_start);
    authenticated.extend_from_slice(iv.as_slice());
    authenticated.extend_from_slice(fixed.as_slice());
    authenticated.extend_from_slice(&datagram[authdata_start..message_start]);
    stream.apply_keystream(&mut authenticated.as_mut_slice()[authdata_start..message_start]);
    let mut record_start = message_start;
    let kind = {
        let authdata = &authenticated.as_slice()[authdata_start..message_start];
        if flag == FLAG_MESSAGE {
            if authdata_size != MESSAGE_AUTHDATA_BYTES {
                return Err(PacketError::AuthDataSize);
            }
            PacketKind::Message { src_id: array32(authdata) }
        } else if flag == FLAG_WHOAREYOU {
            if authdata_size != WHOAREYOU_AUTHDATA_BYTES {
                return Err(PacketError::AuthDataSize);
            }
            if message_start != total {
                return Err(PacketError::UnexpectedMessage);
            }
            let mut seq_bytes = [0u8; 8];
            copy_into(seq_bytes.as_mut_slice(), &authdata[ID_NONCE_BYTES..WHOAREYOU_AUTHDATA_BYTES]);
            PacketKind::WhoAreYou {
                id_nonce: array16(&authdata[0..ID_NONCE_BYTES]),
                enr_seq: u64::from_be_bytes(seq_bytes),
            }
        } else if flag == FLAG_HANDSHAKE {
            let fixed_size = HANDSHAKE_AUTHDATA_HEAD_BYTES + ID_SIGNATURE_BYTES + EPHEMERAL_KEY_BYTES;
            if authdata_size < HANDSHAKE_AUTHDATA_HEAD_BYTES {
                return Err(PacketError::AuthDataSize);
            }
            if authdata[32] as usize != ID_SIGNATURE_BYTES || authdata[33] as usize != EPHEMERAL_KEY_BYTES {
                return Err(PacketError::HandshakeSizes);
            }
            if authdata_size < fixed_size {
                return Err(PacketError::AuthDataSize);
            }
            let mut signature = [0u8; 64];
            copy_into(
                signature.as_mut_slice(),
                &authdata[HANDSHAKE_AUTHDATA_HEAD_BYTES..HANDSHAKE_AUTHDATA_HEAD_BYTES + ID_SIGNATURE_BYTES],
            );
            let mut ephemeral_pubkey = [0u8; 33];
            copy_into(
                ephemeral_pubkey.as_mut_slice(),
                &authdata[HANDSHAKE_AUTHDATA_HEAD_BYTES + ID_SIGNATURE_BYTES..fixed_size],
            );
            record_start = authdata_start + fixed_size;
            PacketKind::Handshake {
                src_id: array32(&authdata[0..32]),
                signature: signature,
                ephemeral_pubkey: ephemeral_pubkey,
            }
        } else {
            return Err(PacketError::Flag);
        }
    };
    let mut message: Vec<u8> = Vec::with_capacity(total - message_start);
    message.extend_from_slice(&datagram[message_start..total]);
    Ok(Packet {
        nonce: nonce,
        kind: kind,
        authenticated: authenticated,
        record_start: record_start,
        message: message,
    })
}

fn begin(identity: &ProtocolIdentity, iv: &[u8; 16], flag: u8, nonce: &[u8; 12], authdata_size: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(IV_BYTES + STATIC_HEADER_BYTES + authdata_size + 64);
    out.extend_from_slice(iv.as_slice());
    out.extend_from_slice(identity.protocol_id.as_slice());
    out.extend_from_slice(identity.version.as_slice());
    out.push(flag);
    out.extend_from_slice(nonce.as_slice());
    out.push((authdata_size >> 8) as u8);
    out.push(authdata_size as u8);
    out
}

fn mask(dest_id: &[u8; 32], iv: &[u8; 16], packet: &mut Vec<u8>, header_end: usize) {
    let mut stream = Aes128Ctr::new(&masking_key(dest_id), iv);
    stream.apply_keystream(&mut packet.as_mut_slice()[IV_BYTES..header_end]);
}

fn seal_and_mask(
    dest_id: &[u8; 32],
    iv: &[u8; 16],
    nonce: &[u8; 12],
    cipher: &Aes128Gcm,
    plaintext: &[u8],
    mut packet: Vec<u8>,
) -> Vec<u8> {
    let header_end = packet.len();
    let mut sealed: Vec<u8> = Vec::with_capacity(plaintext.len() + 16);
    cipher.seal(nonce, packet.as_slice(), plaintext, &mut sealed);
    mask(dest_id, iv, &mut packet, header_end);
    packet.extend_from_slice(sealed.as_slice());
    packet
}

pub fn encode_message(
    identity: &ProtocolIdentity,
    src_id: &[u8; 32],
    dest_id: &[u8; 32],
    iv: &[u8; 16],
    nonce: &[u8; 12],
    cipher: &Aes128Gcm,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut packet = begin(identity, iv, FLAG_MESSAGE, nonce, MESSAGE_AUTHDATA_BYTES);
    packet.extend_from_slice(src_id.as_slice());
    seal_and_mask(dest_id, iv, nonce, cipher, plaintext, packet)
}

pub fn encode_unauthenticated(
    identity: &ProtocolIdentity,
    src_id: &[u8; 32],
    dest_id: &[u8; 32],
    iv: &[u8; 16],
    nonce: &[u8; 12],
    filler: &[u8],
) -> Vec<u8> {
    let mut packet = begin(identity, iv, FLAG_MESSAGE, nonce, MESSAGE_AUTHDATA_BYTES);
    packet.extend_from_slice(src_id.as_slice());
    let header_end = packet.len();
    mask(dest_id, iv, &mut packet, header_end);
    packet.extend_from_slice(filler);
    packet
}

pub fn encode_whoareyou(
    identity: &ProtocolIdentity,
    dest_id: &[u8; 32],
    iv: &[u8; 16],
    request_nonce: &[u8; 12],
    id_nonce: &[u8; 16],
    enr_seq: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut packet = begin(identity, iv, FLAG_WHOAREYOU, request_nonce, WHOAREYOU_AUTHDATA_BYTES);
    packet.extend_from_slice(id_nonce.as_slice());
    packet.extend_from_slice(enr_seq.to_be_bytes().as_slice());
    let mut challenge_data: Vec<u8> = Vec::with_capacity(packet.len());
    challenge_data.extend_from_slice(packet.as_slice());
    let header_end = packet.len();
    mask(dest_id, iv, &mut packet, header_end);
    (packet, challenge_data)
}

pub fn encode_handshake(
    identity: &ProtocolIdentity,
    src_id: &[u8; 32],
    dest_id: &[u8; 32],
    iv: &[u8; 16],
    nonce: &[u8; 12],
    signature: &[u8; 64],
    ephemeral_pubkey: &[u8; 33],
    record: &[u8],
    cipher: &Aes128Gcm,
    plaintext: &[u8],
) -> Vec<u8> {
    let authdata_size = HANDSHAKE_AUTHDATA_HEAD_BYTES + ID_SIGNATURE_BYTES + EPHEMERAL_KEY_BYTES + record.len();
    let mut packet = begin(identity, iv, FLAG_HANDSHAKE, nonce, authdata_size);
    packet.extend_from_slice(src_id.as_slice());
    packet.push(ID_SIGNATURE_BYTES as u8);
    packet.push(EPHEMERAL_KEY_BYTES as u8);
    packet.extend_from_slice(signature.as_slice());
    packet.extend_from_slice(ephemeral_pubkey.as_slice());
    packet.extend_from_slice(record);
    seal_and_mask(dest_id, iv, nonce, cipher, plaintext, packet)
}
