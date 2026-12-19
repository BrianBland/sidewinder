use crate::Error;
use protobuf::{put_bytes_field, Reader, Span, WIRE_BYTES};

pub const STATIC_KEY_DOMAIN: &[u8; 24] = b"noise-libp2p-static-key:";
pub const SIGNING_MESSAGE_BYTES: usize = 56;
pub const MAX_STREAM_MUXERS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakePayloadView {
    pub identity_key: Span,
    pub identity_sig: Span,
    pub stream_muxers: Vec<Span>,
}

pub fn static_key_signing_message(static_public: &[u8; 32]) -> [u8; SIGNING_MESSAGE_BYTES] {
    let mut message = [0u8; SIGNING_MESSAGE_BYTES];
    for index in 0..24 {
        message[index] = STATIC_KEY_DOMAIN[index];
    }
    for index in 0..32 {
        message[24 + index] = static_public[index];
    }
    message
}

pub fn static_key_signing_digest(static_public: &[u8; 32]) -> [u8; 32] {
    let message = static_key_signing_message(static_public);
    sha256::sha256(&message)
}

pub fn encode_handshake_payload(identity_key: &[u8], identity_sig: &[u8], out: &mut Vec<u8>) {
    put_bytes_field(out, 1, identity_key);
    put_bytes_field(out, 2, identity_sig);
}

fn next_field(reader: &mut Reader<'_>) -> Result<Option<protobuf::Field>, Error> {
    match reader.next() {
        Ok(field) => Ok(field),
        Err(_) => Err(Error::InvalidPayload),
    }
}

pub fn decode_handshake_payload(input: &[u8]) -> Result<HandshakePayloadView, Error> {
    let mut view = HandshakePayloadView { identity_key: Span::EMPTY, identity_sig: Span::EMPTY, stream_muxers: Vec::new() };
    let mut reader = Reader::new(input);
    while let Some(field) = next_field(&mut reader)? {
        if field.wire_type != WIRE_BYTES {
            continue;
        }
        if field.number == 1 {
            view.identity_key = field.span;
        } else if field.number == 2 {
            view.identity_sig = field.span;
        } else if field.number == 4 {
            let mut extensions = Reader::within(input, field.span);
            while let Some(extension) = next_field(&mut extensions)? {
                if extension.number == 2 && extension.wire_type == WIRE_BYTES && view.stream_muxers.len() < MAX_STREAM_MUXERS {
                    view.stream_muxers.push(extension.span);
                }
            }
        }
    }
    if view.identity_key.len() == 0 || view.identity_sig.len() == 0 {
        return Err(Error::InvalidPayload);
    }
    Ok(view)
}
