#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use protobuf::{put_bytes_field, Reader, Span, WIRE_BYTES};

pub const IDENTIFY_PROTOCOL: &[u8] = b"/ipfs/id/1.0.0";
pub const IDENTIFY_PUSH_PROTOCOL: &[u8] = b"/ipfs/id/push/1.0.0";
pub const PING_PROTOCOL: &[u8] = b"/ipfs/ping/1.0.0";
pub const MAX_IDENTIFY_MESSAGE_BYTES: usize = 8192;
pub const MAX_LISTEN_ADDRESSES: usize = 64;
pub const MAX_PROTOCOLS: usize = 256;
pub const PING_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    TooLarge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentifyView {
    pub public_key: Option<Span>,
    pub listen_addresses: Vec<Span>,
    pub protocols: Vec<Span>,
    pub observed_address: Option<Span>,
    pub protocol_version: Option<Span>,
    pub agent_version: Option<Span>,
    pub signed_peer_record: Option<Span>,
}

pub struct Identify<'a> {
    pub public_key: &'a [u8],
    pub listen_addresses: &'a [&'a [u8]],
    pub protocols: &'a [&'a [u8]],
    pub observed_address: &'a [u8],
    pub protocol_version: &'a [u8],
    pub agent_version: &'a [u8],
}

pub fn encode_identify(message: &Identify, out: &mut Vec<u8>) {
    if !message.public_key.is_empty() {
        put_bytes_field(out, 1, message.public_key);
    }
    for index in 0..message.listen_addresses.len() {
        put_bytes_field(out, 2, message.listen_addresses[index]);
    }
    for index in 0..message.protocols.len() {
        put_bytes_field(out, 3, message.protocols[index]);
    }
    if !message.observed_address.is_empty() {
        put_bytes_field(out, 4, message.observed_address);
    }
    if !message.protocol_version.is_empty() {
        put_bytes_field(out, 5, message.protocol_version);
    }
    if !message.agent_version.is_empty() {
        put_bytes_field(out, 6, message.agent_version);
    }
}

pub fn encode_identify_frame(message: &Identify, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut body = Vec::new();
    encode_identify(message, &mut body);
    if body.len() > MAX_IDENTIFY_MESSAGE_BYTES {
        return Err(Error::TooLarge);
    }
    protobuf::put_frame(out, &body);
    Ok(())
}

pub fn decode_identify(input: &[u8]) -> Result<IdentifyView, Error> {
    if input.len() > MAX_IDENTIFY_MESSAGE_BYTES {
        return Err(Error::TooLarge);
    }
    let mut view = IdentifyView {
        public_key: None,
        listen_addresses: Vec::new(),
        protocols: Vec::new(),
        observed_address: None,
        protocol_version: None,
        agent_version: None,
        signed_peer_record: None,
    };
    let mut reader = Reader::new(input);
    loop {
        let field = match reader.next() {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => return Err(Error::Malformed),
        };
        if field.wire_type != WIRE_BYTES {
            continue;
        }
        if field.number == 1 {
            view.public_key = Some(field.span);
        } else if field.number == 2 {
            if view.listen_addresses.len() < MAX_LISTEN_ADDRESSES {
                view.listen_addresses.push(field.span);
            }
        } else if field.number == 3 {
            if view.protocols.len() < MAX_PROTOCOLS {
                view.protocols.push(field.span);
            }
        } else if field.number == 4 {
            view.observed_address = Some(field.span);
        } else if field.number == 5 {
            view.protocol_version = Some(field.span);
        } else if field.number == 6 {
            view.agent_version = Some(field.span);
        } else if field.number == 8 {
            view.signed_peer_record = Some(field.span);
        }
    }
    Ok(view)
}

pub fn ping_echo(input: &[u8], out: &mut Vec<u8>) -> usize {
    let whole = input.len() - input.len() % PING_BYTES;
    out.extend_from_slice(&input[0..whole]);
    whole
}

pub fn ping_matches(sent: &[u8; PING_BYTES], response: &[u8]) -> Option<bool> {
    if response.len() < PING_BYTES {
        return None;
    }
    let mut difference = 0u8;
    for index in 0..PING_BYTES {
        difference |= sent[index] ^ response[index];
    }
    Some(difference == 0)
}
