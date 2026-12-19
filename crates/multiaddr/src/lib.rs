pub mod base58;
mod peer_id;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use peer_id::{
    decode_public_key, encode_public_key, PeerId, PublicKeyView, KEY_TYPE_ECDSA, KEY_TYPE_ED25519, KEY_TYPE_RSA, KEY_TYPE_SECP256K1,
    MAX_INLINE_KEY_BYTES, MAX_PEER_ID_BYTES, MULTIHASH_IDENTITY, MULTIHASH_SHA2_256, SECP256K1_PEER_ID_BYTES,
};

pub const CODE_IP4: u64 = 4;
pub const CODE_TCP: u64 = 6;
pub const CODE_IP6: u64 = 41;
pub const CODE_UDP: u64 = 273;
pub const CODE_P2P: u64 = 421;

pub const MAX_COMPONENTS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidBase58,
    InvalidPeerId,
    InvalidPublicKey,
    InvalidText,
    InvalidAddress,
    InvalidPort,
    UnsupportedProtocol,
    Truncated,
    TooManyComponents,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component {
    Ip4([u8; 4]),
    Ip6([u8; 16]),
    Tcp(u16),
    Udp(u16),
    P2p(PeerId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Multiaddr {
    pub components: Vec<Component>,
}

fn required<T>(value: Option<T>, error: Error) -> Result<T, Error> {
    match value {
        Some(value) => Ok(value),
        None => Err(error),
    }
}

fn bytes_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    for index in 0..left.len() {
        if left[index] != right[index] {
            return false;
        }
    }
    true
}

fn parse_decimal(text: &[u8], max: u32) -> Option<u32> {
    if text.is_empty() || text.len() > 5 {
        return None;
    }
    if text.len() > 1 && text[0] == b'0' {
        return None;
    }
    let mut value: u32 = 0;
    for index in 0..text.len() {
        let character = text[index];
        if character < b'0' || character > b'9' {
            return None;
        }
        value = value * 10 + (character - b'0') as u32;
    }
    if value > max {
        return None;
    }
    Some(value)
}

fn put_decimal(out: &mut Vec<u8>, value: u32) {
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut rest = value;
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

pub fn parse_ip4(text: &[u8]) -> Option<[u8; 4]> {
    let mut address = [0u8; 4];
    let mut part = 0;
    let mut start = 0;
    for index in 0..text.len() + 1 {
        if index == text.len() || text[index] == b'.' {
            if part == 4 {
                return None;
            }
            address[part] = parse_decimal(&text[start..index], 255)? as u8;
            part += 1;
            start = index + 1;
        }
    }
    if part != 4 {
        return None;
    }
    Some(address)
}

pub fn format_ip4(address: &[u8; 4], out: &mut Vec<u8>) {
    for index in 0..4 {
        if index > 0 {
            out.push(b'.');
        }
        put_decimal(out, address[index] as u32);
    }
}

fn hex_value(character: u8) -> Option<u16> {
    if character >= b'0' && character <= b'9' {
        Some((character - b'0') as u16)
    } else if character >= b'a' && character <= b'f' {
        Some((character - b'a' + 10) as u16)
    } else if character >= b'A' && character <= b'F' {
        Some((character - b'A' + 10) as u16)
    } else {
        None
    }
}

fn parse_group(text: &[u8]) -> Option<u16> {
    if text.is_empty() || text.len() > 4 {
        return None;
    }
    let mut value: u16 = 0;
    for index in 0..text.len() {
        value = (value << 4) | hex_value(text[index])?;
    }
    Some(value)
}

fn parse_groups(text: &[u8], groups: &mut [u16; 8], allow_ip4_tail: bool) -> Option<usize> {
    if text.is_empty() {
        return Some(0);
    }
    let mut count = 0;
    let mut start = 0;
    for index in 0..text.len() + 1 {
        if index == text.len() || text[index] == b':' {
            let piece = &text[start..index];
            if index == text.len() && allow_ip4_tail {
                let mut dotted = false;
                for position in 0..piece.len() {
                    if piece[position] == b'.' {
                        dotted = true;
                    }
                }
                if dotted {
                    if count + 2 > 8 {
                        return None;
                    }
                    let tail = parse_ip4(piece)?;
                    groups[count] = ((tail[0] as u16) << 8) | tail[1] as u16;
                    groups[count + 1] = ((tail[2] as u16) << 8) | tail[3] as u16;
                    return Some(count + 2);
                }
            }
            if count == 8 {
                return None;
            }
            groups[count] = parse_group(piece)?;
            count += 1;
            start = index + 1;
        }
    }
    Some(count)
}

pub fn parse_ip6(text: &[u8]) -> Option<[u8; 16]> {
    let mut gap: Option<usize> = None;
    let mut index = 0;
    while index + 1 < text.len() {
        if text[index] == b':' && text[index + 1] == b':' {
            if gap.is_some() {
                return None;
            }
            gap = Some(index);
            index += 2;
        } else {
            index += 1;
        }
    }
    let mut groups = [0u16; 8];
    match gap {
        None => {
            if parse_groups(text, &mut groups, true)? != 8 {
                return None;
            }
        }
        Some(position) => {
            let mut head = [0u16; 8];
            let mut tail = [0u16; 8];
            let head_count = parse_groups(&text[0..position], &mut head, false)?;
            let tail_count = parse_groups(&text[position + 2..text.len()], &mut tail, true)?;
            if head_count + tail_count > 7 {
                return None;
            }
            for slot in 0..head_count {
                groups[slot] = head[slot];
            }
            for slot in 0..tail_count {
                groups[8 - tail_count + slot] = tail[slot];
            }
        }
    }
    let mut address = [0u8; 16];
    for slot in 0..8 {
        address[2 * slot] = (groups[slot] >> 8) as u8;
        address[2 * slot + 1] = groups[slot] as u8;
    }
    Some(address)
}

pub fn is_ip4_mapped(address: &[u8; 16]) -> bool {
    for index in 0..10 {
        if address[index] != 0 {
            return false;
        }
    }
    address[10] == 0xff && address[11] == 0xff
}

pub fn format_ip6(address: &[u8; 16], out: &mut Vec<u8>) {
    if is_ip4_mapped(address) {
        out.extend_from_slice(b"::ffff:");
        format_ip4(&[address[12], address[13], address[14], address[15]], out);
        return;
    }
    let mut groups = [0u16; 8];
    for slot in 0..8 {
        groups[slot] = ((address[2 * slot] as u16) << 8) | address[2 * slot + 1] as u16;
    }
    let mut best_start = 8;
    let mut best_len = 1;
    let mut slot = 0;
    while slot < 8 {
        if groups[slot] == 0 {
            let run_start = slot;
            while slot < 8 && groups[slot] == 0 {
                slot += 1;
            }
            if slot - run_start > best_len {
                best_start = run_start;
                best_len = slot - run_start;
            }
        } else {
            slot += 1;
        }
    }
    let digits = b"0123456789abcdef";
    let mut slot = 0;
    while slot < 8 {
        if slot == best_start {
            out.push(b':');
            out.push(b':');
            slot += best_len;
            continue;
        }
        if slot > 0 && slot != best_start + best_len {
            out.push(b':');
        }
        let group = groups[slot];
        let mut started = false;
        for nibble in 0..4 {
            let value = ((group >> (12 - 4 * nibble)) & 0xf) as usize;
            if value != 0 || started || nibble == 3 {
                out.push(digits[value]);
                started = true;
            }
        }
        slot += 1;
    }
}

impl Multiaddr {
    pub fn parse(text: &[u8]) -> Result<Multiaddr, Error> {
        if text.is_empty() || text[0] != b'/' {
            return Err(Error::InvalidText);
        }
        let mut pieces: Vec<(usize, usize)> = Vec::new();
        let mut start = 1;
        for index in 1..text.len() + 1 {
            if index == text.len() || text[index] == b'/' {
                pieces.push((start, index));
                start = index + 1;
            }
        }
        if pieces.len() % 2 != 0 {
            return Err(Error::InvalidText);
        }
        if pieces.len() / 2 > MAX_COMPONENTS {
            return Err(Error::TooManyComponents);
        }
        let mut components = Vec::new();
        let mut index = 0;
        while index < pieces.len() {
            let name = &text[pieces[index].0..pieces[index].1];
            let value = &text[pieces[index + 1].0..pieces[index + 1].1];
            let component = if bytes_equal(name, b"ip4") {
                Component::Ip4(required(parse_ip4(value), Error::InvalidAddress)?)
            } else if bytes_equal(name, b"ip6") {
                Component::Ip6(required(parse_ip6(value), Error::InvalidAddress)?)
            } else if bytes_equal(name, b"tcp") {
                Component::Tcp(required(parse_decimal(value, 65535), Error::InvalidPort)? as u16)
            } else if bytes_equal(name, b"udp") {
                Component::Udp(required(parse_decimal(value, 65535), Error::InvalidPort)? as u16)
            } else if bytes_equal(name, b"p2p") || bytes_equal(name, b"ipfs") {
                Component::P2p(PeerId::from_base58(value)?)
            } else {
                return Err(Error::UnsupportedProtocol);
            };
            components.push(component);
            index += 2;
        }
        Ok(Multiaddr { components })
    }

    pub fn format(&self, out: &mut Vec<u8>) {
        for index in 0..self.components.len() {
            match &self.components[index] {
                Component::Ip4(address) => {
                    out.extend_from_slice(b"/ip4/");
                    format_ip4(address, out);
                }
                Component::Ip6(address) => {
                    out.extend_from_slice(b"/ip6/");
                    format_ip6(address, out);
                }
                Component::Tcp(port) => {
                    out.extend_from_slice(b"/tcp/");
                    put_decimal(out, *port as u32);
                }
                Component::Udp(port) => {
                    out.extend_from_slice(b"/udp/");
                    put_decimal(out, *port as u32);
                }
                Component::P2p(peer) => {
                    out.extend_from_slice(b"/p2p/");
                    peer.to_base58(out);
                }
            }
        }
    }

    pub fn decode(input: &[u8]) -> Result<Multiaddr, Error> {
        let mut components = Vec::new();
        let mut at = 0;
        while at < input.len() {
            if components.len() == MAX_COMPONENTS {
                return Err(Error::TooManyComponents);
            }
            let (code, next) = match protobuf::read_varint(input, at) {
                Ok(found) => found,
                Err(_) => return Err(Error::Truncated),
            };
            let rest = input.len() - next;
            if code == CODE_IP4 {
                if rest < 4 {
                    return Err(Error::Truncated);
                }
                components.push(Component::Ip4([input[next], input[next + 1], input[next + 2], input[next + 3]]));
                at = next + 4;
            } else if code == CODE_IP6 {
                if rest < 16 {
                    return Err(Error::Truncated);
                }
                let mut address = [0u8; 16];
                for index in 0..16 {
                    address[index] = input[next + index];
                }
                components.push(Component::Ip6(address));
                at = next + 16;
            } else if code == CODE_TCP || code == CODE_UDP {
                if rest < 2 {
                    return Err(Error::Truncated);
                }
                let port = ((input[next] as u16) << 8) | input[next + 1] as u16;
                components.push(if code == CODE_TCP { Component::Tcp(port) } else { Component::Udp(port) });
                at = next + 2;
            } else if code == CODE_P2P {
                let (length, body) = match protobuf::read_varint(input, next) {
                    Ok(found) => found,
                    Err(_) => return Err(Error::Truncated),
                };
                if length > (input.len() - body) as u64 {
                    return Err(Error::Truncated);
                }
                let end = body + length as usize;
                components.push(Component::P2p(PeerId::from_multihash(&input[body..end])?));
                at = end;
            } else {
                return Err(Error::UnsupportedProtocol);
            }
        }
        Ok(Multiaddr { components })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        for index in 0..self.components.len() {
            match &self.components[index] {
                Component::Ip4(address) => {
                    protobuf::put_varint(out, CODE_IP4);
                    out.extend_from_slice(address);
                }
                Component::Ip6(address) => {
                    protobuf::put_varint(out, CODE_IP6);
                    out.extend_from_slice(address);
                }
                Component::Tcp(port) => {
                    protobuf::put_varint(out, CODE_TCP);
                    out.extend_from_slice(&port.to_be_bytes());
                }
                Component::Udp(port) => {
                    protobuf::put_varint(out, CODE_UDP);
                    out.extend_from_slice(&port.to_be_bytes());
                }
                Component::P2p(peer) => {
                    protobuf::put_varint(out, CODE_P2P);
                    protobuf::put_varint(out, peer.as_bytes().len() as u64);
                    out.extend_from_slice(peer.as_bytes());
                }
            }
        }
    }

    pub fn peer_id(&self) -> Option<PeerId> {
        let mut found = None;
        for index in 0..self.components.len() {
            if let Component::P2p(peer) = &self.components[index] {
                found = Some(*peer);
            }
        }
        found
    }
}
