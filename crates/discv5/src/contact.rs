use crate::endpoint::Endpoint;
use crate::enr::Enr;
use crate::keys;

const ENODE_PREFIX: &[u8] = b"enode://";
const DISCPORT_QUERY: &[u8] = b"?discport=";

#[derive(Clone)]
pub struct Contact {
    pub node_id: [u8; 32],
    pub public_key: [u8; 64],
    pub endpoint: Endpoint,
    pub record: Option<Enr>,
}

fn parse_decimal(text: &[u8], limit: u32) -> Option<u32> {
    if text.len() == 0 || text.len() > 5 {
        return None;
    }
    if text.len() > 1 && text[0] == b'0' {
        return None;
    }
    let mut value: u32 = 0;
    let mut index: usize = 0;
    while index < text.len() {
        let symbol = text[index];
        if symbol < b'0' || symbol > b'9' {
            return None;
        }
        value = value * 10 + (symbol - b'0') as u32;
        index += 1;
    }
    if value > limit {
        return None;
    }
    Some(value)
}

fn find(text: &[u8], from: usize, symbol: u8) -> usize {
    let mut index = from;
    while index < text.len() && text[index] != symbol {
        index += 1;
    }
    index
}

fn parse_ip4(text: &[u8]) -> Option<[u8; 4]> {
    let mut address = [0u8; 4];
    let mut start: usize = 0;
    let mut part: usize = 0;
    while part < 4 {
        let end = find(text, start, b'.');
        match parse_decimal(&text[start..end], 255) {
            Some(value) => address[part] = value as u8,
            None => return None,
        }
        part += 1;
        if part < 4 {
            if end >= text.len() {
                return None;
            }
            start = end + 1;
        } else if end != text.len() {
            return None;
        }
    }
    Some(address)
}

impl Contact {
    pub fn new(public_key: &[u8; 64], endpoint: Endpoint) -> Option<Contact> {
        match keys::compress(public_key) {
            Some(_) => {}
            None => return None,
        }
        Some(Contact {
            node_id: keys::node_id(public_key),
            public_key: *public_key,
            endpoint: endpoint,
            record: None,
        })
    }

    pub fn from_enr(record: &Enr) -> Option<Contact> {
        let endpoint = match record.udp_endpoint() {
            Some(value) => value,
            None => return None,
        };
        Some(Contact {
            node_id: *record.node_id(),
            public_key: *record.public_key(),
            endpoint: endpoint,
            record: Some(record.clone()),
        })
    }

    pub fn from_enr_at(record: &Enr, endpoint: Endpoint) -> Contact {
        Contact {
            node_id: *record.node_id(),
            public_key: *record.public_key(),
            endpoint: endpoint,
            record: Some(record.clone()),
        }
    }

    pub fn from_enode(text: &[u8]) -> Option<Contact> {
        let key_start = ENODE_PREFIX.len();
        let key_end = key_start + 128;
        if text.len() <= key_end || text[key_end] != b'@' {
            return None;
        }
        let mut index: usize = 0;
        while index < key_start {
            if text[index] != ENODE_PREFIX[index] {
                return None;
            }
            index += 1;
        }
        let mut public_key = [0u8; 64];
        match hex::decode_to_slice(&text[key_start..key_end], public_key.as_mut_slice()) {
            Ok(_) => {}
            Err(_) => return None,
        }
        let host_start = key_end + 1;
        let host_end = find(text, host_start, b':');
        if host_end >= text.len() {
            return None;
        }
        let address = match parse_ip4(&text[host_start..host_end]) {
            Some(value) => value,
            None => return None,
        };
        let port_start = host_end + 1;
        let port_end = find(text, port_start, b'?');
        let mut port = match parse_decimal(&text[port_start..port_end], 0xffff) {
            Some(value) => value,
            None => return None,
        };
        if port_end < text.len() {
            let query = &text[port_end..];
            if query.len() <= DISCPORT_QUERY.len() {
                return None;
            }
            index = 0;
            while index < DISCPORT_QUERY.len() {
                if query[index] != DISCPORT_QUERY[index] {
                    return None;
                }
                index += 1;
            }
            port = match parse_decimal(&query[DISCPORT_QUERY.len()..], 0xffff) {
                Some(value) => value,
                None => return None,
            };
        }
        if port == 0 {
            return None;
        }
        Contact::new(&public_key, Endpoint::v4(address, port as u16))
    }
}
