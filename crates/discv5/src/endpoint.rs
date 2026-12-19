#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ip {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Endpoint {
    pub ip: Ip,
    pub port: u16,
}

impl Ip {
    pub fn from_slice(bytes: &[u8]) -> Option<Ip> {
        if bytes.len() == 4 {
            let mut address = [0u8; 4];
            let mut index: usize = 0;
            while index < 4 {
                address[index] = bytes[index];
                index += 1;
            }
            return Some(Ip::V4(address));
        }
        if bytes.len() == 16 {
            let mut address = [0u8; 16];
            let mut index: usize = 0;
            while index < 16 {
                address[index] = bytes[index];
                index += 1;
            }
            return Some(Ip::V6(address));
        }
        None
    }

    pub fn append_to(&self, out: &mut Vec<u8>) {
        match self {
            Ip::V4(address) => out.extend_from_slice(address.as_slice()),
            Ip::V6(address) => out.extend_from_slice(address.as_slice()),
        }
    }
}

impl Endpoint {
    pub fn v4(address: [u8; 4], port: u16) -> Endpoint {
        Endpoint { ip: Ip::V4(address), port: port }
    }

    pub fn v6(address: [u8; 16], port: u16) -> Endpoint {
        Endpoint { ip: Ip::V6(address), port: port }
    }
}
