use crate::Error;
use crate::record::Suite;

const CLIENT_HELLO: u8 = 1;
const VERSION_1_2: u16 = 0x0303;
const VERSION_1_3: u16 = 0x0304;
const X25519: u16 = 0x001d;

const SERVER_NAME: u16 = 0;
const SUPPORTED_GROUPS: u16 = 10;
const SIGNATURE_ALGORITHMS: u16 = 13;
const APPLICATION_PROTOCOLS: u16 = 16;
const SUPPORTED_VERSIONS: u16 = 43;
const KEY_SHARE: u16 = 51;

const SUITES: [u16; 2] = [0x1301, 0x1303];
const SIGNATURES: [u16; 9] = [0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601];

const ASKS_FOR_ANOTHER_HELLO: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
    0xc8, 0xa8, 0x33, 0x9c,
];

pub(crate) struct Reader<'a> {
    left: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Reader<'a> {
        Reader { left: input }
    }

    pub fn is_empty(&self) -> bool {
        self.left.is_empty()
    }

    pub fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        if count > self.left.len() {
            return Err(Error::Malformed);
        }
        let (taken, left) = self.left.split_at(count);
        self.left = left;
        Ok(taken)
    }

    pub fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub fn short(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok((bytes[0] as u16) << 8 | bytes[1] as u16)
    }

    pub fn end(&self) -> Result<(), Error> {
        if self.is_empty() { Ok(()) } else { Err(Error::Malformed) }
    }
}

fn put_short(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u16).to_be_bytes());
}

fn put_shorts(out: &mut Vec<u8>, values: &[u16]) {
    for value in values {
        put_short(out, *value as usize);
    }
}

fn is_name(host: &[u8]) -> bool {
    let named = host.iter().any(|byte| byte.is_ascii_alphabetic());
    named && host.len() < 254 && host.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'.')
}

pub(crate) fn client_hello(host: &[u8], random: &[u8; 32], session: &[u8; 32], public: &[u8; 32]) -> Vec<u8> {
    let mut extensions = Vec::new();
    if is_name(host) {
        put_shorts(&mut extensions, &[SERVER_NAME]);
        put_short(&mut extensions, host.len() + 5);
        put_short(&mut extensions, host.len() + 3);
        extensions.push(0);
        put_short(&mut extensions, host.len());
        extensions.extend_from_slice(host);
    }
    put_shorts(&mut extensions, &[SUPPORTED_GROUPS, 4, 2, X25519]);
    put_shorts(&mut extensions, &[SIGNATURE_ALGORITHMS, 2 + 2 * SIGNATURES.len() as u16, 2 * SIGNATURES.len() as u16]);
    put_shorts(&mut extensions, &SIGNATURES);
    put_shorts(&mut extensions, &[APPLICATION_PROTOCOLS, 11, 9]);
    extensions.extend_from_slice(b"\x08http/1.1");
    put_shorts(&mut extensions, &[SUPPORTED_VERSIONS, 3]);
    extensions.push(2);
    put_shorts(&mut extensions, &[VERSION_1_3, KEY_SHARE, 38, 36, X25519, 32]);
    extensions.extend_from_slice(public);

    let mut body = Vec::new();
    put_shorts(&mut body, &[VERSION_1_2]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session);
    put_short(&mut body, 2 * SUITES.len());
    put_shorts(&mut body, &SUITES);
    body.extend_from_slice(&[1, 0]);
    put_short(&mut body, extensions.len());
    body.extend_from_slice(extensions.as_slice());

    let mut hello = vec![CLIENT_HELLO, 0];
    put_short(&mut hello, body.len());
    hello.extend_from_slice(body.as_slice());
    hello
}

pub(crate) fn server_hello(body: &[u8], session: &[u8]) -> Result<(Suite, [u8; 32]), Error> {
    let mut reader = Reader::new(body);
    if reader.short()? != VERSION_1_2 {
        return Err(Error::NothingInCommon);
    }
    if reader.take(32)? == ASKS_FOR_ANOTHER_HELLO.as_slice() {
        return Err(Error::NothingInCommon);
    }
    let echoed = reader.byte()? as usize;
    let echoed = reader.take(echoed)?;
    let suite = reader.short()?;
    let compression = reader.byte()?;
    let count = reader.short()? as usize;
    let mut extensions = Reader::new(reader.take(count)?);
    reader.end()?;
    let (mut version, mut share) = (None, None);
    while !extensions.is_empty() {
        let kind = extensions.short()?;
        let length = extensions.short()? as usize;
        let mut value = Reader::new(extensions.take(length)?);
        match kind {
            SUPPORTED_VERSIONS if version.is_none() => version = Some(value.short()?),
            KEY_SHARE if share.is_none() => {
                if value.short()? != X25519 || value.short()? != 32 {
                    return Err(Error::NothingInCommon);
                }
                let mut public = [0u8; 32];
                public.copy_from_slice(value.take(32)?);
                share = Some(public);
            }
            _ => return Err(Error::Unexpected),
        }
        value.end()?;
    }
    let (Some(VERSION_1_3), Some(share)) = (version, share) else { return Err(Error::NothingInCommon) };
    if echoed != session || compression != 0 {
        return Err(Error::Unexpected);
    }
    match Suite::of(suite) {
        Some(suite) => Ok((suite, share)),
        None => Err(Error::Unexpected),
    }
}
