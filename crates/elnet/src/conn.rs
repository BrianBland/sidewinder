use discv5::entropy::Entropy;
use ethwire::message;
use rlpx::handshake;
use rlpx::p2p;

pub const STATE_CONNECTING: u8 = 0;
pub const STATE_AWAIT_ACK: u8 = 1;
pub const STATE_AWAIT_AUTH: u8 = 2;
pub const STATE_AWAIT_HELLO: u8 = 3;
pub const STATE_ACTIVE: u8 = 4;
pub const STATE_CLOSED: u8 = 5;

const MAX_HANDSHAKE_BYTES: usize = 2048;
const COMPACT_THRESHOLD: usize = 65536;
pub const KEPT_OUTPUT: usize = 262_144;
const FRAME_ROOM: usize = 72;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnFault {
    Handshake(rlpx::Error),
    Frame(rlpx::Error),
    Hello(rlpx::Error),
    NoSharedCapability,
    UnexpectedMessage,
    Oversized,
}

pub enum ConnEvent {
    Hello { version: u64 },
    Eth { code: u64, data: Vec<u8> },
    Snap { code: u64, data: Vec<u8> },
    Disconnected { reason: u8 },
    Failed { fault: ConnFault },
}

pub struct Local<'a> {
    pub secret: &'a [u8; 32],
    pub public_key: &'a [u8; 64],
    pub client_id: &'a [u8],
    pub listen_port: u16,
    pub versions: &'a [u64],
    pub snap_versions: &'a [u64],
}

pub struct Conn {
    pub id: u64,
    pub fd: i32,
    pub outbound: bool,
    pub state: u8,
    pub remote_key: [u8; 64],
    pub ip: [u8; 4],
    pub port: u16,
    pub client_id: Vec<u8>,
    pub eth_version: u64,
    pub snap_version: u64,
    pub eth_offered: u64,
    pub opened_at: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    eth_offset: u64,
    snap_offset: u64,
    random: handshake::Random,
    auth_wire: Vec<u8>,
    session: Option<p2p::Session>,
    inbuf: Vec<u8>,
    in_at: usize,
    frame_len: Option<usize>,
    outbuf: Vec<u8>,
    out_at: usize,
    scratch: Vec<u8>,
}

fn fresh_random(entropy: &mut Entropy) -> handshake::Random {
    let (ephemeral_secret, _) = entropy.secret_key();
    let (ecies_secret, _) = entropy.secret_key();
    let mut nonce = [0u8; 32];
    entropy.fill(nonce.as_mut_slice());
    let mut ecies_iv = [0u8; 16];
    entropy.fill(ecies_iv.as_mut_slice());
    let padding_len = handshake::MIN_PADDING + (entropy.next_u64() % 100) as usize;
    handshake::Random { ephemeral_secret: ephemeral_secret, nonce: nonce, ecies_secret: ecies_secret, ecies_iv: ecies_iv, padding_len: padding_len }
}

fn version_count(version: u64) -> u64 {
    message::message_count(version)
}

impl Conn {
    pub fn new(id: u64, fd: i32, outbound: bool, remote_key: [u8; 64], ip: [u8; 4], port: u16, now: u64, entropy: &mut Entropy) -> Conn {
        Conn {
            id: id,
            fd: fd,
            outbound: outbound,
            state: if outbound { STATE_CONNECTING } else { STATE_AWAIT_AUTH },
            remote_key: remote_key,
            ip: ip,
            port: port,
            client_id: Vec::new(),
            eth_version: 0,
            snap_version: 0,
            eth_offered: 0,
            opened_at: now,
            bytes_in: 0,
            bytes_out: 0,
            eth_offset: p2p::RESERVED_MESSAGE_IDS,
            snap_offset: 0,
            random: fresh_random(entropy),
            auth_wire: Vec::new(),
            session: None,
            inbuf: Vec::new(),
            in_at: 0,
            frame_len: None,
            outbuf: Vec::new(),
            out_at: 0,
            scratch: Vec::new(),
        }
    }

    pub fn start<'a>(&mut self, local: &Local<'a>) -> Result<(), ConnFault> {
        let mut auth: Vec<u8> = Vec::with_capacity(512);
        match handshake::write_auth(local.secret, &self.remote_key, &self.random, &mut auth) {
            Ok(()) => {}
            Err(error) => return Err(ConnFault::Handshake(error)),
        }
        self.outbuf.extend_from_slice(auth.as_slice());
        self.auth_wire = auth;
        self.state = STATE_AWAIT_ACK;
        Ok(())
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.bytes_in += bytes.len() as u64;
        self.inbuf.extend_from_slice(bytes);
    }

    pub fn input_room(&self) -> usize {
        self.inbuf.capacity()
    }

    pub fn give_back_input(&mut self) {
        if self.in_at == self.inbuf.len() {
            self.inbuf = Vec::new();
            self.in_at = 0;
        }
    }

    pub fn pending_output(&self) -> &[u8] {
        &self.outbuf.as_slice()[self.out_at..]
    }

    pub fn output_room(&self) -> usize {
        self.outbuf.capacity()
    }

    pub fn wrote(&mut self, count: usize) {
        self.out_at += count;
        self.bytes_out += count as u64;
        if self.out_at >= self.outbuf.len() {
            if self.outbuf.capacity() > KEPT_OUTPUT {
                self.outbuf = Vec::new();
            }
            self.outbuf.clear();
            self.out_at = 0;
        } else if self.out_at >= COMPACT_THRESHOLD && self.out_at >= self.outbuf.len() / 2 {
            let mut rest: Vec<u8> = Vec::with_capacity(self.outbuf.len() - self.out_at);
            rest.extend_from_slice(&self.outbuf.as_slice()[self.out_at..]);
            self.outbuf = rest;
            self.out_at = 0;
        }
    }

    pub fn has_output(&self) -> bool {
        self.out_at < self.outbuf.len()
    }

    pub fn send(&mut self, message_id: u64, payload: &[u8]) -> bool {
        match &mut self.session {
            Some(session) => session.write_message(message_id, payload, &mut self.outbuf).is_ok(),
            None => false,
        }
    }

    pub fn send_eth(&mut self, code: u64, payload: &[u8]) -> bool {
        let message_id = self.eth_offset + code;
        self.send(message_id, payload)
    }

    pub fn send_snap(&mut self, code: u64, payload: &[u8]) -> bool {
        if self.snap_version == 0 {
            return false;
        }
        let message_id = self.snap_offset + code;
        self.send(message_id, payload)
    }

    pub fn send_packed(&mut self, snap: bool, code: u64, packed: &[u8]) -> bool {
        if snap && self.snap_version == 0 {
            return false;
        }
        let message_id = if snap { self.snap_offset + code } else { self.eth_offset + code };
        match &mut self.session {
            Some(session) => {
                let needed = packed.len() + FRAME_ROOM;
                if self.outbuf.capacity() - self.outbuf.len() < needed {
                    self.outbuf.reserve_exact(if needed > KEPT_OUTPUT { needed } else { KEPT_OUTPUT });
                }
                session.write_packed(message_id, packed, &mut self.outbuf).is_ok()
            }
            None => false,
        }
    }

    pub fn send_disconnect(&mut self, reason: u8) {
        let mut payload: Vec<u8> = Vec::new();
        p2p::encode_disconnect(reason, &mut payload);
        self.send(p2p::DISCONNECT, payload.as_slice());
    }

    pub fn send_ping(&mut self) {
        let payload = [0xc0u8];
        self.send(p2p::PING, &payload);
    }

    fn send_hello<'a>(&mut self, local: &Local<'a>) {
        let mut capabilities: Vec<p2p::Capability> = Vec::with_capacity(local.versions.len() + local.snap_versions.len());
        let mut index: usize = 0;
        while index < local.versions.len() {
            capabilities.push(p2p::Capability { name: message::CAPABILITY_NAME, version: local.versions[index] });
            index += 1;
        }
        index = 0;
        while index < local.snap_versions.len() {
            capabilities.push(p2p::Capability { name: snap::message::CAPABILITY_NAME, version: local.snap_versions[index] });
            index += 1;
        }
        let mut payload: Vec<u8> = Vec::new();
        p2p::encode_hello(local.client_id, capabilities.as_slice(), local.listen_port, local.public_key, &mut payload);
        self.send(p2p::HELLO, payload.as_slice());
    }

    fn compact(&mut self) {
        if self.in_at == self.inbuf.len() {
            self.inbuf.clear();
            self.in_at = 0;
        } else if self.in_at >= COMPACT_THRESHOLD {
            let mut rest: Vec<u8> = Vec::with_capacity(self.inbuf.len() - self.in_at);
            rest.extend_from_slice(&self.inbuf.as_slice()[self.in_at..]);
            self.inbuf = rest;
            self.in_at = 0;
        }
    }

    fn finish_handshake<'a>(&mut self, local: &Local<'a>, secrets: &handshake::Secrets) {
        self.session = Some(p2p::Session::new(secrets));
        self.auth_wire = Vec::new();
        self.send_hello(local);
        self.state = STATE_AWAIT_HELLO;
    }

    fn read_ack<'a>(&mut self, local: &Local<'a>) -> Result<bool, ConnFault> {
        let received = &self.inbuf.as_slice()[self.in_at..];
        let ack = match handshake::read_ack(local.secret, received) {
            Ok(ack) => ack,
            Err(rlpx::Error::NeedMore(_)) => {
                if received.len() > MAX_HANDSHAKE_BYTES {
                    return Err(ConnFault::Oversized);
                }
                return Ok(false);
            }
            Err(error) => return Err(ConnFault::Handshake(error)),
        };
        let secrets = match handshake::derive_secrets(
            true,
            &self.random.ephemeral_secret,
            &ack.remote_ephemeral_key,
            &self.random.nonce,
            &ack.remote_nonce,
            self.auth_wire.as_slice(),
            &received[0..ack.wire_len],
        ) {
            Ok(secrets) => secrets,
            Err(error) => return Err(ConnFault::Handshake(error)),
        };
        self.in_at += ack.wire_len;
        self.finish_handshake(local, &secrets);
        Ok(true)
    }

    fn read_auth<'a>(&mut self, local: &Local<'a>) -> Result<bool, ConnFault> {
        let received = &self.inbuf.as_slice()[self.in_at..];
        let auth = match handshake::read_auth(local.secret, received) {
            Ok(auth) => auth,
            Err(rlpx::Error::NeedMore(_)) => {
                if received.len() > MAX_HANDSHAKE_BYTES {
                    return Err(ConnFault::Oversized);
                }
                return Ok(false);
            }
            Err(error) => return Err(ConnFault::Handshake(error)),
        };
        let mut ack: Vec<u8> = Vec::with_capacity(512);
        match handshake::write_ack(&auth.remote_key, &self.random, &mut ack) {
            Ok(()) => {}
            Err(error) => return Err(ConnFault::Handshake(error)),
        }
        let secrets = match handshake::derive_secrets(
            false,
            &self.random.ephemeral_secret,
            &auth.remote_ephemeral_key,
            &auth.remote_nonce,
            &self.random.nonce,
            &received[0..auth.wire_len],
            ack.as_slice(),
        ) {
            Ok(secrets) => secrets,
            Err(error) => return Err(ConnFault::Handshake(error)),
        };
        self.remote_key = auth.remote_key;
        self.in_at += auth.wire_len;
        self.outbuf.extend_from_slice(ack.as_slice());
        self.finish_handshake(local, &secrets);
        Ok(true)
    }

    fn on_hello<'a>(&mut self, local: &Local<'a>, data: &[u8]) -> Result<u64, ConnFault> {
        let hello = match p2p::decode_hello(data) {
            Ok(hello) => hello,
            Err(error) => return Err(ConnFault::Hello(error)),
        };
        let mut offered: Vec<p2p::LocalCapability> = Vec::with_capacity(local.versions.len());
        let mut index: usize = 0;
        while index < local.versions.len() {
            offered.push(p2p::LocalCapability {
                name: message::CAPABILITY_NAME,
                version: local.versions[index],
                message_count: version_count(local.versions[index]),
            });
            index += 1;
        }
        let eth_offers = offered.len();
        index = 0;
        while index < local.snap_versions.len() {
            offered.push(p2p::LocalCapability {
                name: snap::message::CAPABILITY_NAME,
                version: local.snap_versions[index],
                message_count: snap::message::message_count(local.snap_versions[index]),
            });
            index += 1;
        }
        let mut shared: Vec<p2p::SharedCapability> = Vec::new();
        p2p::negotiate(offered.as_slice(), hello.capabilities, &mut shared);
        let mut theirs = hello.capabilities;
        loop {
            match theirs.next() {
                Some(Ok(capability)) => {
                    let name = capability.name;
                    if name.len() == 3 && name[0] == b'e' && name[1] == b't' && name[2] == b'h' && capability.version > self.eth_offered {
                        self.eth_offered = capability.version;
                    }
                }
                _ => break,
            }
        }
        let mut found_eth = false;
        index = 0;
        while index < shared.len() {
            if shared[index].local_index < eth_offers {
                self.eth_version = shared[index].version;
                self.eth_offset = shared[index].offset;
                found_eth = true;
            } else {
                self.snap_version = shared[index].version;
                self.snap_offset = shared[index].offset;
            }
            index += 1;
        }
        if !found_eth {
            self.snap_version = 0;
            return Err(ConnFault::NoSharedCapability);
        }
        self.client_id = Vec::with_capacity(hello.client_id.len());
        self.client_id.extend_from_slice(hello.client_id);
        if hello.protocol_version >= p2p::PROTOCOL_VERSION {
            match &mut self.session {
                Some(session) => session.enable_compression(),
                None => {}
            }
        }
        self.state = STATE_ACTIVE;
        Ok(self.eth_version)
    }

    fn read_frame(&mut self) -> Result<Option<u64>, ConnFault> {
        let session = match &mut self.session {
            Some(session) => session,
            None => return Ok(None),
        };
        let payload_len = match self.frame_len {
            Some(len) => len,
            None => {
                if self.inbuf.len() - self.in_at < rlpx::frame::HEADER_BYTES {
                    return Ok(None);
                }
                let mut header = [0u8; 32];
                header.copy_from_slice(&self.inbuf.as_slice()[self.in_at..self.in_at + rlpx::frame::HEADER_BYTES]);
                let len = match session.read_header(&mut header) {
                    Ok(len) => len,
                    Err(error) => return Err(ConnFault::Frame(error)),
                };
                if len > p2p::MAX_MESSAGE_BYTES + 16 {
                    return Err(ConnFault::Oversized);
                }
                self.in_at += rlpx::frame::HEADER_BYTES;
                self.frame_len = Some(len);
                len
            }
        };
        let wire = rlpx::frame::body_wire_len(payload_len);
        if self.inbuf.len() - self.in_at < wire {
            return Ok(None);
        }
        let start = self.in_at;
        let body = &mut self.inbuf.as_mut_slice()[start..start + wire];
        let message_id = match session.read_body(body, payload_len, &mut self.scratch) {
            Ok(message_id) => message_id,
            Err(error) => return Err(ConnFault::Frame(error)),
        };
        self.in_at += wire;
        self.frame_len = None;
        Ok(Some(message_id))
    }

    fn fail(&mut self, fault: ConnFault, events: &mut Vec<ConnEvent>) {
        self.state = STATE_CLOSED;
        events.push(ConnEvent::Failed { fault: fault });
    }

    pub fn advance<'a>(&mut self, local: &Local<'a>, events: &mut Vec<ConnEvent>) {
        loop {
            if self.state == STATE_CLOSED || self.state == STATE_CONNECTING {
                break;
            }
            if self.state == STATE_AWAIT_ACK || self.state == STATE_AWAIT_AUTH {
                let step = if self.state == STATE_AWAIT_ACK { self.read_ack(local) } else { self.read_auth(local) };
                match step {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(fault) => {
                        self.fail(fault, events);
                        break;
                    }
                }
            }
            let message_id = match self.read_frame() {
                Ok(Some(message_id)) => message_id,
                Ok(None) => break,
                Err(fault) => {
                    self.fail(fault, events);
                    break;
                }
            };
            let data = core::mem::replace(&mut self.scratch, Vec::new());
            if message_id == p2p::DISCONNECT {
                let reason = match p2p::decode_disconnect(data.as_slice()) {
                    Ok(reason) => reason,
                    Err(_) => 0xff,
                };
                self.state = STATE_CLOSED;
                events.push(ConnEvent::Disconnected { reason: reason });
                break;
            }
            if self.state == STATE_AWAIT_HELLO {
                if message_id != p2p::HELLO {
                    self.fail(ConnFault::UnexpectedMessage, events);
                    break;
                }
                match self.on_hello(local, data.as_slice()) {
                    Ok(version) => events.push(ConnEvent::Hello { version: version }),
                    Err(fault) => {
                        self.send_disconnect(p2p::DISCONNECT_USELESS_PEER);
                        self.fail(fault, events);
                        break;
                    }
                }
                continue;
            }
            if message_id == p2p::PING {
                let payload = [0xc0u8];
                self.send(p2p::PONG, &payload);
            } else if message_id >= self.eth_offset && message_id - self.eth_offset < version_count(self.eth_version) {
                events.push(ConnEvent::Eth { code: message_id - self.eth_offset, data: data });
            } else if self.snap_version != 0 && message_id >= self.snap_offset && message_id - self.snap_offset < snap::message::message_count(self.snap_version) {
                events.push(ConnEvent::Snap { code: message_id - self.snap_offset, data: data });
            }
        }
        self.compact();
    }
}
