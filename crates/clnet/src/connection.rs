use multiaddr::PeerId;
use multistream::Dialer;
use multistream::Listener;

pub const YAMUX_PROTOCOL: &[u8] = b"/yamux/1.0.0";
pub const MAX_RPC_BYTES: usize = 12 * (1 << 20);
pub const MAX_BACKLOG_BYTES: usize = 48 * (1 << 20);
pub const MAX_NEGOTIATION_BYTES: usize = 16384;
pub const MAX_STREAMS: usize = 64;

const INBOUND_GOSSIP_V11: usize = 0;
const INBOUND_GOSSIP_V10: usize = 1;
const INBOUND_IDENTIFY: usize = 2;
const INBOUND_PING: usize = 3;
const INBOUND_SERVED: usize = 4;
pub const MAX_REQUEST_BYTES: usize = 163_840;
const COMPACT_BYTES: usize = 1_048_576;
const SERVING_WINDOW: u32 = 1 << 21;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    SecurityNegotiation,
    Handshake,
    Identity,
    PeerMismatch,
    Transport,
    MuxerNegotiation,
    Muxer,
    GossipUnsupported,
    FrameTooLarge,
    RemoteGoAway,
    RemoteGoAwayError,
    Backlog,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnEvent {
    Established { peer: PeerId },
    GossipReady { legacy: bool },
    Rpc { body: Vec<u8> },
    Request { stream: u32, protocol: usize, body: Vec<u8> },
    Answer { stream: u32, bytes: Vec<u8> },
    AnswerEnd { stream: u32, clean: bool },
    Identified { agent: Vec<u8>, protocols: usize, gossip: bool },
    Failed { reason: Failure },
}

#[derive(Clone, Copy)]
pub struct Keys {
    pub identity_secret: [u8; 32],
    pub noise_static: [u8; 32],
    pub noise_ephemeral: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Security,
    Handshake,
    Muxer,
    Running,
    Dead,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    InboundNegotiating,
    GossipOutNegotiating,
    IdentifyOutNegotiating,
    GossipIn,
    GossipOut,
    IdentifyOut,
    PingIn,
    RequestIn,
    Answering,
    AskNegotiating,
    Asking,
    Draining,
}

struct Stream {
    id: u32,
    kind: StreamKind,
    listener: Option<Listener>,
    dialer: Option<Dialer>,
    inbound: Vec<u8>,
    pending: Vec<u8>,
    sent: usize,
    protocol: usize,
    bodies: Vec<Vec<u8>>,
    close_after_flush: bool,
    local_closed: bool,
    remote_closed: bool,
}

pub struct Connection {
    stage: Stage,
    outbound: bool,
    keys: Keys,
    expected: Option<PeerId>,
    remote: Option<PeerId>,
    observed_address: Vec<u8>,
    agent: Vec<u8>,
    served: &'static [&'static [u8]],
    refusals: bool,
    hears_refusals: bool,
    inbox: Vec<u8>,
    outbox: Vec<u8>,
    plain_in: Vec<u8>,
    plain_out: Vec<u8>,
    dialer: Option<Dialer>,
    listener: Option<Listener>,
    handshake: Option<noise::Handshake>,
    transport: Option<noise::Transport>,
    session: Option<yamux::Session>,
    streams: Vec<Stream>,
    gossip_stream: Option<u32>,
    pending_rpc: Vec<u8>,
    events: Vec<ConnEvent>,
}

pub fn drop_front(buffer: &mut Vec<u8>, count: usize) {
    if count == 0 {
        return;
    }
    if count >= buffer.len() {
        buffer.clear();
        return;
    }
    let mut rest: Vec<u8> = Vec::with_capacity(buffer.len() - count);
    rest.extend_from_slice(&buffer[count..]);
    *buffer = rest;
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

impl Connection {
    pub fn new(outbound: bool, keys: Keys, expected: Option<PeerId>, observed_address: &[u8], agent: &[u8]) -> Connection {
        Connection::serving(outbound, keys, expected, observed_address, agent, &[])
    }

    pub fn serving(
        outbound: bool,
        keys: Keys,
        expected: Option<PeerId>,
        observed_address: &[u8],
        agent: &[u8],
        served: &'static [&'static [u8]],
    ) -> Connection {
        let mut observed: Vec<u8> = Vec::new();
        observed.extend_from_slice(observed_address);
        let mut agent_copy: Vec<u8> = Vec::new();
        agent_copy.extend_from_slice(agent);
        let mut connection = Connection {
            stage: Stage::Security,
            outbound: outbound,
            keys: keys,
            expected: expected,
            remote: None,
            observed_address: observed,
            agent: agent_copy,
            served: served,
            refusals: false,
            hears_refusals: false,
            inbox: Vec::new(),
            outbox: Vec::new(),
            plain_in: Vec::new(),
            plain_out: Vec::new(),
            dialer: None,
            listener: None,
            handshake: None,
            transport: None,
            session: None,
            streams: Vec::new(),
            gossip_stream: None,
            pending_rpc: Vec::new(),
            events: Vec::new(),
        };
        if outbound {
            let mut dialer = Dialer::new(&[noise::MULTISTREAM_PROTOCOL]);
            match dialer.start(&mut connection.outbox) {
                Ok(()) => {}
                Err(_) => connection.fail(Failure::SecurityNegotiation),
            }
            connection.dialer = Some(dialer);
        } else {
            connection.listener = Some(Listener::new(&[noise::MULTISTREAM_PROTOCOL]));
        }
        connection
    }

    pub fn offer_refusals(&mut self) {
        self.refusals = true;
    }

    pub fn hears_refusals(&self) -> bool {
        self.hears_refusals
    }

    pub fn gossip_backlog(&self) -> usize {
        let waiting = match self.gossip_stream {
            Some(id) => match self.stream_index(id) {
                Some(index) => self.streams[index].pending.len() - self.streams[index].sent,
                None => 0,
            },
            None => 0,
        };
        waiting + self.pending_rpc.len()
    }

    pub fn is_outbound(&self) -> bool {
        self.outbound
    }

    pub fn is_dead(&self) -> bool {
        self.stage == Stage::Dead
    }

    pub fn is_established(&self) -> bool {
        self.stage == Stage::Running
    }

    pub fn gossip_ready(&self) -> bool {
        self.gossip_stream.is_some()
    }

    pub fn remote_peer(&self) -> Option<PeerId> {
        self.remote
    }

    pub fn has_output(&self) -> bool {
        !self.outbox.is_empty()
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::replace(&mut self.outbox, Vec::new())
    }

    pub fn take_events(&mut self) -> Vec<ConnEvent> {
        core::mem::replace(&mut self.events, Vec::new())
    }

    fn fail(&mut self, reason: Failure) {
        if self.stage == Stage::Dead {
            return;
        }
        self.stage = Stage::Dead;
        self.events.push(ConnEvent::Failed { reason: reason });
    }

    pub fn receive(&mut self, data: &[u8]) {
        if self.stage == Stage::Dead {
            return;
        }
        self.inbox.extend_from_slice(data);
        loop {
            if !self.advance() {
                break;
            }
        }
        self.flush_plain();
    }

    pub fn send_rpc(&mut self, frame: &[u8]) {
        if self.stage == Stage::Dead {
            return;
        }
        match self.gossip_stream {
            Some(id) => {
                self.queue_stream(id, frame);
                self.flush_plain();
            }
            None => {
                self.pending_rpc.extend_from_slice(frame);
                if self.pending_rpc.len() > MAX_BACKLOG_BYTES {
                    self.fail(Failure::Backlog);
                }
            }
        }
    }

    fn flush_plain(&mut self) {
        if self.plain_out.is_empty() {
            return;
        }
        let plain = core::mem::replace(&mut self.plain_out, Vec::new());
        let sealed = match &mut self.transport {
            Some(transport) => transport.seal(plain.as_slice(), &mut self.outbox),
            None => {
                self.plain_out = plain;
                return;
            }
        };
        match sealed {
            Ok(()) => {}
            Err(_) => self.fail(Failure::Transport),
        }
        if self.outbox.len() > MAX_BACKLOG_BYTES {
            self.fail(Failure::Backlog);
        }
    }

    fn advance(&mut self) -> bool {
        match self.stage {
            Stage::Security => self.advance_security(),
            Stage::Handshake => self.advance_handshake(),
            Stage::Muxer => self.advance_transport(),
            Stage::Running => self.advance_transport(),
            Stage::Dead => false,
        }
    }

    fn advance_security(&mut self) -> bool {
        if self.inbox.len() > MAX_NEGOTIATION_BYTES {
            self.fail(Failure::SecurityNegotiation);
            return false;
        }
        let result = if self.outbound {
            match &mut self.dialer {
                Some(dialer) => dialer.receive(self.inbox.as_slice(), &mut self.outbox),
                None => Err(multistream::Error::NotStarted),
            }
        } else {
            match &mut self.listener {
                Some(listener) => listener.receive(self.inbox.as_slice(), &mut self.outbox),
                None => Err(multistream::Error::NotStarted),
            }
        };
        let step = match result {
            Ok(step) => step,
            Err(_) => {
                self.fail(Failure::SecurityNegotiation);
                return false;
            }
        };
        drop_front(&mut self.inbox, step.consumed);
        if step.selected.is_none() {
            return false;
        }
        self.dialer = None;
        self.listener = None;
        let static_public = x25519::public_key(&self.keys.noise_static);
        let mut payload: Vec<u8> = Vec::new();
        match noise::encode_identity_payload(&self.keys.identity_secret, &static_public, &mut payload) {
            Ok(()) => {}
            Err(_) => {
                self.fail(Failure::Handshake);
                return false;
            }
        }
        let created = if self.outbound {
            noise::Handshake::initiator(&self.keys.noise_static, &self.keys.noise_ephemeral, payload.as_slice())
        } else {
            noise::Handshake::responder(&self.keys.noise_static, &self.keys.noise_ephemeral, payload.as_slice())
        };
        let mut handshake = match created {
            Ok(handshake) => handshake,
            Err(_) => {
                self.fail(Failure::Handshake);
                return false;
            }
        };
        if self.outbound {
            match handshake.start(&mut self.outbox) {
                Ok(()) => {}
                Err(_) => {
                    self.fail(Failure::Handshake);
                    return false;
                }
            }
        }
        self.handshake = Some(handshake);
        self.stage = Stage::Handshake;
        true
    }

    fn advance_handshake(&mut self) -> bool {
        let result = match &mut self.handshake {
            Some(handshake) => handshake.receive(self.inbox.as_slice(), &mut self.outbox),
            None => Err(noise::Error::WrongState),
        };
        let step = match result {
            Ok(step) => step,
            Err(_) => {
                self.fail(Failure::Handshake);
                return false;
            }
        };
        drop_front(&mut self.inbox, step.consumed);
        if !step.complete {
            if self.inbox.len() > 2 * noise::MAX_MESSAGE_BYTES + 4 {
                self.fail(Failure::Handshake);
            }
            return false;
        }
        let handshake = match core::mem::replace(&mut self.handshake, None) {
            Some(handshake) => handshake,
            None => {
                self.fail(Failure::Handshake);
                return false;
            }
        };
        let remote_static = match handshake.remote_static() {
            Some(key) => key,
            None => {
                self.fail(Failure::Handshake);
                return false;
            }
        };
        let peer = match noise::verify_identity_payload(handshake.remote_payload(), &remote_static) {
            Ok(peer) => peer,
            Err(_) => {
                self.fail(Failure::Identity);
                return false;
            }
        };
        match self.expected {
            Some(expected) => {
                if expected != peer {
                    self.fail(Failure::PeerMismatch);
                    return false;
                }
            }
            None => {}
        }
        self.remote = Some(peer);
        match handshake.into_transport() {
            Ok(transport) => self.transport = Some(transport),
            Err(_) => {
                self.fail(Failure::Handshake);
                return false;
            }
        }
        if self.outbound {
            let mut dialer = Dialer::new(&[YAMUX_PROTOCOL]);
            match dialer.start(&mut self.plain_out) {
                Ok(()) => {}
                Err(_) => {
                    self.fail(Failure::MuxerNegotiation);
                    return false;
                }
            }
            self.dialer = Some(dialer);
        } else {
            self.listener = Some(Listener::new(&[YAMUX_PROTOCOL]));
        }
        self.stage = Stage::Muxer;
        true
    }

    fn advance_transport(&mut self) -> bool {
        let mut plain: Vec<u8> = Vec::new();
        let opened = match &mut self.transport {
            Some(transport) => transport.open(self.inbox.as_slice(), &mut plain),
            None => Err(noise::Error::WrongState),
        };
        let consumed = match opened {
            Ok(consumed) => consumed,
            Err(_) => {
                self.fail(Failure::Transport);
                return false;
            }
        };
        drop_front(&mut self.inbox, consumed);
        if consumed == 0 {
            return false;
        }
        if self.stage == Stage::Muxer {
            self.plain_in.extend_from_slice(plain.as_slice());
            self.advance_muxer();
        } else {
            self.feed_session(plain.as_slice());
        }
        true
    }

    fn advance_muxer(&mut self) {
        if self.plain_in.len() > MAX_NEGOTIATION_BYTES {
            self.fail(Failure::MuxerNegotiation);
            return;
        }
        let result = if self.outbound {
            match &mut self.dialer {
                Some(dialer) => dialer.receive(self.plain_in.as_slice(), &mut self.plain_out),
                None => Err(multistream::Error::NotStarted),
            }
        } else {
            match &mut self.listener {
                Some(listener) => listener.receive(self.plain_in.as_slice(), &mut self.plain_out),
                None => Err(multistream::Error::NotStarted),
            }
        };
        let step = match result {
            Ok(step) => step,
            Err(_) => {
                self.fail(Failure::MuxerNegotiation);
                return;
            }
        };
        drop_front(&mut self.plain_in, step.consumed);
        if step.selected.is_none() {
            return;
        }
        self.dialer = None;
        self.listener = None;
        let config = yamux::Config { receive_window: if self.served.is_empty() { yamux::DEFAULT_WINDOW } else { SERVING_WINDOW }, max_streams: MAX_STREAMS, send_frame_bytes: yamux::DEFAULT_SEND_FRAME_BYTES };
        let created = if self.outbound { yamux::Session::client(config) } else { yamux::Session::server(config) };
        match created {
            Ok(session) => self.session = Some(session),
            Err(_) => {
                self.fail(Failure::Muxer);
                return;
            }
        }
        self.stage = Stage::Running;
        match self.remote {
            Some(peer) => self.events.push(ConnEvent::Established { peer: peer }),
            None => {}
        }
        self.open_stream(StreamKind::GossipOutNegotiating);
        self.open_stream(StreamKind::IdentifyOutNegotiating);
        if !self.plain_in.is_empty() {
            let rest = core::mem::replace(&mut self.plain_in, Vec::new());
            self.feed_session(rest.as_slice());
        }
    }

    fn open_stream(&mut self, kind: StreamKind) {
        let opened = match &mut self.session {
            Some(session) => session.open(&mut self.plain_out),
            None => return,
        };
        let id = match opened {
            Ok(id) => id,
            Err(_) => {
                if kind == StreamKind::GossipOutNegotiating {
                    self.fail(Failure::Muxer);
                }
                return;
            }
        };
        let mut dialer = if kind == StreamKind::GossipOutNegotiating {
            if self.refusals {
                Dialer::new(&[gossipsub::PROTOCOL_V1_2, gossipsub::PROTOCOL_V1_1, gossipsub::PROTOCOL_V1_0])
            } else {
                Dialer::new(&[gossipsub::PROTOCOL_V1_1, gossipsub::PROTOCOL_V1_0])
            }
        } else {
            Dialer::new(&[identify::IDENTIFY_PROTOCOL])
        };
        let mut hello: Vec<u8> = Vec::new();
        match dialer.start(&mut hello) {
            Ok(()) => {}
            Err(_) => return,
        }
        self.streams.push(Stream {
            id: id,
            kind: kind,
            listener: None,
            dialer: Some(dialer),
            inbound: Vec::new(),
            pending: Vec::new(),
            sent: 0,
            protocol: 0,
            bodies: Vec::new(),
            close_after_flush: false,
            local_closed: false,
            remote_closed: false,
        });
        self.queue_stream(id, hello.as_slice());
    }

    pub fn ask(&mut self, protocols: &[&'static [u8]], bodies: Vec<Vec<u8>>) -> Option<u32> {
        if self.stage != Stage::Running || protocols.len() != bodies.len() || self.streams.len() >= MAX_STREAMS {
            return None;
        }
        let id = match &mut self.session {
            Some(session) => match session.open(&mut self.plain_out) {
                Ok(id) => id,
                Err(_) => return None,
            },
            None => return None,
        };
        let mut dialer = Dialer::new(protocols);
        let mut hello: Vec<u8> = Vec::new();
        if dialer.start(&mut hello).is_err() {
            return None;
        }
        self.streams.push(Stream {
            id: id,
            kind: StreamKind::AskNegotiating,
            listener: None,
            dialer: Some(dialer),
            inbound: Vec::new(),
            pending: Vec::new(),
            sent: 0,
            protocol: 0,
            bodies: bodies,
            close_after_flush: false,
            local_closed: false,
            remote_closed: false,
        });
        self.queue_stream(id, hello.as_slice());
        self.flush_plain();
        Some(id)
    }

    pub fn answer(&mut self, stream: u32, bytes: &[u8]) {
        if self.stage != Stage::Running {
            return;
        }
        match self.stream_index(stream) {
            Some(index) => {
                if self.streams[index].kind != StreamKind::Answering {
                    return;
                }
                self.streams[index].kind = StreamKind::Draining;
                self.streams[index].close_after_flush = true;
            }
            None => return,
        }
        self.queue_stream(stream, bytes);
        self.sweep_streams();
        self.flush_plain();
    }

    pub fn answer_part(&mut self, stream: u32, bytes: &[u8]) -> bool {
        if self.stage != Stage::Running {
            return false;
        }
        match self.stream_index(stream) {
            Some(index) => {
                if self.streams[index].kind != StreamKind::Answering || self.streams[index].local_closed {
                    return false;
                }
            }
            None => return false,
        }
        self.queue_stream(stream, bytes);
        self.flush_plain();
        self.stage == Stage::Running
    }

    pub fn answer_end(&mut self, stream: u32) {
        self.answer(stream, &[]);
    }

    pub fn answer_backlog(&self, stream: u32) -> Option<usize> {
        let index = self.stream_index(stream)?;
        if self.streams[index].kind != StreamKind::Answering || self.streams[index].local_closed {
            return None;
        }
        Some(self.streams[index].pending.len() - self.streams[index].sent)
    }

    pub fn refuse_request(&mut self, stream: u32) {
        if self.stage != Stage::Running {
            return;
        }
        match self.stream_index(stream) {
            Some(index) => {
                if self.streams[index].kind != StreamKind::Answering {
                    return;
                }
                self.streams[index].kind = StreamKind::Draining;
            }
            None => return,
        }
        self.reset_stream(stream);
        self.flush_plain();
    }

    pub fn cancel(&mut self, stream: u32) {
        if self.stage != Stage::Running {
            return;
        }
        match self.stream_index(stream) {
            Some(index) => {
                if self.streams[index].kind != StreamKind::AskNegotiating && self.streams[index].kind != StreamKind::Asking {
                    return;
                }
                self.streams[index].kind = StreamKind::Draining;
            }
            None => return,
        }
        self.reset_stream(stream);
        self.flush_plain();
    }

    fn stream_index(&self, id: u32) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.streams.len() {
            if self.streams[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn queue_stream(&mut self, id: u32, bytes: &[u8]) {
        let index = match self.stream_index(id) {
            Some(index) => index,
            None => return,
        };
        self.streams[index].pending.extend_from_slice(bytes);
        if self.streams[index].pending.len() - self.streams[index].sent > MAX_BACKLOG_BYTES {
            self.fail(Failure::Backlog);
            return;
        }
        self.flush_stream(index);
    }

    fn flush_stream(&mut self, index: usize) {
        let id = self.streams[index].id;
        if self.streams[index].local_closed {
            self.streams[index].pending.clear();
            self.streams[index].sent = 0;
            return;
        }
        if !self.streams[index].pending.is_empty() {
            let from = self.streams[index].sent;
            let sent = match &mut self.session {
                Some(session) => session.send(id, &self.streams[index].pending[from..], &mut self.plain_out),
                None => Err(yamux::Error::SessionFailed),
            };
            match sent {
                Ok(count) => {
                    let stream = &mut self.streams[index];
                    stream.sent += count;
                    if stream.sent == stream.pending.len() {
                        stream.pending.clear();
                        stream.sent = 0;
                    } else if stream.sent >= COMPACT_BYTES && stream.sent * 2 >= stream.pending.len() {
                        drop_front(&mut stream.pending, stream.sent);
                        stream.sent = 0;
                    }
                }
                Err(_) => {
                    self.streams[index].pending.clear();
                    self.streams[index].sent = 0;
                    self.streams[index].local_closed = true;
                    return;
                }
            }
        }
        if self.streams[index].pending.is_empty() && self.streams[index].close_after_flush {
            match &mut self.session {
                Some(session) => {
                    let _ = session.close(id, &mut self.plain_out);
                }
                None => {}
            }
            self.streams[index].local_closed = true;
        }
    }

    fn sweep_streams(&mut self) {
        let mut index: usize = 0;
        while index < self.streams.len() {
            if self.streams[index].local_closed && self.streams[index].remote_closed {
                self.streams.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    fn reset_stream(&mut self, id: u32) {
        match &mut self.session {
            Some(session) => {
                let _ = session.reset(id, &mut self.plain_out);
            }
            None => {}
        }
        self.forget_stream(id);
    }

    fn forget_stream(&mut self, id: u32) {
        match self.stream_index(id) {
            Some(index) => {
                let kind = self.streams[index].kind;
                self.streams.swap_remove(index);
                if kind == StreamKind::GossipOut || kind == StreamKind::GossipOutNegotiating {
                    self.gossip_stream = None;
                    self.fail(Failure::GossipUnsupported);
                } else if kind == StreamKind::Asking || kind == StreamKind::AskNegotiating {
                    self.events.push(ConnEvent::AnswerEnd { stream: id, clean: false });
                }
            }
            None => {}
        }
    }

    fn feed_session(&mut self, data: &[u8]) {
        let mut events: Vec<yamux::Event> = Vec::new();
        let received = match &mut self.session {
            Some(session) => session.receive(data, &mut events, &mut self.plain_out),
            None => Err(yamux::Error::SessionFailed),
        };
        let mut index: usize = 0;
        while index < events.len() && self.stage == Stage::Running {
            match events[index] {
                yamux::Event::Opened { stream } => self.on_opened(stream),
                yamux::Event::Acknowledged { stream: _ } => {}
                yamux::Event::Data { stream, start, end } => self.on_stream_data(stream, &data[start..end]),
                yamux::Event::Writable { stream } => match self.stream_index(stream) {
                    Some(found) => self.flush_stream(found),
                    None => {}
                },
                yamux::Event::RemoteClosed { stream } => self.on_remote_closed(stream),
                yamux::Event::Reset { stream } => self.forget_stream(stream),
                yamux::Event::Pong { opaque: _ } => {}
                yamux::Event::GoAway { code } => {
                    if code == yamux::GO_AWAY_NORMAL {
                        self.fail(Failure::RemoteGoAway);
                    } else {
                        self.fail(Failure::RemoteGoAwayError);
                    }
                }
            }
            index += 1;
        }
        match received {
            Ok(()) => {}
            Err(_) => self.fail(Failure::Muxer),
        }
        self.sweep_streams();
    }

    fn protocols(&self) -> Vec<&'static [u8]> {
        let mut all: Vec<&'static [u8]> = Vec::with_capacity(INBOUND_SERVED + self.served.len());
        all.push(gossipsub::PROTOCOL_V1_1);
        all.push(gossipsub::PROTOCOL_V1_0);
        all.push(identify::IDENTIFY_PROTOCOL);
        all.push(identify::PING_PROTOCOL);
        all.extend_from_slice(self.served);
        if self.refusals {
            all.push(gossipsub::PROTOCOL_V1_2);
        }
        all
    }

    fn on_opened(&mut self, id: u32) {
        if self.streams.len() >= MAX_STREAMS {
            match &mut self.session {
                Some(session) => {
                    let _ = session.reset(id, &mut self.plain_out);
                }
                None => {}
            }
            return;
        }
        let listener = Listener::new(self.protocols().as_slice());
        self.streams.push(Stream {
            id: id,
            kind: StreamKind::InboundNegotiating,
            listener: Some(listener),
            dialer: None,
            inbound: Vec::new(),
            pending: Vec::new(),
            sent: 0,
            protocol: 0,
            bodies: Vec::new(),
            close_after_flush: false,
            local_closed: false,
            remote_closed: false,
        });
    }

    fn on_remote_closed(&mut self, id: u32) {
        let index = match self.stream_index(id) {
            Some(index) => index,
            None => return,
        };
        self.streams[index].remote_closed = true;
        let kind = self.streams[index].kind;
        if kind == StreamKind::GossipOut || kind == StreamKind::GossipOutNegotiating {
            return;
        }
        if kind == StreamKind::RequestIn {
            self.streams[index].kind = StreamKind::Answering;
            let body = core::mem::replace(&mut self.streams[index].inbound, Vec::new());
            self.events.push(ConnEvent::Request { stream: id, protocol: self.streams[index].protocol, body: body });
            return;
        }
        if kind == StreamKind::Answering {
            return;
        }
        if kind == StreamKind::Asking || kind == StreamKind::AskNegotiating {
            self.streams[index].kind = StreamKind::Draining;
            self.events.push(ConnEvent::AnswerEnd { stream: id, clean: kind == StreamKind::Asking });
        }
        self.streams[index].close_after_flush = true;
        self.flush_stream(index);
    }

    fn on_stream_data(&mut self, id: u32, bytes: &[u8]) {
        let index = match self.stream_index(id) {
            Some(index) => index,
            None => return,
        };
        self.streams[index].inbound.extend_from_slice(bytes);
        loop {
            let index = match self.stream_index(id) {
                Some(index) => index,
                None => return,
            };
            if self.stage != Stage::Running {
                return;
            }
            let again = match self.streams[index].kind {
                StreamKind::InboundNegotiating => self.negotiate_inbound(index),
                StreamKind::GossipOutNegotiating => self.negotiate_outbound(index),
                StreamKind::IdentifyOutNegotiating => self.negotiate_outbound(index),
                StreamKind::GossipIn => {
                    self.read_rpcs(index);
                    false
                }
                StreamKind::IdentifyOut => {
                    self.read_identify(index);
                    false
                }
                StreamKind::PingIn => {
                    let mut reply: Vec<u8> = Vec::new();
                    let consumed = identify::ping_echo(self.streams[index].inbound.as_slice(), &mut reply);
                    drop_front(&mut self.streams[index].inbound, consumed);
                    self.queue_stream(id, reply.as_slice());
                    false
                }
                StreamKind::GossipOut => {
                    self.streams[index].inbound.clear();
                    false
                }
                StreamKind::RequestIn => {
                    if self.streams[index].inbound.len() > MAX_REQUEST_BYTES {
                        self.reset_stream(id);
                    }
                    false
                }
                StreamKind::AskNegotiating => self.negotiate_outbound(index),
                StreamKind::Asking => {
                    let bytes = core::mem::replace(&mut self.streams[index].inbound, Vec::new());
                    if !bytes.is_empty() {
                        self.events.push(ConnEvent::Answer { stream: id, bytes: bytes });
                    }
                    false
                }
                StreamKind::Answering | StreamKind::Draining => {
                    self.streams[index].inbound.clear();
                    false
                }
            };
            if !again {
                return;
            }
        }
    }

    fn negotiate_inbound(&mut self, index: usize) -> bool {
        let id = self.streams[index].id;
        if self.streams[index].inbound.len() > MAX_NEGOTIATION_BYTES + MAX_RPC_BYTES {
            self.reset_stream(id);
            return false;
        }
        let mut reply: Vec<u8> = Vec::new();
        let result = {
            let stream = &mut self.streams[index];
            match &mut stream.listener {
                Some(listener) => listener.receive(stream.inbound.as_slice(), &mut reply),
                None => Err(multistream::Error::NotStarted),
            }
        };
        let step = match result {
            Ok(step) => step,
            Err(_) => {
                self.reset_stream(id);
                return false;
            }
        };
        drop_front(&mut self.streams[index].inbound, step.consumed);
        let selected = match step.selected {
            Some(selected) => selected,
            None => {
                self.queue_stream(id, reply.as_slice());
                return false;
            }
        };
        self.streams[index].listener = None;
        if selected == INBOUND_GOSSIP_V11 || selected == INBOUND_GOSSIP_V10 {
            self.streams[index].kind = StreamKind::GossipIn;
        } else if selected == INBOUND_IDENTIFY {
            self.streams[index].kind = StreamKind::Draining;
            self.streams[index].close_after_flush = true;
            self.put_identify(&mut reply);
        } else if selected == INBOUND_PING {
            self.streams[index].kind = StreamKind::PingIn;
        } else if selected - INBOUND_SERVED < self.served.len() {
            self.streams[index].kind = StreamKind::RequestIn;
            self.streams[index].protocol = selected - INBOUND_SERVED;
        } else if self.refusals && selected - INBOUND_SERVED == self.served.len() {
            self.streams[index].kind = StreamKind::GossipIn;
        } else {
            self.streams[index].kind = StreamKind::Draining;
        }
        self.queue_stream(id, reply.as_slice());
        true
    }

    fn put_identify(&self, out: &mut Vec<u8>) {
        let public = match secp256k1::public_key(&self.keys.identity_secret) {
            Some(public) => public,
            None => return,
        };
        let compressed = match secp256k1::compress_pubkey(&public) {
            Some(compressed) => compressed,
            None => return,
        };
        let mut key: Vec<u8> = Vec::new();
        multiaddr::encode_public_key(multiaddr::KEY_TYPE_SECP256K1, compressed.as_slice(), &mut key);
        let protocols = self.protocols();
        let message = identify::Identify {
            public_key: key.as_slice(),
            listen_addresses: &[],
            protocols: protocols.as_slice(),
            observed_address: self.observed_address.as_slice(),
            protocol_version: b"",
            agent_version: self.agent.as_slice(),
        };
        let _ = identify::encode_identify_frame(&message, out);
    }

    fn negotiate_outbound(&mut self, index: usize) -> bool {
        let id = self.streams[index].id;
        let kind = self.streams[index].kind;
        if self.streams[index].inbound.len() > MAX_NEGOTIATION_BYTES {
            self.reset_stream(id);
            return false;
        }
        let mut reply: Vec<u8> = Vec::new();
        let result = {
            let stream = &mut self.streams[index];
            match &mut stream.dialer {
                Some(dialer) => dialer.receive(stream.inbound.as_slice(), &mut reply),
                None => Err(multistream::Error::NotStarted),
            }
        };
        let step = match result {
            Ok(step) => step,
            Err(_) => {
                self.reset_stream(id);
                return false;
            }
        };
        drop_front(&mut self.streams[index].inbound, step.consumed);
        let selected = match step.selected {
            Some(selected) => selected,
            None => {
                self.queue_stream(id, reply.as_slice());
                return false;
            }
        };
        self.streams[index].dialer = None;
        if kind == StreamKind::GossipOutNegotiating {
            self.streams[index].kind = StreamKind::GossipOut;
            self.gossip_stream = Some(id);
            let newest: usize = if self.refusals { 1 } else { 0 };
            self.hears_refusals = self.refusals && selected == 0;
            self.events.push(ConnEvent::GossipReady { legacy: selected > newest });
            let backlog = core::mem::replace(&mut self.pending_rpc, Vec::new());
            self.queue_stream(id, backlog.as_slice());
        } else if kind == StreamKind::AskNegotiating {
            self.streams[index].kind = StreamKind::Asking;
            self.streams[index].protocol = selected;
            self.streams[index].close_after_flush = true;
            let bodies = core::mem::replace(&mut self.streams[index].bodies, Vec::new());
            if selected < bodies.len() {
                self.queue_stream(id, bodies[selected].as_slice());
            }
        } else {
            self.streams[index].kind = StreamKind::IdentifyOut;
        }
        true
    }

    fn read_rpcs(&mut self, index: usize) {
        let mut at: usize = 0;
        loop {
            let span = match protobuf::read_frame(self.streams[index].inbound.as_slice(), at, MAX_RPC_BYTES) {
                Ok(Some(span)) => span,
                Ok(None) => break,
                Err(_) => {
                    self.fail(Failure::FrameTooLarge);
                    return;
                }
            };
            let mut body: Vec<u8> = Vec::with_capacity(span.len());
            body.extend_from_slice(span.of(self.streams[index].inbound.as_slice()));
            self.events.push(ConnEvent::Rpc { body: body });
            at = span.end;
        }
        drop_front(&mut self.streams[index].inbound, at);
    }

    fn read_identify(&mut self, index: usize) {
        let id = self.streams[index].id;
        let span = match protobuf::read_frame(self.streams[index].inbound.as_slice(), 0, identify::MAX_IDENTIFY_MESSAGE_BYTES) {
            Ok(Some(span)) => span,
            Ok(None) => return,
            Err(_) => {
                self.reset_stream(id);
                return;
            }
        };
        {
            let input = span.of(self.streams[index].inbound.as_slice());
            match identify::decode_identify(input) {
                Ok(view) => {
                    let mut agent: Vec<u8> = Vec::new();
                    match view.agent_version {
                        Some(found) => agent.extend_from_slice(found.of(input)),
                        None => {}
                    }
                    let mut gossip = false;
                    let mut protocol: usize = 0;
                    while protocol < view.protocols.len() {
                        let name = view.protocols[protocol].of(input);
                        if same_bytes(name, gossipsub::PROTOCOL_V1_1) || same_bytes(name, gossipsub::PROTOCOL_V1_0) {
                            gossip = true;
                        }
                        protocol += 1;
                    }
                    self.events.push(ConnEvent::Identified { agent: agent, protocols: view.protocols.len(), gossip: gossip });
                }
                Err(_) => {}
            }
        }
        self.streams[index].inbound.clear();
        self.streams[index].kind = StreamKind::Draining;
        self.streams[index].close_after_flush = true;
        self.flush_stream(index);
    }
}
