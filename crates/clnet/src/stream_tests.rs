use crate::connection::{ConnEvent, Connection, Failure, Origin, Terms, AGENT, MAX_BACKLOG_BYTES};
use crate::multistream::{put_line, Negotiation, Progress, HEADER};
use crate::multistream_vectors::*;
use crate::noise::{Handshake, Ours, Transport, Turn};
use crate::reactor::{Line, Socket};
use crate::stream::{put_header, read_identify, ACK, DATA, DEFAULT_WINDOW, FIN, GO_AWAY, PING, RST, SYN, WINDOW};
use crate::swarm::{self, CloseReason};
use crate::tests::{keys, reactor, test_config};
use keyops::Native;
use std::io::{Read, Write};

struct Wire {
    node: Connection,
    transport: Transport,
}

fn frame(kind: u8, flags: u16, stream: u32, length: u32) -> Vec<u8> {
    let mut out = Vec::new();
    put_header(&mut out, kind, flags, stream, length);
    out
}

fn data(flags: u16, stream: u32, body: &[u8]) -> Vec<u8> {
    [frame(DATA, flags, stream, body.len() as u32), body.to_vec()].concat()
}

fn lines(names: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for name in names {
        put_line(&mut out, name);
    }
    out
}

impl Wire {
    fn new(served: &'static [&'static [u8]]) -> (Wire, Vec<u8>) {
        let mut node = Connection::new(Terms { origin: Origin::Accepted, keys: keys(20), remote: ([10, 0, 0, 1], 9222), gossip: &gossipsub::REFUSING, served });
        node.receive(&lines(&[HEADER, b"/noise"]));
        assert_eq!(node.take_output(), lines(&[HEADER, b"/noise"]));
        let mut wire = Vec::new();
        let handshake = Handshake::dial(Ours::new::<Native>(&keys(30)).unwrap(), &mut wire);
        node.receive(&wire);
        wire.clear();
        let Some(Turn::Done(secured)) = handshake.read::<Native>(&node.take_output()[2..], &mut wire) else { panic!("no second message") };
        node.receive(&wire);
        let mut wire = Wire { node, transport: secured.transport };
        let opening = wire.feed(&lines(&[HEADER, b"/yamux/1.0.0"]));
        assert_eq!(wire.node.take_events(), [ConnEvent::Established { peer: keys(30).peer }]);
        (wire, opening)
    }

    fn feed(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut sealed = Vec::new();
        self.transport.seal(plain, &mut sealed).unwrap();
        self.node.receive(&sealed);
        self.output()
    }

    fn output(&mut self) -> Vec<u8> {
        let mut plain = Vec::new();
        self.transport.open(&mut self.node.take_output(), &mut plain).unwrap();
        plain
    }

    fn fails(mut self, plain: &[u8], reason: Failure) {
        self.feed(plain);
        assert_eq!(self.node.take_events().last(), Some(&ConnEvent::Failed { reason }));
        assert!(self.feed(&frame(WINDOW, SYN, 11, 0)).is_empty());
        assert!(self.node.take_events().is_empty());
    }
}

const SERVED: &[&[u8]] = &[b"/first/1", b"/second/1"];

#[test]
fn negotiations_match_the_oracle() {
    for (proposed, supported, dialer_wire, listener_wire, dialer_selected, listener_selected) in NEGOTIATIONS {
        let (mut to_listener, mut to_dialer, mut heard, mut told) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut dialer = Negotiation::propose(proposed.to_vec(), &mut to_listener);
        let mut listener = Negotiation::choose(supported.to_vec());
        let (mut ours, mut theirs) = (Progress::Waiting, Progress::Waiting);
        while !to_listener.is_empty() || !to_dialer.is_empty() {
            told.extend_from_slice(&to_listener);
            if theirs == Progress::Waiting {
                theirs = listener.read(&mut to_listener, &mut to_dialer);
            }
            to_listener.clear();
            heard.extend_from_slice(&to_dialer);
            if ours == Progress::Waiting {
                ours = dialer.read(&mut to_dialer, &mut to_listener);
            }
            to_dialer.clear();
        }
        let selected = |progress: Progress| if let Progress::Selected(index) = progress { index as i32 } else { -1 };
        assert_eq!((told.as_slice(), heard.as_slice()), (*dialer_wire, *listener_wire));
        assert_eq!((selected(ours), selected(theirs)), (*dialer_selected, *listener_selected));
    }
}

#[test]
fn bad_lines_and_endless_proposals_end_a_negotiation() {
    let mut out = Vec::new();
    for bad in [OVERSIZED_MESSAGE, WRONG_HEADER_MESSAGE, MISSING_NEWLINE_MESSAGE, EMPTY_MESSAGE] {
        assert_eq!(Negotiation::choose(vec![b"/a"]).read(&mut bad.to_vec(), &mut out), Progress::Refused);
        assert_eq!(Negotiation::propose(vec![b"/a"], &mut out).read(&mut bad.to_vec(), &mut out), Progress::Refused);
    }
    let mut listener = Negotiation::choose(vec![b"/a"]);
    out.clear();
    assert_eq!(listener.read(&mut [HEADER_MESSAGE, LARGEST_MESSAGE].concat(), &mut out), Progress::Waiting);
    assert_eq!(out, [HEADER_MESSAGE, NOT_AVAILABLE_MESSAGE].concat());
    for _ in 1..64 {
        assert_eq!(listener.read(&mut UNKNOWN_PROPOSAL_MESSAGE.to_vec(), &mut out), Progress::Waiting);
    }
    assert_eq!(listener.read(&mut UNKNOWN_PROPOSAL_MESSAGE.to_vec(), &mut out), Progress::Refused);
}

#[test]
fn both_first_streams_open_and_a_larger_window_is_told() {
    let hello = |id: u32, extra: u32, name: &[u8]| [frame(WINDOW, SYN, id, extra), data(0, id, &lines(&[HEADER, name]))].concat();
    let (mut wire, opening) = Wire::new(&[]);
    assert_eq!(opening, [lines(&[HEADER, b"/yamux/1.0.0"]), hello(2, 0, b"/meshsub/1.2.0"), hello(4, 0, b"/ipfs/id/1.0.0")].concat());
    assert_eq!(wire.feed(&frame(WINDOW, SYN, 1, 0)), frame(WINDOW, ACK, 1, 0));
    let (mut wire, opening) = Wire::new(SERVED);
    let extra = (1 << 21) - DEFAULT_WINDOW;
    assert!(opening.ends_with(&hello(4, extra, b"/ipfs/id/1.0.0")));
    assert_eq!(wire.feed(&frame(WINDOW, SYN, 1, 0)), frame(WINDOW, ACK, 1, extra));
}

#[test]
fn a_request_is_answered_in_parts_and_both_sides_close() {
    let (mut wire, _) = Wire::new(SERVED);
    let names = lines(&[HEADER, b"/second/1"]);
    let reply = wire.feed(&[data(SYN, 1, &names), data(0, 1, b"ask"), data(FIN, 1, b"ed"), data(0, 1, b"late")].concat());
    assert!(reply.ends_with(&data(0, 1, &names)));
    assert_eq!(wire.node.take_events(), [ConnEvent::Request { stream: 1, protocol: 1, body: b"asked".to_vec() }]);
    assert_eq!(wire.node.answer_backlog(1), Some(0));
    assert!(wire.node.answer_part(1, b"one"));
    wire.node.answer(1, b"two");
    assert_eq!(wire.output(), [data(0, 1, b"one"), data(0, 1, b"two"), frame(DATA, FIN, 1, 0)].concat());
    assert!(!wire.node.answer_part(1, b"more") && wire.node.answer_backlog(1).is_none());
    wire.feed(&[data(SYN, 3, &names), frame(WINDOW, FIN, 3, 0)].concat());
    wire.node.abandon(3);
    assert_eq!(wire.output(), frame(WINDOW, RST, 3, 0));
    let much = vec![0; 163_841];
    assert!(wire.feed(&[data(SYN, 5, &names), data(0, 5, &much)].concat()).ends_with(&frame(WINDOW, RST, 5, 0)));
}

#[test]
fn an_ask_ends_cleanly_or_not() {
    let (mut wire, _) = Wire::new(&[]);
    let offers = || vec![(&b"/new/1"[..], b"new".to_vec()), (&b"/old/1"[..], b"old".to_vec())];
    assert_eq!(wire.node.ask(offers()), Some(6));
    assert_eq!(wire.output(), [frame(WINDOW, SYN, 6, 0), data(0, 6, &lines(&[HEADER, b"/new/1"]))].concat());
    assert_eq!(wire.feed(&data(ACK, 6, &lines(&[HEADER, b"na"]))), data(0, 6, &lines(&[b"/old/1"])));
    let reply = wire.feed(&data(0, 6, &[lines(&[b"/old/1"]), b"answer".to_vec()].concat()));
    assert_eq!(reply, [data(0, 6, b"old"), frame(DATA, FIN, 6, 0)].concat());
    wire.feed(&frame(DATA, FIN, 6, 0));
    assert_eq!(wire.node.take_events(), [ConnEvent::Answer { stream: 6, bytes: b"answer".to_vec() }, ConnEvent::AnswerEnd { stream: 6, clean: true }]);
    for (end, id) in [(RST, 8), (FIN, 10)] {
        assert_eq!(wire.node.ask(offers()), Some(id));
        wire.feed(&frame(WINDOW, end, id, 0));
        assert_eq!(wire.node.take_events(), [ConnEvent::AnswerEnd { stream: id, clean: false }]);
    }
    assert_eq!(wire.node.ask(offers()), Some(12));
    wire.node.abandon(12);
    wire.output();
    wire.feed(&data(0, 12, b"late"));
    assert!(wire.node.take_events().is_empty());
    assert_eq!(wire.node.ask(Vec::new()), None);
}

#[test]
fn the_receive_window_is_credited_at_half_and_enforced() {
    let (mut wire, _) = Wire::new(&[]);
    let half = vec![0; DEFAULT_WINDOW as usize / 2];
    wire.feed(&data(0, 2, &lines(&[HEADER, b"/meshsub/1.2.0"])));
    assert_eq!(wire.node.take_events(), [ConnEvent::GossipReady { refuses: true }]);
    let told = lines(&[HEADER, b"/meshsub/1.2.0"]).len();
    assert!(wire.feed(&data(0, 2, &half[told + 1..])).is_empty());
    assert_eq!(wire.feed(&data(0, 2, &[0])), frame(WINDOW, 0, 2, DEFAULT_WINDOW / 2));
    wire.fails(&frame(DATA, 0, 2, DEFAULT_WINDOW + 1), Failure::Muxer);
}

#[test]
fn sending_stops_at_the_peers_window_and_resumes() {
    let (mut wire, _) = Wire::new(&[]);
    let hello = lines(&[HEADER, b"/meshsub/1.2.0"]);
    let whole = vec![7; DEFAULT_WINDOW as usize + 1000];
    wire.node.send_rpc(&whole);
    assert_eq!(wire.node.gossip_backlog(), whole.len());
    let sent = wire.feed(&data(0, 2, &hello));
    assert_eq!(sent[..12], frame(DATA, 0, 2, 16 * 1024)[..]);
    assert_eq!(wire.node.gossip_backlog(), 1000 + hello.len());
    assert_eq!(wire.feed(&frame(WINDOW, 0, 2, 600)), data(0, 2, &[7; 600]));
    assert_eq!(wire.feed(&frame(WINDOW, 0, 2, 1 << 20)), data(0, 2, &vec![7; 400 + hello.len()]));
    assert_eq!(wire.node.gossip_backlog(), 0);
    wire.fails(&frame(WINDOW, 0, 2, u32::MAX), Failure::Muxer);
}

#[test]
fn identify_and_ping_answer() {
    let (mut wire, _) = Wire::new(&[]);
    let names = lines(&[HEADER, b"/ipfs/id/1.0.0"]);
    let reply = wire.feed(&data(SYN, 1, &names));
    let body = &reply[24 + names.len()..reply.len() - 12];
    let (identity, _) = gossipsub::protobuf::read_frame(body, 8192).unwrap().unwrap();
    assert_eq!(read_identify(identity), Some(ConnEvent::Identified { agent: AGENT.to_vec(), protocols: 5, gossip: true }));
    assert_eq!(read_identify(&identity[..identity.len() - 1]), None);
    assert!(reply.ends_with(&frame(DATA, FIN, 1, 0)));
    wire.feed(&data(0, 4, &[names, body.to_vec()].concat()));
    assert_eq!(wire.node.take_events(), [ConnEvent::Identified { agent: AGENT.to_vec(), protocols: 5, gossip: true }]);
    wire.feed(&data(SYN, 3, &lines(&[HEADER, b"/ipfs/ping/1.0.0"])));
    assert!(wire.feed(&data(0, 3, &[9; 31])).is_empty());
    assert_eq!(wire.feed(&data(0, 3, &[9; 34])), data(0, 3, &[9; 64]));
    assert_eq!(wire.feed(&frame(PING, SYN, 0, 77)), frame(PING, ACK, 0, 77));
    assert!(wire.feed(&frame(PING, ACK, 0, 77)).is_empty());
}

#[test]
fn violations_and_farewells_end_the_connection() {
    let mut wrong_version = frame(DATA, 0, 1, 0);
    wrong_version[0] = 1;
    let twice = [frame(WINDOW, SYN, 1, 0), frame(WINDOW, SYN, 1, 0)].concat();
    let long = [data(SYN, 1, &lines(&[HEADER, b"/meshsub/1.0.0"])), data(0, 1, &[255, 255, 255, 127])].concat();
    for (bad, reason) in [
        (wrong_version, Failure::Muxer),
        (frame(GO_AWAY + 1, 0, 1, 0), Failure::Muxer),
        (frame(DATA, 0, 0, 0), Failure::Muxer),
        (frame(WINDOW, SYN, 6, 0), Failure::Muxer),
        (twice, Failure::Muxer),
        (long, Failure::FrameTooLarge),
        (frame(WINDOW, RST, 2, 0), Failure::GossipUnsupported),
        (data(0, 2, &lines(&[HEADER, b"na", b"na", b"na"])), Failure::GossipUnsupported),
        (frame(GO_AWAY, 0, 0, 0), Failure::RemoteGoAway),
        (frame(GO_AWAY, 0, 0, 1), Failure::RemoteGoAwayError),
    ] {
        Wire::new(&[]).0.fails(&bad, reason);
    }
}

#[test]
fn a_stream_beyond_the_limit_is_reset() {
    let (mut wire, _) = Wire::new(&[]);
    for index in 0..62 {
        assert_eq!(wire.feed(&frame(WINDOW, SYN, 1 + 2 * index, 0)), frame(WINDOW, ACK, 1 + 2 * index, 0));
    }
    assert_eq!(wire.feed(&data(SYN, 201, b"dropped")), frame(WINDOW, RST, 201, 0));
    assert_eq!(wire.node.ask(vec![(b"/new/1", Vec::new())]), None);
    assert!(wire.feed(&frame(WINDOW, RST, 1, 0)).is_empty());
    assert_eq!(wire.feed(&frame(WINDOW, SYN, 203, 0)), frame(WINDOW, ACK, 203, 0));
}

#[test]
fn bytes_a_slow_reader_has_taken_are_not_kept() {
    use std::os::fd::AsRawFd;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ours = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut theirs, _) = listener.accept().unwrap();
    theirs.set_nonblocking(true).unwrap();
    let mut socket = Socket::new(1, ours.as_raw_fd(), Line::Open);
    socket.out.resize(16 << 20, 1);
    let (mut taken, mut part) = (0usize, vec![0; 1 << 20]);
    while taken < 64 << 20 {
        assert!(socket.flush().is_ok());
        if let Ok(count) = theirs.read(&mut part) {
            taken += count;
            socket.out.resize(socket.out.len() + count, 1);
        }
        assert!(socket.out.len() <= 40 << 20, "{} bytes held after {taken} were read", socket.out.len());
    }
}

#[test]
fn a_peer_that_sends_pings_and_reads_no_answer_is_closed() {
    let mut config = test_config(&[21; 32]);
    config.limits.discovery = false;
    let mut node = reactor(1, config);
    let mut socket = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, node.tcp_port().unwrap())).unwrap();
    socket.set_nonblocking(true).unwrap();
    let now = crate::swarm::Now { mono_ms: 1_000_000, wall_ms: 1_700_000_000_000 };
    let mut answer = |sent: &[u8], most: usize| {
        socket.write_all(sent).unwrap();
        let mut bytes = Vec::new();
        for _ in 0..200 {
            node.step(now, 1);
            let mut part = [0; 1024];
            if let Ok(count) = socket.read(&mut part[..most]) {
                bytes.extend_from_slice(&part[..count]);
            }
            if bytes.len() >= most {
                break;
            }
        }
        bytes
    };
    let hello = lines(&[HEADER, b"/noise"]);
    assert_eq!(answer(&hello, hello.len()), hello);
    let mut wire = Vec::new();
    let handshake = Handshake::dial(Ours::new::<Native>(&keys(30)).unwrap(), &mut wire);
    let length = answer(&wire, 2);
    let second = answer(&[], u16::from_be_bytes([length[0], length[1]]) as usize);
    wire.clear();
    let Some(Turn::Done(mut secured)) = handshake.read::<Native>(&second, &mut wire) else { panic!("no second message") };
    secured.transport.seal(&lines(&[HEADER, b"/yamux/1.0.0"]), &mut wire).unwrap();
    socket.write_all(&wire).unwrap();
    let pings = frame(PING, SYN, 0, 7).repeat(1 << 15);
    let (mut sealed, mut sent, mut closes) = (Vec::new(), 0, Vec::new());
    while closes.is_empty() && sent < 2 * MAX_BACKLOG_BYTES {
        secured.transport.seal(&pings, &mut sealed).unwrap();
        while closes.is_empty() && !sealed.is_empty() {
            if let Ok(count) = socket.write(&sealed) {
                sealed.drain(..count);
            }
            node.step(now, 0);
            closes.extend(node.take_events().into_iter().filter_map(|event| match event {
                crate::node::Event::Peer(swarm::Event::PeerClosed { reason, .. }) => Some(reason),
                _ => None,
            }));
        }
        sent += pings.len();
    }
    assert_eq!(closes, [CloseReason::Stalled]);
    assert_eq!(node.socket_count(), 0);
}
