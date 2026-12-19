use crate::vectors::*;
use crate::{Config, Error, Event, Session, DEFAULT_WINDOW, GO_AWAY_NORMAL};

const LARGE: Config = Config { receive_window: 1024 * 1024, max_streams: 4, send_frame_bytes: 16 * 1024 };

fn joined(parts: &[&[u8]]) -> Vec<u8> {
    let mut all = Vec::new();
    for part in parts {
        all.extend_from_slice(part);
    }
    all
}

fn accept_first_stream(session: &mut Session) {
    let (result, events, _) = feed(session, OPEN_1);
    assert_eq!(result, Ok(()));
    assert_eq!(events, vec![Event::Opened { stream: 1 }]);
}

fn feed(session: &mut Session, input: &[u8]) -> (Result<(), Error>, Vec<Event>, Vec<u8>) {
    let mut events = Vec::new();
    let mut out = Vec::new();
    let result = session.receive(input, &mut events, &mut out);
    (result, events, out)
}

#[test]
fn opening_and_accepting_emit_oracle_frames() {
    let mut client = Session::client(Config::DEFAULT).unwrap();
    let mut out = Vec::new();
    assert_eq!(client.open(&mut out), Ok(1));
    assert_eq!(client.open(&mut out), Ok(3));
    assert_eq!(out, joined(&[OPEN_1, OPEN_3]));

    let mut server = Session::server(Config::DEFAULT).unwrap();
    let (result, events, reply) = feed(&mut server, OPEN_1);
    assert_eq!(result, Ok(()));
    assert_eq!(events, vec![Event::Opened { stream: 1 }]);
    assert_eq!(reply.as_slice(), ACK_1);
    let mut out = Vec::new();
    assert_eq!(server.open(&mut out), Ok(2));
    assert_eq!(out.as_slice(), OPEN_2);

    let (result, events, reply) = feed(&mut client, &joined(&[ACK_1, OPEN_2]));
    assert_eq!(result, Ok(()));
    assert_eq!(events, vec![Event::Acknowledged { stream: 1 }, Event::Opened { stream: 2 }]);
    assert_eq!(reply.as_slice(), ACK_2);
}

#[test]
fn large_windows_are_advertised_on_open_and_accept() {
    let mut client = Session::client(LARGE).unwrap();
    let mut out = Vec::new();
    client.open(&mut out).unwrap();
    assert_eq!(out.as_slice(), OPEN_1_LARGE);
    let mut server = Session::server(LARGE).unwrap();
    let (_, _, reply) = feed(&mut server, OPEN_1_LARGE);
    assert_eq!(reply.as_slice(), ACK_1_LARGE);
    assert_eq!(server.send_window(1), Some(1024 * 1024));
    let (_, events, _) = feed(&mut client, ACK_1_LARGE);
    assert_eq!(events, vec![Event::Acknowledged { stream: 1 }, Event::Writable { stream: 1 }]);
    assert_eq!(client.send_window(1), Some(1024 * 1024));
    assert_eq!(Session::client(Config { receive_window: DEFAULT_WINDOW - 1, max_streams: 1, send_frame_bytes: 1 }).err(), Some(Error::InvalidConfig));
}

#[test]
fn data_is_framed_split_and_delivered_as_spans() {
    let mut client = Session::client(Config::DEFAULT).unwrap();
    let mut out = Vec::new();
    client.open(&mut out).unwrap();
    out.clear();
    assert_eq!(client.send(1, HELLO_BODY, &mut out), Ok(HELLO_BODY.len()));
    assert_eq!(out.as_slice(), DATA_1_HELLO);
    out.clear();
    assert_eq!(client.send(1, BLOCK_BODY, &mut out), Ok(BLOCK_BODY.len()));
    assert_eq!(out.as_slice(), DATA_1_BLOCK_SPLIT);
    assert_eq!(client.send_window(1), Some(DEFAULT_WINDOW - (HELLO_BODY.len() + BLOCK_BODY.len()) as u32));

    for chunk in [1usize, 5, 12, 13, 4096, 1 << 20] {
        let mut server = Session::server(Config::DEFAULT).unwrap();
        let wire = joined(&[DATA_1_HELLO_SYN, DATA_1_BLOCK_SPLIT, FIN_1]);
        let mut received = Vec::new();
        let mut replies = Vec::new();
        let mut closed = false;
        let mut at = 0;
        while at < wire.len() {
            let end = if at + chunk < wire.len() { at + chunk } else { wire.len() };
            let mut events = Vec::new();
            server.receive(&wire[at..end], &mut events, &mut replies).unwrap();
            for event in events {
                match event {
                    Event::Data { stream, start, end } => {
                        assert_eq!(stream, 1);
                        assert!(!closed);
                        received.extend_from_slice(&wire[at + start..at + end]);
                    }
                    Event::RemoteClosed { stream } => {
                        assert_eq!(stream, 1);
                        closed = true;
                    }
                    Event::Opened { stream } => assert_eq!(stream, 1),
                    other => panic!("{:?}", other),
                }
            }
            at = end;
        }
        assert!(closed);
        assert_eq!(received, joined(&[HELLO_BODY, BLOCK_BODY]));
        assert_eq!(replies.as_slice(), ACK_1);
    }
}

#[test]
fn receive_window_is_credited_at_half_and_enforced() {
    let mut server = Session::server(Config::DEFAULT).unwrap();
    accept_first_stream(&mut server);
    let body = vec![0x5au8; (DEFAULT_WINDOW / 2) as usize];
    let (result, events, reply) = feed(&mut server, &joined(&[DATA_1_HALF_WINDOW_HEADER, &body[0..body.len() - 1]]));
    assert_eq!(result, Ok(()));
    assert_eq!(events.len(), 1);
    assert!(reply.is_empty());
    let (result, _, reply) = feed(&mut server, &body[0..1]);
    assert_eq!(result, Ok(()));
    assert_eq!(reply.as_slice(), WINDOW_1_HALF);
    let (result, _, reply) = feed(&mut server, DATA_1_FULL_WINDOW_HEADER);
    assert_eq!(result, Ok(()));
    assert!(reply.is_empty());

    let mut strict = Session::server(Config::DEFAULT).unwrap();
    accept_first_stream(&mut strict);
    let (result, _, reply) = feed(&mut strict, DATA_1_OVER_WINDOW_HEADER);
    assert_eq!(result, Err(Error::ReceiveWindowExceeded));
    assert_eq!(reply.as_slice(), GO_AWAY_PROTOCOL_ERROR_FRAME);
    assert_eq!(feed(&mut strict, OPEN_3).0, Err(Error::SessionFailed));

    let mut refilled = Session::server(Config::DEFAULT).unwrap();
    accept_first_stream(&mut refilled);
    let full = vec![0u8; DEFAULT_WINDOW as usize];
    for _ in 0..3 {
        let (result, events, reply) = feed(&mut refilled, &joined(&[DATA_1_FULL_WINDOW_HEADER, &full]));
        assert_eq!(result, Ok(()));
        assert_eq!(events, vec![Event::Data { stream: 1, start: 12, end: 12 + full.len() }]);
        assert_eq!(&reply[0..8], &WINDOW_1_HALF[0..8]);
        assert_eq!(&reply[8..12], &DEFAULT_WINDOW.to_be_bytes());
    }
    let (result, _, _) = feed(&mut refilled, &joined(&[DATA_1_ONE_BYTE, DATA_1_FULL_WINDOW_HEADER]));
    assert_eq!(result, Err(Error::ReceiveWindowExceeded));
}

#[test]
fn send_stops_at_the_peer_window_and_resumes_after_an_update() {
    let mut client = Session::client(Config::DEFAULT).unwrap();
    let mut out = Vec::new();
    client.open(&mut out).unwrap();
    let payload = vec![7u8; DEFAULT_WINDOW as usize + 1000];
    assert_eq!(client.send(1, &payload, &mut out), Ok(DEFAULT_WINDOW as usize));
    assert_eq!(client.send(1, &payload[DEFAULT_WINDOW as usize..], &mut out), Ok(0));
    let (result, events, _) = feed(&mut client, WINDOW_1_HALF);
    assert_eq!(result, Ok(()));
    assert_eq!(events, vec![Event::Writable { stream: 1 }]);
    assert_eq!(client.send(1, &payload[DEFAULT_WINDOW as usize..], &mut out), Ok(1000));
    assert_eq!(client.send_window(1), Some(DEFAULT_WINDOW / 2 - 1000));
    let (result, _, reply) = feed(&mut client, WINDOW_1_MAX);
    assert_eq!(result, Err(Error::SendWindowOverflow));
    assert_eq!(reply.as_slice(), GO_AWAY_PROTOCOL_ERROR_FRAME);
}

#[test]
fn close_and_reset_follow_the_half_close_rules() {
    let mut client = Session::client(Config::DEFAULT).unwrap();
    let mut out = Vec::new();
    client.open(&mut out).unwrap();
    out.clear();
    client.close(1, &mut out).unwrap();
    assert_eq!(out.as_slice(), FIN_1);
    assert_eq!(client.send(1, HELLO_BODY, &mut out), Err(Error::StreamClosed));
    assert_eq!(client.close(1, &mut out), Err(Error::StreamClosed));
    let (_, events, _) = feed(&mut client, DATA_1_HELLO_FIN);
    assert_eq!(events, vec![Event::Data { stream: 1, start: 12, end: 12 + HELLO_BODY.len() }, Event::RemoteClosed { stream: 1 }]);
    assert_eq!(client.stream_count(), 0);
    assert_eq!(client.send(1, HELLO_BODY, &mut out), Err(Error::UnknownStream));

    let mut resetting = Session::client(Config::DEFAULT).unwrap();
    out.clear();
    resetting.open(&mut out).unwrap();
    resetting.open(&mut out).unwrap();
    out.clear();
    resetting.reset(3, &mut out).unwrap();
    assert_eq!(out.as_slice(), RST_3);
    assert_eq!(resetting.stream_count(), 1);
    let (result, events, reply) = feed(&mut resetting, &joined(&[FIN_1_WINDOW_UPDATE, RST_1, DATA_1_HELLO, DATA_9_HELLO]));
    assert_eq!(result, Ok(()));
    assert_eq!(events, vec![Event::RemoteClosed { stream: 1 }, Event::Reset { stream: 1 }]);
    assert!(reply.is_empty());
    assert_eq!(resetting.stream_count(), 0);
}

#[test]
fn data_after_remote_close_is_not_delivered() {
    let mut server = Session::server(Config::DEFAULT).unwrap();
    let (result, events, _) = feed(&mut server, &joined(&[OPEN_1, FIN_1, DATA_1_HELLO]));
    assert_eq!(result, Ok(()));
    assert_eq!(events, vec![Event::Opened { stream: 1 }, Event::RemoteClosed { stream: 1 }]);
}

#[test]
fn ping_and_go_away_are_handled_at_session_level() {
    let mut server = Session::server(Config::DEFAULT).unwrap();
    let (_, events, reply) = feed(&mut server, PING_REQUEST);
    assert!(events.is_empty());
    assert_eq!(reply.as_slice(), PING_RESPONSE);
    let mut out = Vec::new();
    server.ping(0xdead_beef, &mut out).unwrap();
    assert_eq!(out.as_slice(), PING_REQUEST);
    let (_, events, reply) = feed(&mut server, PING_RESPONSE);
    assert_eq!(events, vec![Event::Pong { opaque: 0xdead_beef }]);
    assert!(reply.is_empty());

    let (_, events, _) = feed(&mut server, GO_AWAY_NORMAL_FRAME);
    assert_eq!(events, vec![Event::GoAway { code: 0 }]);
    assert_eq!(server.open(&mut out), Err(Error::GoingAway));

    let mut leaving = Session::server(Config::DEFAULT).unwrap();
    out.clear();
    leaving.go_away(GO_AWAY_NORMAL, &mut out).unwrap();
    assert_eq!(out.as_slice(), GO_AWAY_NORMAL_FRAME);
    let (result, events, reply) = feed(&mut leaving, OPEN_1);
    assert_eq!(result, Ok(()));
    assert!(events.is_empty());
    assert_eq!(reply.as_slice(), RST_1);
}

#[test]
fn protocol_violations_fail_the_session() {
    let violations: &[(&[u8], Error)] = &[
        (BAD_VERSION, Error::UnsupportedVersion),
        (BAD_TYPE, Error::UnknownFrameType),
        (DATA_0_HELLO, Error::InvalidStreamId),
        (OPEN_2, Error::InvalidStreamId),
    ];
    for case in violations {
        let mut server = Session::server(Config::DEFAULT).unwrap();
        let (result, events, reply) = feed(&mut server, case.0);
        assert_eq!(result, Err(case.1));
        assert!(events.is_empty());
        assert_eq!(reply.as_slice(), GO_AWAY_PROTOCOL_ERROR_FRAME);
        let mut out = Vec::new();
        assert_eq!(server.open(&mut out), Err(Error::SessionFailed));
    }
    let mut server = Session::server(Config::DEFAULT).unwrap();
    assert_eq!(feed(&mut server, &joined(&[OPEN_1, OPEN_1])).0, Err(Error::StreamAlreadyOpen));
    let mut client = Session::client(Config::DEFAULT).unwrap();
    assert_eq!(feed(&mut client, OPEN_1).0, Err(Error::InvalidStreamId));
}

#[test]
fn stream_limit_refuses_with_reset() {
    let mut server = Session::server(Config { receive_window: DEFAULT_WINDOW, max_streams: 1, send_frame_bytes: 1024 }).unwrap();
    let (result, events, reply) = feed(&mut server, &joined(&[OPEN_1, OPEN_3]));
    assert_eq!(result, Ok(()));
    assert_eq!(events, vec![Event::Opened { stream: 1 }]);
    assert_eq!(reply, joined(&[ACK_1, RST_3]));
    let mut out = Vec::new();
    assert_eq!(server.open(&mut out), Err(Error::TooManyStreams));
}

fn transfer(client_config: Config, server_config: Config, total: usize, chunk: usize) {
    let mut client = Session::client(client_config).unwrap();
    let mut server = Session::server(server_config).unwrap();
    let mut payload = Vec::new();
    let mut state: u32 = 0x1234_5678;
    for _ in 0..total {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        payload.push((state >> 24) as u8);
    }
    let mut to_server = Vec::new();
    let mut to_client = Vec::new();
    let stream = client.open(&mut to_server).unwrap();
    let mut sent = 0;
    let mut received = Vec::new();
    let mut echoed = Vec::new();
    let mut echo_backlog: Vec<u8> = Vec::new();
    let mut rounds = 0;
    while echoed.len() < total {
        rounds += 1;
        assert!(rounds < 1_000_000);
        sent += client.send(stream, &payload[sent..], &mut to_server).unwrap();
        let take = if chunk < to_server.len() { chunk } else { to_server.len() };
        let rest = to_server.split_off(take);
        let mut events = Vec::new();
        server.receive(&to_server, &mut events, &mut to_client).unwrap();
        for event in events {
            if let Event::Data { start, end, .. } = event {
                received.extend_from_slice(&to_server[start..end]);
                echo_backlog.extend_from_slice(&to_server[start..end]);
            }
        }
        to_server = rest;
        let accepted = server.send(stream, &echo_backlog, &mut to_client).unwrap();
        echo_backlog = echo_backlog.split_off(accepted);
        let take = if chunk < to_client.len() { chunk } else { to_client.len() };
        let rest = to_client.split_off(take);
        let mut events = Vec::new();
        client.receive(&to_client, &mut events, &mut to_server).unwrap();
        for event in events {
            if let Event::Data { start, end, .. } = event {
                echoed.extend_from_slice(&to_client[start..end]);
            }
        }
        to_client = rest;
    }
    assert_eq!(received, payload);
    assert_eq!(echoed, payload);
}

#[test]
fn two_sessions_echo_more_than_a_window_under_flow_control() {
    transfer(Config::DEFAULT, Config::DEFAULT, 900_000, 70_001);
    transfer(Config::DEFAULT, LARGE, 900_000, 1_000_003);
    transfer(LARGE, Config::DEFAULT, 3_000_000, 333_333);
    transfer(Config::DEFAULT, Config::DEFAULT, 300_000, 17);
}
