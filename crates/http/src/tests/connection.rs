use crate::{write_request, Chunk, Connection, Cors, Desk, Policy, Scope, Submitted, Transport, DEFAULT_LIMITS};

struct Same {
    asked: usize,
}

impl Desk for Same {
    fn submit(&mut self, _client: u64, _scope: Scope, _transport: Transport, body: &[u8]) -> Submitted {
        self.asked += 1;
        Submitted::Now(vec![Chunk::Owned(body.to_vec())])
    }
}

fn post(body: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    write_request(&mut out, b"POST", b"/", b"localhost", &[], body);
    out
}

#[test]
fn an_advance_past_what_is_pending_stops_at_its_end() {
    let policy = Policy::public(DEFAULT_LIMITS);
    let mut desk = Same { asked: 0 };
    let mut connection = Connection::new(1);
    let large = vec![b'7'; 100_000];
    let mut wire = post(b"first");
    wire.extend_from_slice(post(large.as_slice()).as_slice());
    connection.receive(&mut desk, &policy, 0, wire.as_slice());
    assert!(desk.asked == 2);
    let queued = connection.held_bytes();
    assert!(queued > 100_000);
    let first = connection.pending().len();
    assert!(first > 0 && first < queued);
    connection.advance(usize::MAX);
    assert!(connection.held_bytes() == queued - first);
    let second = connection.pending().to_vec();
    assert!(second.len() == queued - first && second.as_slice() == large.as_slice());
    connection.advance(second.len() - 1);
    assert!(connection.pending() == b"7" && connection.held_bytes() == 1);
    connection.advance(usize::MAX);
    assert!(connection.pending().is_empty() && connection.held_bytes() == 0 && connection.progress() == 3);
    connection.advance(1);
    assert!(connection.pending().is_empty() && connection.held_bytes() == 0 && connection.progress() == 3);
}

#[test]
fn an_origin_is_printable_and_at_most_256_bytes() {
    assert_eq!(Cors::from_origin(b""), Some(Cors::Off));
    assert_eq!(Cors::from_origin(b"*"), Some(Cors::Any));
    assert_eq!(Cors::from_origin(&[b'a'; 256]), Some(Cors::Origin(vec![b'a'; 256])));
    assert!(Cors::from_origin(&[b'a'; 257]).is_none() && Cors::from_origin(b"https://a b").is_none());
}
