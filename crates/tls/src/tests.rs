use crate::Client;
use crate::Error;
use crate::hello::Reader;
use crate::hello::client_hello;
use crate::record::*;
use crate::schedule::*;
use crate::vectors::*;
use sha256::sha256;

const ALL: usize = usize::MAX;

fn feed(client: &mut Client, bytes: &[u8], at_once: usize) -> Result<Vec<u8>, Error> {
    let mut plain = Vec::new();
    for part in bytes.chunks(at_once) {
        client.receive(part, &mut plain)?;
    }
    Ok(plain)
}

fn numbers(count: usize) -> Vec<u8> {
    (0..count).map(|at| at as u8).collect()
}

#[test]
fn the_published_exchanges_come_out_byte_for_byte() {
    for at_once in [1, 7, 100, ALL] {
        let mut client = Client::greeting(PLAIN_HELLO.to_vec(), &[], &PLAIN_SECRET);
        let (served, last) = PLAIN_FROM_SERVER.split_at(PLAIN_FROM_SERVER.len() - 24);
        let plain = feed(&mut client, served, at_once).unwrap();
        assert_eq!(plain, numbers(50));
        assert!(client.is_open());
        client.send(numbers(50).as_slice());
        let mut twin = Client::greeting(PLAIN_HELLO.to_vec(), &[], &PLAIN_SECRET);
        client.close();
        assert_eq!(client.take_output(), PLAIN_FROM_CLIENT);
        assert_eq!(feed(&mut twin, PLAIN_FROM_SERVER.as_slice(), at_once).unwrap(), numbers(50));
        assert!(twin.is_closed() && last.len() == 24);

        let session = &COMPATIBLE_HELLO[39..71];
        let mut client = Client::greeting(COMPATIBLE_HELLO.to_vec(), session, &COMPATIBLE_SECRET);
        assert_eq!(feed(&mut client, &COMPATIBLE_FROM_SERVER[..COMPATIBLE_FROM_SERVER.len() - 24], at_once), Ok(Vec::new()));
        client.close();
        assert_eq!(client.take_output(), COMPATIBLE_FROM_CLIENT);
    }
}

#[test]
fn any_changed_byte_of_a_handshake_is_noticed() {
    let end = 95 + 679;
    let mut refused = [0usize; 4];
    for at in 0..end {
        for change in [1u8, 0x80] {
            let mut served = PLAIN_FROM_SERVER[..end].to_vec();
            served[at] ^= change;
            let mut client = Client::greeting(PLAIN_HELLO.to_vec(), &[], &PLAIN_SECRET);
            client.take_output();
            match feed(&mut client, served.as_slice(), ALL) {
                Err(Error::AuthenticationFailed) => refused[0] += 1,
                Err(_) => refused[1] += 1,
                Ok(_) if !client.is_open() => refused[2] += 1,
                Ok(_) => {
                    assert_eq!(at, 2, "byte {at} changed and nobody noticed");
                    refused[3] += 1;
                }
            }
            assert!(client.is_open() || client.take_output().is_empty());
        }
    }
    assert!(refused[0] > 1300 && refused[1] > 30 && refused[2] >= 2 && refused[3] == 2, "{refused:?}");
}

struct Server {
    suite: Suite,
    session: Vec<u8>,
    transcript: Vec<u8>,
    handshake: [u8; 32],
    writing: Traffic,
    reading: Traffic,
    out: Vec<u8>,
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut whole = vec![kind, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    whole.extend_from_slice(body);
    whole
}

fn greeting_of(session: &[u8], suite: u16, version: [u8; 2], share: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7u8; 32]);
    body.push(session.len() as u8);
    body.extend_from_slice(session);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&[0, 46, 0, 43, 0, 2, version[0], version[1], 0, 51, 0, 36, 0, 29, 0, 32]);
    body.extend_from_slice(share);
    message(2, body.as_slice())
}

impl Server {
    fn greet(hello_record: &[u8], suite: Suite) -> Server {
        let hello = &hello_record[HEADER_BYTES..];
        let public = &hello[hello.len() - 32..];
        let session = hello[39..71].to_vec();
        let secret = [0x41u8; 32];
        let mut theirs = [0u8; 32];
        theirs.copy_from_slice(public);
        let shared = x25519::shared_secret(&secret, &theirs).unwrap();
        let code = if suite == Suite::Aes128Gcm { 0x1301 } else { 0x1303 };
        let greeting = greeting_of(session.as_slice(), code, [3, 4], &x25519::public_key(&secret));
        let mut transcript = hello.to_vec();
        transcript.extend_from_slice(greeting.as_slice());
        let handshake = handshake_secret(&shared);
        let seen = sha256(transcript.as_slice());
        let mut out = Vec::new();
        put_record(HANDSHAKE, greeting.as_slice(), &mut out);
        put_record(CHANGE_CIPHER_SPEC, &[1], &mut out);
        let writing = Traffic::new(suite, derived(&handshake, b"s hs traffic", &seen));
        let reading = Traffic::new(suite, derived(&handshake, b"c hs traffic", &seen));
        Server { suite, session, transcript, handshake, writing, reading, out }
    }

    fn say(&mut self, messages: &[Vec<u8>], piece: usize) {
        let joined = messages.concat();
        for part in joined.chunks(piece) {
            self.writing.seal(HANDSHAKE, part, &mut self.out).unwrap();
        }
        self.transcript.extend_from_slice(joined.as_slice());
    }

    fn certificate(&mut self, request: bool, piece: usize) {
        let mut messages = vec![message(8, &[0, 0])];
        if request {
            messages.push(message(13, &[0, 0, 0]));
        }
        messages.push(message(11, numbers(3000).as_slice()));
        messages.push(message(15, numbers(70).as_slice()));
        self.say(messages.as_slice(), piece);
    }

    fn finish(&mut self, piece: usize) -> [u8; 32] {
        let proof = finished(&self.writing.secret, &sha256(self.transcript.as_slice()));
        self.say(&[message(20, &proof)], piece);
        let served = sha256(self.transcript.as_slice());
        self.writing = Traffic::new(self.suite, derived(&master_secret(&self.handshake), b"s ap traffic", &served));
        served
    }

    fn unseal(&mut self, record: &mut [u8]) -> (u8, Vec<u8>) {
        let (head, body) = record.split_at_mut(HEADER_BYTES);
        let (kind, length) = self.reading.open(head, body).unwrap();
        (kind, body[..length].to_vec())
    }
}

fn records(mut bytes: Vec<u8>) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    while !bytes.is_empty() {
        let length = HEADER_BYTES + (bytes[3] as usize) * 256 + bytes[4] as usize;
        let rest = bytes.split_off(length);
        records.push(bytes);
        bytes = rest;
    }
    records
}

fn started(suite: Suite) -> (Client, Server) {
    let mut client = Client::without_identity_check(b"beacon.example", &[1; 32], &[2; 32], &[3; 32]);
    let hello = client.take_output();
    assert_eq!(hello[..3], [HANDSHAKE, 3, 1]);
    let server = Server::greet(hello.as_slice(), suite);
    (client, server)
}

#[test]
fn both_ciphers_carry_data_through_split_messages_and_new_keys() {
    for suite in [Suite::Aes128Gcm, Suite::ChaCha20Poly1305] {
        for (piece, request) in [(1usize, false), (33, true), (MAX_PLAIN_BYTES, false), (MAX_PLAIN_BYTES, true)] {
            let (mut client, mut server) = started(suite);
            client.send(b"asked before the door was open");
            server.certificate(request, piece);
            let served = server.finish(ALL);
            assert_eq!(feed(&mut client, std::mem::take(&mut server.out).as_slice(), 997), Ok(Vec::new()));
            assert!(client.is_open());

            let mut sent = records(client.take_output());
            assert_eq!(sent.remove(0), [CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
            if request {
                let (kind, none) = server.unseal(&mut sent.remove(0));
                assert_eq!((kind, none.as_slice()), (HANDSHAKE, [11, 0, 0, 4, 0, 0, 0, 0].as_slice()));
                server.transcript.extend_from_slice(none.as_slice());
            }
            let proof = finished(&server.reading.secret, &sha256(server.transcript.as_slice()));
            assert_eq!(server.unseal(&mut sent.remove(0)), (HANDSHAKE, message(20, &proof)));
            server.reading = Traffic::new(suite, derived(&master_secret(&server.handshake), b"c ap traffic", &served));
            assert_eq!(server.unseal(&mut sent.remove(0)), (APPLICATION_DATA, b"asked before the door was open".to_vec()));
            assert!(sent.is_empty());

            let mut expected = Vec::new();
            for round in 0..4u8 {
                for length in [0usize, 1, 5000, MAX_PLAIN_BYTES] {
                    let data: Vec<u8> = (0..length).map(|at| (at / 3) as u8 ^ round).collect();
                    server.writing.seal(APPLICATION_DATA, data.as_slice(), &mut server.out).unwrap();
                    expected.extend_from_slice(data.as_slice());
                }
                server.writing.seal(HANDSHAKE, &message(4, &[9; 40]), &mut server.out).unwrap();
                server.writing.seal(HANDSHAKE, &message(24, &[round % 2]), &mut server.out).unwrap();
                server.writing = server.writing.next();
            }
            assert_eq!(feed(&mut client, std::mem::take(&mut server.out).as_slice(), 4001), Ok(expected));

            let long = numbers(2 * MAX_PLAIN_BYTES + 1);
            client.send(long.as_slice());
            client.close();
            let mut heard = Vec::new();
            let mut kinds = Vec::new();
            for mut record in records(client.take_output()) {
                let (kind, content) = server.unseal(&mut record);
                kinds.push(kind);
                match kind {
                    HANDSHAKE => {
                        assert_eq!(content, message(24, &[0]));
                        server.reading = server.reading.next();
                    }
                    APPLICATION_DATA => heard.extend_from_slice(content.as_slice()),
                    _ => assert_eq!(content, [1, 0]),
                }
            }
            assert_eq!(kinds, [22, 22, 23, 23, 23, 21]);
            assert!(heard == long && client.is_closed());
        }
    }
}

#[test]
fn a_server_that_breaks_the_order_is_refused() {
    type Script = fn(&mut Server);
    let scripts: [(Script, Error); 13] = [
        (|server| server.say(&[message(11, &[0; 9])], ALL), Error::Unexpected),
        (|server| { server.say(&[message(8, &[0, 0]), message(15, &[0; 9])], ALL) }, Error::Unexpected),
        (|server| { server.say(&[message(8, &[0, 0]), message(13, &[0; 3]), message(13, &[0; 3])], ALL) }, Error::Unexpected),
        (|server| { server.certificate(false, ALL); server.say(&[message(20, &[5; 32])], ALL) }, Error::AuthenticationFailed),
        (|server| { server.certificate(false, ALL); server.say(&[message(20, &[5; 31])], ALL) }, Error::AuthenticationFailed),
        (|server| server.writing.seal(APPLICATION_DATA, b"early", &mut server.out).unwrap(), Error::Unexpected),
        (|server| { server.certificate(false, ALL); server.finish(ALL); server.writing.seal(HANDSHAKE, &message(8, &[0, 0]), &mut server.out).unwrap() }, Error::Unexpected),
        (|server| { server.certificate(false, ALL); server.finish(ALL); server.writing.seal(HANDSHAKE, &message(24, &[2]), &mut server.out).unwrap() }, Error::Malformed),
        (|server| { server.certificate(false, ALL); server.finish(ALL); server.writing.seal(HANDSHAKE, &[message(24, &[0]), message(4, &[])].concat(), &mut server.out).unwrap() }, Error::Unexpected),
        (|server| { server.certificate(false, ALL); server.finish(ALL); put_record(CHANGE_CIPHER_SPEC, &[1], &mut server.out) }, Error::Unexpected),
        (|server| { server.writing.seal(HANDSHAKE, &[8, 0], &mut server.out).unwrap(); server.writing.seal(ALERT, &[2, 40], &mut server.out).unwrap() }, Error::Unexpected),
        (|server| server.writing.seal(ALERT, &[2, 40], &mut server.out).unwrap(), Error::Alert(40)),
        (|server| server.say(&[vec![8, 3, 0, 0]], ALL), Error::TooLong),
    ];
    for (at, (script, fault)) in scripts.into_iter().enumerate() {
        let (mut client, mut server) = started(Suite::Aes128Gcm);
        script(&mut server);
        assert_eq!(feed(&mut client, server.out.as_slice(), ALL), Err(fault), "script {at}");
        assert_eq!(client.receive(&[], &mut Vec::new()), Err(fault));
    }
}

#[test]
fn an_answer_this_client_cannot_use_is_refused() {
    let share = x25519::public_key(&[0x41; 32]);
    let session = [2u8; 32];
    let mut again = greeting_of(&session, 0x1301, [3, 4], &share);
    again[6..38].copy_from_slice(&[
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
        0xc8, 0xa8, 0x33, 0x9c,
    ]);
    let whole = greeting_of(&session, 0x1301, [3, 4], &share);
    let mut old = whole[4..whole.len() - 48].to_vec();
    old.extend_from_slice(&[0, 0]);
    let cases = [
        (again, Error::NothingInCommon),
        (message(2, old.as_slice()), Error::NothingInCommon),
        (greeting_of(&session, 0x1301, [3, 3], &share), Error::NothingInCommon),
        (greeting_of(&session, 0x1302, [3, 4], &share), Error::Unexpected),
        (greeting_of(&[3; 32], 0x1301, [3, 4], &share), Error::Unexpected),
        (greeting_of(&session, 0x1301, [3, 4], &[0; 32]), Error::NothingInCommon),
        (greeting_of(&session, 0x1301, [3, 4], &share[..31]), Error::Malformed),
    ];
    for (at, (greeting, fault)) in cases.into_iter().enumerate() {
        let mut client = Client::without_identity_check(b"beacon.example", &[1; 32], &session, &[3; 32]);
        let mut served = Vec::new();
        put_record(HANDSHAKE, greeting.as_slice(), &mut served);
        assert_eq!(feed(&mut client, served.as_slice(), ALL), Err(fault), "case {at}");
    }
    let mut client = Client::without_identity_check(b"beacon.example", &[1; 32], &session, &[3; 32]);
    assert_eq!(feed(&mut client, b"HTTP/1.1 400 Bad Request\r\n\r\n", ALL), Err(Error::Malformed));
    let mut client = Client::without_identity_check(b"beacon.example", &[1; 32], &session, &[3; 32]);
    assert_eq!(feed(&mut client, &[22, 3, 3, 0x41, 1], ALL), Err(Error::TooLong));
}

#[test]
fn a_hello_names_the_host_unless_it_is_an_address() {
    for (host, named) in [(b"beacon.example".as_slice(), true), (b"127.0.0.1", false), (b"[::1]", false), (b"a b.example", false), (b"", false)] {
        let hello = client_hello(host, &[1; 32], &[2; 32], &[3; 32]);
        let mut reader = Reader::new(&hello[4..]);
        assert_eq!(hello.len() - 4, (hello[2] as usize) << 8 | hello[3] as usize);
        assert_eq!((reader.short(), reader.take(32), reader.byte()), (Ok(0x303), Ok([1u8; 32].as_slice()), Ok(32)));
        reader.take(32).unwrap();
        let suites = reader.short().unwrap() as usize;
        reader.take(suites).unwrap();
        assert_eq!(reader.short(), Ok(0x100));
        let length = reader.short().unwrap() as usize;
        let mut extensions = Reader::new(reader.take(length).unwrap());
        reader.end().unwrap();
        let mut kinds = Vec::new();
        while !extensions.is_empty() {
            kinds.push(extensions.short().unwrap());
            let length = extensions.short().unwrap() as usize;
            let value = extensions.take(length).unwrap();
            if kinds.last() == Some(&0) {
                assert_eq!(value[5..], *host);
                assert_eq!(value[..5], [0, host.len() as u8 + 3, 0, 0, host.len() as u8]);
            }
        }
        assert_eq!(kinds, if named { vec![0, 10, 13, 16, 43, 51] } else { vec![10, 13, 16, 43, 51] });
    }
}

#[test]
fn recorded_openssl_servers_are_understood() {
    for (served, heard, updates) in [(OPENSSL_CHACHA_WITH_NEW_KEYS.as_slice(), b"one\ntwo\nthree\n".as_slice(), 2), (&OPENSSL_AES_WITH_REQUEST, b"one\n", 0)] {
        for at_once in [1, 50, ALL] {
            let mut client = Client::without_identity_check(b"localhost", &[1; 32], &[2; 32], &[3; 32]);
            assert_eq!(feed(&mut client, served, at_once).unwrap(), heard);
            let sent = records(client.take_output());
            assert_eq!(sent.len(), 3 + updates + (updates == 0) as usize);
        }
    }
}

#[test]
fn whatever_a_server_says_behind_the_cipher_is_refused_or_understood() {
    let mut state = 0x5eed_u64;
    let mut next = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 20) as usize % below
    };
    let mut seen = [0usize; 3];
    for round in 0..3000 {
        let (mut client, mut server) = started(Suite::ChaCha20Poly1305);
        let greeted = round % 2 == 0;
        if greeted {
            server.certificate(false, ALL);
            server.finish(ALL);
        }
        for _ in 0..1 + next(6) {
            let kinds = [8, 13, 11, 15, 20, 4, 24, 1, 0, 255];
            let body: Vec<u8> = (0..next(40)).map(|_| [0, 1, 2, next(256) as u8][next(4)]).collect();
            let mut content = if next(4) == 0 { body } else { message(kinds[next(kinds.len())], body.as_slice()) };
            if next(8) == 0 {
                content.truncate(next(content.len() + 1));
            }
            server.writing.seal([HANDSHAKE, HANDSHAKE, HANDSHAKE, ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, 0][next(7)], content.as_slice(), &mut server.out).unwrap();
        }
        let whole = feed(&mut client, server.out.as_slice(), ALL);
        seen[if whole.is_err() { 0 } else if client.is_open() { 1 } else { 2 }] += 1;
        assert!(greeted || !client.is_open());
    }
    assert!(seen[0] > 2000 && seen[1] > 20 && seen[2] > 20, "{seen:?}");
}
