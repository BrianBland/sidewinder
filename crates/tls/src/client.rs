use crate::Error;
use crate::hello::Reader;
use crate::hello::client_hello;
use crate::hello::server_hello;
use crate::record::ALERT;
use crate::record::APPLICATION_DATA;
use crate::record::CHANGE_CIPHER_SPEC;
use crate::record::HANDSHAKE;
use crate::record::HEADER_BYTES;
use crate::record::MAX_PLAIN_BYTES;
use crate::record::MAX_SEALED_BYTES;
use crate::record::Suite;
use crate::record::Traffic;
use crate::record::put_record;
use crate::schedule::derived;
use crate::schedule::finished;
use crate::schedule::handshake_secret;
use crate::schedule::master_secret;
use sha256::sha256;

const MAX_MESSAGE_BYTES: usize = 1 << 17;

const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const KEY_UPDATE: u8 = 24;

const CLOSE_NOTIFY: u8 = 0;
const WARNING: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Hello,
    Extensions,
    Certificate,
    Signature,
    Finished,
    Open,
    Closed,
}

pub struct Client {
    stage: Stage,
    fault: Option<Error>,
    secret: [u8; 32],
    session: Vec<u8>,
    transcript: Vec<u8>,
    suite: Suite,
    handshake: [u8; 32],
    reading: Option<Traffic>,
    writing: Option<Traffic>,
    asked: bool,
    input: Vec<u8>,
    messages: Vec<u8>,
    waiting: Vec<u8>,
    output: Vec<u8>,
}

fn equal(left: &[u8], right: &[u8; 32]) -> bool {
    left.len() == 32 && left.iter().zip(right).fold(0u8, |seen, (left, right)| seen | (left ^ right)) == 0
}

impl Client {
    pub fn without_identity_check(host: &[u8], random: &[u8; 32], session: &[u8; 32], secret: &[u8; 32]) -> Client {
        let hello = client_hello(host, random, session, &x25519::public_key(secret));
        Client::greeting(hello, session, secret)
    }

    pub(crate) fn greeting(hello: Vec<u8>, session: &[u8], secret: &[u8; 32]) -> Client {
        let mut output = Vec::new();
        put_record(HANDSHAKE, hello.as_slice(), &mut output);
        output[2] = 1;
        Client {
            stage: Stage::Hello,
            fault: None,
            secret: *secret,
            session: session.to_vec(),
            transcript: hello,
            suite: Suite::Aes128Gcm,
            handshake: [0u8; 32],
            reading: None,
            writing: None,
            asked: false,
            input: Vec::new(),
            messages: Vec::new(),
            waiting: Vec::new(),
            output,
        }
    }

    pub fn is_open(&self) -> bool {
        self.stage == Stage::Open
    }

    pub fn is_closed(&self) -> bool {
        self.stage == Stage::Closed
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    pub fn send(&mut self, plain: &[u8]) {
        match (&mut self.writing, self.stage) {
            (Some(writing), Stage::Open) => {
                for part in plain.chunks(MAX_PLAIN_BYTES) {
                    if writing.seal(APPLICATION_DATA, part, &mut self.output).is_err() {
                        self.stage = Stage::Closed;
                        return;
                    }
                }
            }
            (_, Stage::Closed) => {}
            _ => self.waiting.extend_from_slice(plain),
        }
    }

    pub fn close(&mut self) {
        if let (Some(writing), Stage::Open) = (&mut self.writing, self.stage) {
            let _ = writing.seal(ALERT, &[WARNING, CLOSE_NOTIFY], &mut self.output);
        }
        self.stage = Stage::Closed;
    }

    pub fn receive(&mut self, bytes: &[u8], plain: &mut Vec<u8>) -> Result<(), Error> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        self.input.extend_from_slice(bytes);
        let mut input = std::mem::take(&mut self.input);
        let outcome = self.records(input.as_mut_slice(), plain);
        match outcome {
            Ok(done) => {
                input.drain(..done);
                self.input = input;
                Ok(())
            }
            Err(fault) => {
                self.fault = Some(fault);
                Err(fault)
            }
        }
    }

    fn records(&mut self, input: &mut [u8], plain: &mut Vec<u8>) -> Result<usize, Error> {
        let mut at = 0;
        while self.stage != Stage::Closed && input.len() - at >= HEADER_BYTES {
            let length = (input[at + 3] as usize) << 8 | input[at + 4] as usize;
            if input[at + 1] != 3 || !(CHANGE_CIPHER_SPEC..=APPLICATION_DATA).contains(&input[at]) {
                return Err(Error::Malformed);
            }
            if length > MAX_SEALED_BYTES {
                return Err(Error::TooLong);
            }
            let start = at + HEADER_BYTES;
            if input.len() - start < length {
                break;
            }
            let (head, body) = input[at..start + length].split_at_mut(HEADER_BYTES);
            self.record(head, body, plain)?;
            at = start + length;
        }
        if self.stage == Stage::Closed { Ok(input.len()) } else { Ok(at) }
    }

    fn record(&mut self, head: &[u8], body: &mut [u8], plain: &mut Vec<u8>) -> Result<(), Error> {
        let kind = head[0];
        if kind == CHANGE_CIPHER_SPEC {
            let harmless = self.stage != Stage::Open && *body == [1];
            return if harmless { Ok(()) } else { Err(Error::Unexpected) };
        }
        let (kind, length) = match &mut self.reading {
            Some(reading) if kind == APPLICATION_DATA => reading.open(head, body)?,
            None if kind != APPLICATION_DATA => (kind, body.len()),
            _ => return Err(Error::Unexpected),
        };
        let content = &body[..length];
        if kind != HANDSHAKE && !self.messages.is_empty() {
            return Err(Error::Unexpected);
        }
        match kind {
            HANDSHAKE if length > 0 => self.handshake_bytes(content),
            APPLICATION_DATA if self.stage == Stage::Open => {
                plain.extend_from_slice(content);
                Ok(())
            }
            ALERT if length == 2 && content[1] == CLOSE_NOTIFY => {
                self.stage = Stage::Closed;
                Ok(())
            }
            ALERT if length == 2 => Err(Error::Alert(content[1])),
            _ => Err(Error::Unexpected),
        }
    }

    fn handshake_bytes(&mut self, content: &[u8]) -> Result<(), Error> {
        self.messages.extend_from_slice(content);
        let mut messages = std::mem::take(&mut self.messages);
        let mut at = 0;
        while messages.len() - at >= 4 {
            let length = (messages[at + 1] as usize) << 16 | (messages[at + 2] as usize) << 8 | messages[at + 3] as usize;
            if length > MAX_MESSAGE_BYTES {
                return Err(Error::TooLong);
            }
            if messages.len() - at - 4 < length {
                break;
            }
            let end = at + 4 + length;
            let new_keys = self.message(messages[at], &messages[at..end])?;
            at = end;
            if new_keys && at < messages.len() {
                return Err(Error::Unexpected);
            }
        }
        messages.drain(..at);
        self.messages = messages;
        Ok(())
    }

    fn message(&mut self, kind: u8, whole: &[u8]) -> Result<bool, Error> {
        let body = &whole[4..];
        match (self.stage, kind) {
            (Stage::Hello, SERVER_HELLO) => {
                let (suite, share) = server_hello(body, self.session.as_slice())?;
                let Some(shared) = x25519::shared_secret(&self.secret, &share) else { return Err(Error::NothingInCommon) };
                self.transcript.extend_from_slice(whole);
                let seen = sha256(self.transcript.as_slice());
                self.suite = suite;
                self.handshake = handshake_secret(&shared);
                self.reading = Some(Traffic::new(suite, derived(&self.handshake, b"s hs traffic", &seen)));
                self.writing = Some(Traffic::new(suite, derived(&self.handshake, b"c hs traffic", &seen)));
                self.stage = Stage::Extensions;
                return Ok(true);
            }
            (Stage::Extensions, ENCRYPTED_EXTENSIONS) => {
                let mut reader = Reader::new(body);
                let length = reader.short()? as usize;
                reader.take(length)?;
                reader.end()?;
                self.stage = Stage::Certificate;
            }
            (Stage::Certificate, CERTIFICATE_REQUEST) if !self.asked => self.asked = true,
            (Stage::Certificate, CERTIFICATE) => self.stage = Stage::Signature,
            (Stage::Signature, CERTIFICATE_VERIFY) => self.stage = Stage::Finished,
            (Stage::Finished, FINISHED) => {
                self.finish(whole)?;
                return Ok(true);
            }
            (Stage::Open, NEW_SESSION_TICKET) => return Ok(false),
            (Stage::Open, KEY_UPDATE) => {
                self.update_keys(body)?;
                return Ok(true);
            }
            _ => return Err(Error::Unexpected),
        }
        self.transcript.extend_from_slice(whole);
        Ok(false)
    }

    fn finish(&mut self, whole: &[u8]) -> Result<(), Error> {
        let (Some(reading), Some(mut writing)) = (&self.reading, self.writing.take()) else { return Err(Error::Unexpected) };
        if !equal(&whole[4..], &finished(&reading.secret, &sha256(self.transcript.as_slice()))) {
            return Err(Error::AuthenticationFailed);
        }
        self.transcript.extend_from_slice(whole);
        let served = sha256(self.transcript.as_slice());

        if !self.session.is_empty() {
            put_record(CHANGE_CIPHER_SPEC, &[1], &mut self.output);
        }
        if self.asked {
            let none = [CERTIFICATE, 0, 0, 4, 0, 0, 0, 0];
            self.transcript.extend_from_slice(&none);
            writing.seal(HANDSHAKE, &none, &mut self.output)?;
        }
        let mut message = vec![FINISHED, 0, 0, 32];
        message.extend_from_slice(&finished(&writing.secret, &sha256(self.transcript.as_slice())));
        writing.seal(HANDSHAKE, message.as_slice(), &mut self.output)?;

        let master = master_secret(&self.handshake);
        self.reading = Some(Traffic::new(self.suite, derived(&master, b"s ap traffic", &served)));
        self.writing = Some(Traffic::new(self.suite, derived(&master, b"c ap traffic", &served)));
        self.transcript = Vec::new();
        self.stage = Stage::Open;
        let waiting = std::mem::take(&mut self.waiting);
        self.send(waiting.as_slice());
        Ok(())
    }

    fn update_keys(&mut self, body: &[u8]) -> Result<(), Error> {
        let (Some(reading), Some(writing)) = (&mut self.reading, &mut self.writing) else { return Err(Error::Unexpected) };
        if *body != [0] && *body != [1] {
            return Err(Error::Malformed);
        }
        *reading = reading.next();
        if *body == [1] {
            writing.seal(HANDSHAKE, &[KEY_UPDATE, 0, 0, 1, 0], &mut self.output)?;
            *writing = writing.next();
        }
        Ok(())
    }
}
