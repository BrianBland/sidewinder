use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const JSON: &[u8] = b"application/json";
pub const BYTES: &[u8] = b"application/octet-stream";
pub const EVENTS: &[u8] = b"text/event-stream";

pub const LIMITS: http::Limits = http::Limits { max_head_bytes: 16 * 1024, max_headers: 64, max_body_bytes: 8 << 20 };
const IDLE: Duration = if cfg!(test) { Duration::from_millis(700) } else { Duration::from_secs(30) };
const WHOLE_REQUEST: Duration = if cfg!(test) { Duration::from_millis(400) } else { Duration::from_secs(20) };
const WRITE: Duration = Duration::from_secs(20);
const QUIET: Duration = Duration::from_secs(10);
const MOST_CONNECTIONS: usize = 512;
const STACK: usize = 1 << 20;
const PIECE: usize = 1 << 20;

pub struct Ask<'a> {
    pub post: bool,
    pub path: &'a [u8],
    pub query: &'a [u8],
    pub accept: Option<&'a [u8]>,
    pub kind: Option<&'a [u8]>,
    pub version: Option<&'a [u8]>,
    pub body: &'a [u8],
}

pub enum Body {
    Whole(Vec<u8>),
    File(File, u64, u64),
    Pieces(Box<dyn FnMut(&mut Vec<u8>) -> bool + Send>),
    Events(Receiver<Arc<Vec<u8>>>),
}

pub struct Reply {
    pub status: u16,
    pub kind: &'static [u8],
    pub headers: Vec<(&'static [u8], Vec<u8>)>,
    pub body: Body,
}

pub trait Desk: Send + Sync + 'static {
    fn answer(&self, ask: &Ask) -> Reply;
    fn refusal(&self, status: u16, message: &str) -> Reply;
}

struct Shared {
    desk: Arc<dyn Desk>,
    stopping: AtomicBool,
    open: AtomicUsize,
}

pub struct Door {
    shared: Arc<Shared>,
    address: SocketAddr,
    door: Option<JoinHandle<()>>,
}

pub fn wants_bytes(accept: Option<&[u8]>) -> bool {
    accept.is_some_and(beaconjson::query::wants_bytes)
}

fn head(out: &mut Vec<u8>, reply: &Reply, length: Option<u64>, keep: bool) {
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(reply.status.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(http::reason_phrase(reply.status));
    out.extend_from_slice(b"\r\n");
    if !reply.kind.is_empty() {
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(reply.kind);
        out.extend_from_slice(b"\r\n");
    }
    for (name, value) in &reply.headers {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    match length {
        Some(length) => {
            out.extend_from_slice(b"Content-Length: ");
            out.extend_from_slice(length.to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        None => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    if !keep {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

fn piece(stream: &mut TcpStream, frame: &mut Vec<u8>, bytes: &[u8]) -> bool {
    frame.clear();
    frame.extend_from_slice(format!("{:x}\r\n", bytes.len()).as_bytes());
    frame.extend_from_slice(bytes);
    frame.extend_from_slice(b"\r\n");
    stream.write_all(frame).is_ok()
}

impl Shared {
    fn send(&self, stream: &mut TcpStream, mut reply: Reply, keep: bool) -> bool {
        let mut out = Vec::with_capacity(512);
        let body = std::mem::replace(&mut reply.body, Body::Whole(Vec::new()));
        match body {
            Body::Whole(bytes) => {
                head(&mut out, &reply, Some(bytes.len() as u64), keep);
                if bytes.len() <= 64 * 1024 {
                    out.extend_from_slice(&bytes);
                    return stream.write_all(&out).is_ok();
                }
                stream.write_all(&out).is_ok() && stream.write_all(&bytes).is_ok()
            }
            Body::File(file, mut at, length) => {
                head(&mut out, &reply, Some(length), keep);
                if stream.write_all(&out).is_err() {
                    return false;
                }
                let end = at + length;
                let mut held = vec![0u8; PIECE];
                while at < end {
                    let take = ((end - at) as usize).min(PIECE);
                    if file.read_exact_at(&mut held[..take], at).is_err() || stream.write_all(&held[..take]).is_err() {
                        return false;
                    }
                    at += take as u64;
                }
                true
            }
            Body::Pieces(mut next) => {
                head(&mut out, &reply, None, keep);
                if stream.write_all(&out).is_err() {
                    return false;
                }
                let (mut held, mut frame) = (Vec::new(), Vec::new());
                loop {
                    held.clear();
                    let more = next(&mut held);
                    if !held.is_empty() && !piece(stream, &mut frame, &held) {
                        return false;
                    }
                    if !more {
                        return stream.write_all(b"0\r\n\r\n").is_ok();
                    }
                }
            }
            Body::Events(events) => {
                head(&mut out, &reply, None, false);
                if stream.write_all(&out).is_err() {
                    return false;
                }
                let _ = stream.set_write_timeout(Some(QUIET));
                let mut frame = Vec::new();
                while !self.stopping.load(Ordering::Acquire) {
                    let sent = match events.recv_timeout(QUIET) {
                        Ok(event) => piece(stream, &mut frame, &event),
                        Err(RecvTimeoutError::Timeout) => piece(stream, &mut frame, b":\n\n"),
                        Err(RecvTimeoutError::Disconnected) => false,
                    };
                    if !sent {
                        break;
                    }
                }
                false
            }
        }
    }

    fn serve(&self, mut stream: TcpStream) {
        let _ = stream.set_write_timeout(Some(WRITE));
        let _ = stream.set_nodelay(true);
        let mut input: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 16 * 1024];
        let mut began: Option<Instant> = None;
        while !self.stopping.load(Ordering::Acquire) {
            match http::parse_request(&input, &LIMITS) {
                Ok(None) => {
                    let patience = match began {
                        Some(began) => match WHOLE_REQUEST.checked_sub(began.elapsed()) {
                            Some(left) if !left.is_zero() => left,
                            _ => {
                                self.send(&mut stream, self.desk.refusal(408, "the request took too long to arrive"), false);
                                return;
                            }
                        },
                        None => IDLE,
                    };
                    let _ = stream.set_read_timeout(Some(patience));
                    match stream.read(&mut chunk) {
                        Ok(0) => return,
                        Ok(got) => {
                            began.get_or_insert_with(Instant::now);
                            input.extend_from_slice(&chunk[..got]);
                        }
                        Err(_) if began.is_some() => {
                            self.send(&mut stream, self.desk.refusal(408, "the request took too long to arrive"), false);
                            return;
                        }
                        Err(_) => return,
                    }
                }
                Ok(Some(request)) => {
                    let target = request.target.of(&input);
                    let (path, query) = match target.iter().position(|byte| *byte == b'?') {
                        Some(at) => (&target[..at], &target[at + 1..]),
                        None => (target, &[][..]),
                    };
                    let header = |name: &[u8]| request.headers.value(&input, name);
                    let ask = Ask { post: request.method == http::Method::Post, path, query, accept: header(b"accept"), kind: header(b"content-type"), version: header(b"eth-consensus-version"), body: request.body.of(&input) };
                    let reply = match request.method {
                        http::Method::Get | http::Method::Post => self.desk.answer(&ask),
                        _ => self.desk.refusal(405, "only GET and POST"),
                    };
                    let keep = request.keep_alive;
                    if !self.send(&mut stream, reply, keep) || !keep {
                        return;
                    }
                    input.drain(..request.total_len);
                    began = if input.is_empty() { None } else { Some(Instant::now()) };
                }
                Err(error) => {
                    let status = http::status_for_error(error);
                    self.send(&mut stream, self.desk.refusal(status, "the request is not HTTP this server reads, or is larger than it takes"), false);
                    return;
                }
            }
        }
    }
}

impl Door {
    pub fn start(ip: [u8; 4], port: u16, desk: Arc<dyn Desk>) -> Result<Door, String> {
        let listener = TcpListener::bind(SocketAddr::from((ip, port))).map_err(|error| format!("the beacon API on port {port}: {error}"))?;
        let address = listener.local_addr().map_err(|error| format!("the beacon API: {error}"))?;
        let shared = Arc::new(Shared { desk, stopping: AtomicBool::new(false), open: AtomicUsize::new(0) });
        let inside = Arc::clone(&shared);
        let door = std::thread::Builder::new()
            .name(String::from("beacon-api-door"))
            .spawn(move || {
                for stream in listener.incoming() {
                    if inside.stopping.load(Ordering::Acquire) {
                        return;
                    }
                    let Ok(stream) = stream else {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    };
                    if inside.open.fetch_add(1, Ordering::AcqRel) >= MOST_CONNECTIONS {
                        inside.open.fetch_sub(1, Ordering::AcqRel);
                        continue;
                    }
                    let guest = Arc::clone(&inside);
                    let begun = std::thread::Builder::new().name(String::from("beacon-api")).stack_size(STACK).spawn(move || {
                        let leaving = Arc::clone(&guest);
                        crate::halt::survive(Box::new(move |_| {
                            leaving.open.fetch_sub(1, Ordering::AcqRel);
                        }));
                        guest.serve(stream);
                        guest.open.fetch_sub(1, Ordering::AcqRel);
                    });
                    if begun.is_err() {
                        inside.open.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            })
            .map_err(|error| format!("the beacon API: {error}"))?;
        Ok(Door { shared, address, door: Some(door) })
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }

    pub fn open(&self) -> usize {
        self.shared.open.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.address.port())), Duration::from_secs(1));
        if let Some(door) = self.door.take() {
            let _ = door.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;

    impl Desk for Echo {
        fn answer(&self, ask: &Ask) -> Reply {
            if ask.path == b"/pieces" {
                let mut left = 3usize;
                let next = move |out: &mut Vec<u8>| {
                    left -= 1;
                    out.extend(std::iter::repeat(b'a' + left as u8).take(70_000 * left));
                    left > 0
                };
                return Reply { status: 200, kind: JSON, headers: Vec::new(), body: Body::Pieces(Box::new(next)) };
            }
            let mut body = ask.path.to_vec();
            body.push(b'|');
            body.extend_from_slice(ask.query);
            body.push(b'|');
            body.extend_from_slice(&ask.body[..ask.body.len().min(16)]);
            body.extend_from_slice(format!("|{}|{}", ask.body.len(), if wants_bytes(ask.accept) { "bytes" } else { "text" }).as_bytes());
            Reply { status: 200, kind: JSON, headers: vec![(b"X-Method", if ask.post { b"post".to_vec() } else { b"get".to_vec() })], body: Body::Whole(body) }
        }

        fn refusal(&self, status: u16, message: &str) -> Reply {
            Reply { status, kind: JSON, headers: Vec::new(), body: Body::Whole(message.as_bytes().to_vec()) }
        }
    }

    fn door() -> (Door, TcpStream) {
        let door = Door::start([127, 0, 0, 1], 0, Arc::new(Echo)).unwrap();
        let stream = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        (door, stream)
    }

    fn find(data: &[u8], word: &[u8]) -> Option<usize> {
        data.windows(word.len()).position(|window| window == word)
    }

    fn more(stream: &mut TcpStream, data: &mut Vec<u8>) -> bool {
        let mut chunk = vec![0u8; 1 << 16];
        match stream.read(&mut chunk) {
            Ok(got) if got > 0 => {
                data.extend_from_slice(&chunk[..got]);
                true
            }
            _ => false,
        }
    }

    fn answer(stream: &mut TcpStream, data: &mut Vec<u8>) -> Option<(u16, String, Vec<u8>)> {
        let end = loop {
            match find(data, b"\r\n\r\n") {
                Some(end) => break end,
                None if more(stream, data) => {}
                None => return None,
            }
        };
        let head = String::from_utf8(data[..end].to_vec()).unwrap();
        let status: u16 = head[9..12].parse().unwrap();
        data.drain(..end + 4);
        let mut body = Vec::new();
        if let Some(length) = head.lines().find_map(|line| line.strip_prefix("Content-Length: ")) {
            let length: usize = length.parse().unwrap();
            while data.len() < length {
                assert!(more(stream, data));
            }
            body.extend(data.drain(..length));
        } else {
            assert!(head.contains("Transfer-Encoding: chunked"));
            loop {
                let line = loop {
                    match find(data, b"\r\n") {
                        Some(line) => break line,
                        None => assert!(more(stream, data)),
                    }
                };
                let size = usize::from_str_radix(std::str::from_utf8(&data[..line]).unwrap(), 16).unwrap();
                while data.len() < line + 2 + size + 2 {
                    assert!(more(stream, data));
                }
                body.extend_from_slice(&data[line + 2..line + 2 + size]);
                assert_eq!(&data[line + 2 + size..line + 4 + size], b"\r\n");
                data.drain(..line + 4 + size);
                if size == 0 {
                    break;
                }
            }
        }
        Some((status, head, body))
    }

    fn closed(stream: &mut TcpStream) -> bool {
        let mut rest = Vec::new();
        !more(stream, &mut rest) && rest.is_empty()
    }

    #[test]
    fn requests_in_one_write_are_answered_in_order_and_close_is_honoured() {
        let (mut door, mut stream) = door();
        let post = "POST /b?x=1 HTTP/1.1\r\nContent-Length: 5\r\nAccept: application/octet-stream\r\n\r\nhello";
        stream.write_all(format!("GET /a?id=1,2 HTTP/1.1\r\nHost: x\r\n\r\n{post}GET /c HTTP/1.1\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut data = Vec::new();
        let (status, head, body) = answer(&mut stream, &mut data).unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"/a|id=1,2||0|text"[..]));
        assert!(head.contains("X-Method: get") && head.contains("Content-Type: application/json") && !head.contains("Connection: close"));
        let (status, head, body) = answer(&mut stream, &mut data).unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"/b|x=1|hello|5|bytes"[..]));
        assert!(head.contains("X-Method: post"));
        let (status, head, body) = answer(&mut stream, &mut data).unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"/c|||0|text"[..]));
        assert!(head.contains("Connection: close"));
        assert!(data.is_empty() && closed(&mut stream));
        door.stop();
    }

    #[test]
    fn pieces_go_out_in_chunks_and_the_connection_stays() {
        let (mut door, mut stream) = door();
        stream.write_all(b"GET /pieces HTTP/1.1\r\n\r\nGET /after HTTP/1.1\r\n\r\n").unwrap();
        let mut data = Vec::new();
        let (status, _, body) = answer(&mut stream, &mut data).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.len(), 210_000);
        assert!(body[..140_000].iter().all(|byte| *byte == b'c') && body[140_000..].iter().all(|byte| *byte == b'b'));
        let (status, _, body) = answer(&mut stream, &mut data).unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"/after|||0|text"[..]));
        door.stop();
    }

    #[test]
    fn what_is_larger_than_the_limits_is_refused_and_the_largest_allowed_is_taken() {
        let (mut door, mut stream) = door();
        let mut data = Vec::new();
        stream.write_all(format!("GET / HTTP/1.1\r\nX: {}", "a".repeat(LIMITS.max_head_bytes + 1)).as_bytes()).unwrap();
        assert_eq!(answer(&mut stream, &mut data).unwrap().0, 431);
        assert!(closed(&mut stream));
        let mut stream = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
        stream.write_all(format!("GET / HTTP/1.1\r\n{}\r\n", "X: 1\r\n".repeat(LIMITS.max_headers + 1)).as_bytes()).unwrap();
        assert_eq!(answer(&mut stream, &mut data).unwrap().0, 431);
        assert!(closed(&mut stream));
        let mut stream = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
        stream.write_all(format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", LIMITS.max_body_bytes + 1).as_bytes()).unwrap();
        assert_eq!(answer(&mut stream, &mut data).unwrap().0, 413);
        assert!(closed(&mut stream));
        let mut stream = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
        stream.write_all(format!("POST /full HTTP/1.1\r\nContent-Length: {}\r\n\r\n", LIMITS.max_body_bytes).as_bytes()).unwrap();
        stream.write_all(&vec![b'z'; LIMITS.max_body_bytes]).unwrap();
        let (status, _, body) = answer(&mut stream, &mut data).unwrap();
        assert_eq!((status, body.as_slice()), (200, format!("/full||zzzzzzzzzzzzzzzz|{}|text", LIMITS.max_body_bytes).as_bytes()));
        stream.write_all(b"DELETE /full HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(answer(&mut stream, &mut data).unwrap().0, 405);
        door.stop();
    }

    #[test]
    fn a_request_that_does_not_arrive_in_time_is_refused_and_a_silent_guest_is_let_go() {
        let (mut door, mut stream) = door();
        let began = Instant::now();
        stream.write_all(b"GET /slow HT").unwrap();
        let mut data = Vec::new();
        assert_eq!(answer(&mut stream, &mut data).unwrap().0, 408);
        assert!(began.elapsed() >= WHOLE_REQUEST && began.elapsed() < WHOLE_REQUEST * 4);
        assert!(closed(&mut stream));
        let mut silent = TcpStream::connect(("127.0.0.1", door.port())).unwrap();
        silent.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let began = Instant::now();
        assert!(closed(&mut silent));
        assert!(began.elapsed() >= IDLE && began.elapsed() < IDLE * 4);
        let waited = Instant::now();
        while door.open() > 0 && waited.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(door.open(), 0);
        door.stop();
    }
}
