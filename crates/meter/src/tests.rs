use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use sys::numbers::AF_INET;
use sys::numbers::SOCK_CLOEXEC;
use sys::numbers::SOCK_STREAM;

use crate::Counter;
use crate::Gauge;
use crate::Histogram;
use crate::Kind;
use crate::Page;
use crate::Service;
use crate::Source;
use crate::BOUNDS;

const EDGES: [u64; BOUNDS] = [
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
];

struct Family {
    name: Vec<u8>,
    kind: Vec<u8>,
}

struct Sample {
    name: Vec<u8>,
    labels: Vec<(Vec<u8>, Vec<u8>)>,
    billionths: u128,
}

struct Parsed {
    families: Vec<Family>,
    samples: Vec<Sample>,
}

struct Cursor<'a> {
    text: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> u8 {
        if self.at < self.text.len() { self.text[self.at] } else { 0 }
    }

    fn eat(&mut self, wanted: &[u8]) -> bool {
        let end = self.at + wanted.len();
        if end > self.text.len() || &self.text[self.at..end] != wanted {
            return false;
        }
        self.at = end;
        true
    }

    fn expect(&mut self, wanted: &[u8]) {
        assert!(self.eat(wanted));
    }

    fn name(&mut self) -> Vec<u8> {
        let start = self.at;
        loop {
            let byte = self.peek();
            let digit = byte >= b'0' && byte <= b'9';
            let letter = (byte >= b'a' && byte <= b'z') || (byte >= b'A' && byte <= b'Z') || byte == b'_';
            if !(letter || (digit && self.at > start)) {
                break;
            }
            self.at += 1;
        }
        assert!(self.at > start);
        self.text[start..self.at].to_vec()
    }

    fn quoted(&mut self) -> Vec<u8> {
        self.expect(b"\"");
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.peek();
            assert!(byte != 0 && byte != b'\n');
            self.at += 1;
            if byte == b'"' {
                return out;
            }
            if byte != b'\\' {
                out.push(byte);
                continue;
            }
            let escaped = self.peek();
            self.at += 1;
            match escaped {
                b'n' => out.push(b'\n'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                _ => panic!("escape"),
            }
        }
    }

    fn billionths(&mut self) -> u128 {
        let mut value: u128 = 0;
        let mut digits: usize = 0;
        while self.peek() >= b'0' && self.peek() <= b'9' {
            value = value * 10 + (self.peek() - b'0') as u128;
            digits += 1;
            self.at += 1;
        }
        assert!(digits > 0);
        let mut decimals: usize = 0;
        if self.eat(b".") {
            while self.peek() >= b'0' && self.peek() <= b'9' {
                value = value * 10 + (self.peek() - b'0') as u128;
                decimals += 1;
                self.at += 1;
            }
            assert!(decimals > 0 && decimals <= 9);
        }
        while decimals < 9 {
            value *= 10;
            decimals += 1;
        }
        value
    }

    fn line_rest(&mut self) -> Vec<u8> {
        let start = self.at;
        while self.peek() != b'\n' {
            assert!(self.at < self.text.len());
            self.at += 1;
        }
        let rest = self.text[start..self.at].to_vec();
        self.at += 1;
        rest
    }
}

fn without_suffix(name: &[u8], suffix: &[u8]) -> Option<Vec<u8>> {
    if name.len() <= suffix.len() || &name[name.len() - suffix.len()..] != suffix {
        return None;
    }
    Some(name[0..name.len() - suffix.len()].to_vec())
}

fn belongs(sample: &[u8], family: &Family) -> bool {
    if family.kind.as_slice() != b"histogram" {
        return sample == family.name.as_slice();
    }
    let suffixes: [&[u8]; 3] = [b"_bucket", b"_sum", b"_count"];
    let mut index: usize = 0;
    while index < 3 {
        if let Some(stem) = without_suffix(sample, suffixes[index]) {
            if stem == family.name {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn parse(text: &[u8]) -> Parsed {
    assert!(text.len() > 0 && text[text.len() - 1] == b'\n');
    let mut cursor = Cursor { text, at: 0 };
    let mut parsed = Parsed { families: Vec::new(), samples: Vec::new() };
    while cursor.at < text.len() {
        if cursor.eat(b"# HELP ") {
            let name = cursor.name();
            cursor.expect(b" ");
            assert!(cursor.line_rest().len() > 0);
            cursor.expect(b"# TYPE ");
            assert!(cursor.name() == name);
            cursor.expect(b" ");
            let kind = cursor.line_rest();
            for family in parsed.families.iter() {
                assert!(family.name != name);
            }
            parsed.families.push(Family { name, kind });
            continue;
        }
        let name = cursor.name();
        assert!(belongs(name.as_slice(), &parsed.families[parsed.families.len() - 1]));
        let mut labels: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if cursor.eat(b"{") {
            loop {
                let label = cursor.name();
                cursor.expect(b"=");
                labels.push((label, cursor.quoted()));
                if cursor.eat(b"}") {
                    break;
                }
                cursor.expect(b",");
            }
        }
        cursor.expect(b" ");
        let billionths = cursor.billionths();
        cursor.expect(b"\n");
        parsed.samples.push(Sample { name, labels, billionths });
    }
    parsed
}

impl Parsed {
    fn plain(&self, name: &[u8]) -> Option<u128> {
        for sample in self.samples.iter() {
            if sample.name.as_slice() == name {
                return Some(sample.billionths);
            }
        }
        None
    }

    fn buckets(&self, name: &[u8]) -> Vec<(Option<u128>, u128)> {
        let mut out: Vec<(Option<u128>, u128)> = Vec::new();
        for sample in self.samples.iter() {
            if sample.name.as_slice() != name {
                continue;
            }
            assert!(sample.labels.len() == 1 && sample.labels[0].0.as_slice() == b"le");
            let bound = sample.labels[0].1.as_slice();
            let edge = if bound == b"+Inf" {
                None
            } else {
                let mut cursor = Cursor { text: bound, at: 0 };
                let edge = cursor.billionths();
                assert!(cursor.at == bound.len());
                Some(edge)
            };
            out.push((edge, sample.billionths / 1_000_000_000));
        }
        out
    }
}

#[test]
fn what_is_written_is_what_a_reader_gets_back() {
    let level = Gauge::new();
    level.set(Some(0));
    let unset = Gauge::new();
    unset.set(Some(7));
    unset.set(None);
    let odd: &[u8] = b"a \"quoted\" back\\slash\nand \\n a line";
    let mut page = Page::new();
    page.counter(b"first_total", b"help with \\ and\na line", 0);
    page.gauge(b"missing", b"never set", Gauge::new().value());
    page.gauge(b"cleared", b"set, then taken back", unset.value());
    page.gauge(b"zero", b"set to nothing", level.value());
    page.gauge(b"large", b"near the top", Some(u64::MAX - 1));
    page.family(b"info", Kind::Gauge, b"labels");
    page.sample(b"info", &[(b"one", odd), (b"two", b"")], 1);
    page.family(b"spent_seconds_total", Kind::Counter, b"time");
    let times: [u64; 9] = [0, 1, 10, 999_999_999, 1_000_000_000, 1_000_000_001, 1_500_000_000, 60_020_000_300, u64::MAX];
    let mut index: usize = 0;
    while index < times.len() {
        page.seconds(b"spent_seconds_total", &[], times[index]);
        index += 1;
    }
    let text = page.into_bytes();
    let parsed = parse(text.as_slice());
    assert!(parsed.families.len() == 5);
    assert!(parsed.plain(b"first_total") == Some(0));
    assert!(parsed.plain(b"missing").is_none());
    assert!(parsed.plain(b"cleared").is_none());
    assert!(parsed.plain(b"zero") == Some(0));
    assert!(parsed.plain(b"large") == Some((u64::MAX - 1) as u128 * 1_000_000_000));
    let info = &parsed.samples[3];
    assert!(info.labels.len() == 2);
    assert!(info.labels[0].0.as_slice() == b"one" && info.labels[0].1.as_slice() == odd);
    assert!(info.labels[1].0.as_slice() == b"two" && info.labels[1].1.len() == 0);
    index = 0;
    while index < times.len() {
        assert!(parsed.samples[4 + index].billionths == times[index] as u128);
        index += 1;
    }
    assert!(parsed.samples.len() == 4 + times.len());
}

#[test]
fn every_bucket_counts_the_values_up_to_its_edge() {
    let histogram = Histogram::new(EDGES);
    let mut values: Vec<u64> = vec![0, 1, 7_000_000_000, 1 << 50];
    let mut index: usize = 0;
    while index < BOUNDS {
        values.push(EDGES[index] - 1);
        values.push(EDGES[index]);
        values.push(EDGES[index]);
        values.push(EDGES[index] + 1);
        index += 1;
    }
    let mut sum: u128 = 0;
    for value in values.iter() {
        histogram.observe(*value);
        sum += *value as u128;
    }
    let mut page = Page::new();
    page.histogram(b"took_seconds", b"time", &histogram);
    let text = page.into_bytes();
    let parsed = parse(text.as_slice());
    let buckets = parsed.buckets(b"took_seconds_bucket");
    assert!(buckets.len() == BOUNDS + 1);
    index = 0;
    while index <= BOUNDS {
        let (edge, counted) = buckets[index];
        assert!(edge.is_none() == (index == BOUNDS));
        let mut expected: u128 = 0;
        for value in values.iter() {
            if edge.is_none() || *value as u128 <= edge.unwrap() {
                expected += 1;
            }
        }
        assert!(counted == expected);
        if index < BOUNDS {
            assert!(edge == Some(EDGES[index] as u128));
        }
        index += 1;
    }
    assert!(parsed.plain(b"took_seconds_sum") == Some(sum));
    assert!(parsed.plain(b"took_seconds_count") == Some(values.len() as u128 * 1_000_000_000));
}

struct Table {
    blocks: Counter,
    took: Histogram,
}

struct Reader<'a> {
    table: &'a Table,
}

impl<'a> Source for Reader<'a> {
    fn page(&mut self) -> Vec<u8> {
        let mut page = Page::new();
        page.histogram(b"took_seconds", b"time", &self.table.took);
        page.counter(b"blocks_total", b"blocks", self.table.blocks.total());
        page.into_bytes()
    }
}

struct Client {
    fd: i32,
    received: Vec<u8>,
}

impl Client {
    fn connect(port: u16) -> Client {
        let fd = sys::net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).unwrap();
        sys::net::connect(fd, &sys::net::sockaddr_in([127, 0, 0, 1], port)).unwrap();
        Client { fd, received: Vec::new() }
    }

    fn ask(&mut self, method: &[u8], target: &[u8], body: &[u8]) -> (u16, Vec<u8>, Vec<u8>) {
        let mut request: Vec<u8> = Vec::new();
        http::write_request(&mut request, method, target, b"127.0.0.1", &[], body);
        assert!(sys::file::write(self.fd, request.as_slice()).unwrap() == request.len());
        let limits = http::Limits { max_body_bytes: 1 << 20, ..http::DEFAULT_LIMITS };
        let mut buffer = [0u8; 4096];
        loop {
            if let Some(response) = http::parse_response(self.received.as_slice(), &limits).unwrap() {
                let kind = match response.headers.value(self.received.as_slice(), b"content-type") {
                    Some(kind) => kind.to_vec(),
                    None => Vec::new(),
                };
                let body = response.body.of(self.received.as_slice()).to_vec();
                assert!(response.total_len == self.received.len());
                self.received = Vec::new();
                return (response.status, kind, body);
            }
            let count = sys::file::read(self.fd, &mut buffer).unwrap();
            assert!(count > 0);
            self.received.extend_from_slice(&buffer[0..count]);
        }
    }
}

struct Ending<'a> {
    stop: &'a AtomicBool,
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn serve(service: &mut Service, table: &Table, stop: &AtomicBool) {
    let mut reader = Reader { table };
    while !stop.load(Ordering::Acquire) {
        service.poll(&mut reader, 20).unwrap();
    }
}

#[test]
fn a_running_service_answers_the_page_and_nothing_else() {
    let table = Table { blocks: Counter::new(), took: Histogram::new(EDGES) };
    let stop = AtomicBool::new(false);
    let mut service = Service::open([127, 0, 0, 1], 0).unwrap();
    let port = service.port();
    std::thread::scope(|scope| {
        let ending = Ending { stop: &stop };
        scope.spawn(|| serve(&mut service, &table, &stop));
        let mut client = Client::connect(port);
        let refused: [(&[u8], &[u8], &[u8]); 7] = [
            (b"GET", b"/", b""),
            (b"GET", b"/metrics/", b""),
            (b"GET", b"/metric", b""),
            (b"GET", b"/other?/metrics", b""),
            (b"POST", b"/metrics", b"{}"),
            (b"PUT", b"/metrics", b""),
            (b"DELETE", b"/metrics", b""),
        ];
        let mut round: u64 = 0;
        while round < 7 {
            table.blocks.add(3);
            let target: &[u8] = if round % 2 == 0 { b"/metrics" } else { b"/metrics?name=x" };
            let (status, kind, body) = client.ask(b"GET", target, b"");
            assert!(status == 200);
            assert!(kind.as_slice() == b"text/plain; version=0.0.4; charset=utf-8");
            let parsed = parse(body.as_slice());
            assert!(parsed.plain(b"blocks_total") == Some((round + 1) as u128 * 3_000_000_000));
            let (method, target, sent) = refused[round as usize];
            let (status, _, body) = client.ask(method, target, sent);
            assert!(status == 404);
            assert!(body.as_slice() == b"Not Found");
            round += 1;
        }
        drop(ending);
        let _ = sys::file::close(client.fd);
    });
    service.close();
}

const RECORDERS: usize = 4;
const RECORDS: u64 = 40_000;

fn record(table: &Table, first: u64) {
    let mut turn: u64 = 0;
    while turn < RECORDS {
        table.took.observe(EDGES[((first + turn) % BOUNDS as u64) as usize] + turn % 2);
        table.blocks.add(1);
        turn += 1;
    }
}

#[test]
fn no_record_is_lost_while_threads_record_and_a_client_scrapes() {
    let table = Table { blocks: Counter::new(), took: Histogram::new(EDGES) };
    let stop = AtomicBool::new(false);
    let mut service = Service::open([127, 0, 0, 1], 0).unwrap();
    let port = service.port();
    let whole = (RECORDERS as u64 * RECORDS) as u128;
    std::thread::scope(|scope| {
        let ending = Ending { stop: &stop };
        scope.spawn(|| serve(&mut service, &table, &stop));
        let mut first: u64 = 0;
        while first < RECORDERS as u64 {
            let shared = &table;
            scope.spawn(move || record(shared, first));
            first += 1;
        }
        let mut client = Client::connect(port);
        let mut before: Vec<(Option<u128>, u128)> = Vec::new();
        let mut seen: u128 = 0;
        while seen < whole {
            let (status, _, body) = client.ask(b"GET", b"/metrics", b"");
            assert!(status == 200);
            let parsed = parse(body.as_slice());
            let buckets = parsed.buckets(b"took_seconds_bucket");
            let mut index: usize = 0;
            while index < buckets.len() {
                assert!(index == 0 || buckets[index].1 >= buckets[index - 1].1);
                assert!(before.is_empty() || buckets[index].1 >= before[index].1);
                index += 1;
            }
            assert!(parsed.plain(b"took_seconds_count") == Some(buckets[BOUNDS].1 * 1_000_000_000));
            before = buckets;
            seen = parsed.plain(b"blocks_total").unwrap() / 1_000_000_000;
        }
        assert!(seen == whole);
        drop(ending);
        let _ = sys::file::close(client.fd);
    });
    service.close();
    let mut expected: u128 = 0;
    let mut first: u64 = 0;
    while first < RECORDERS as u64 {
        let mut turn: u64 = 0;
        while turn < RECORDS {
            expected += (EDGES[((first + turn) % BOUNDS as u64) as usize] + turn % 2) as u128;
            turn += 1;
        }
        first += 1;
    }
    let reading = table.took.read();
    assert!(reading.sum as u128 == expected);
    assert!(reading.cumulative[BOUNDS] as u128 == whole);
}
