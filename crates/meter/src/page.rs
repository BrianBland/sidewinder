use crate::slots::Histogram;
use crate::slots::BOUNDS;
use crate::slots::BUCKETS;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Counter,
    Gauge,
    Histogram,
}

fn kind_name(kind: Kind) -> &'static [u8] {
    match kind {
        Kind::Counter => b"counter",
        Kind::Gauge => b"gauge",
        Kind::Histogram => b"histogram",
    }
}

fn put_decimal(out: &mut Vec<u8>, value: u64) {
    let mut digits = [0u8; 20];
    let mut at: usize = 20;
    let mut rest = value;
    while at > 0 {
        at -= 1;
        digits[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..20]);
}

fn put_seconds(out: &mut Vec<u8>, nanos: u64) {
    put_decimal(out, nanos / NANOS_PER_SECOND);
    let mut rest = nanos % NANOS_PER_SECOND;
    if rest == 0 {
        return;
    }
    out.push(b'.');
    let mut scale = NANOS_PER_SECOND / 10;
    while rest > 0 {
        out.push(b'0' + (rest / scale) as u8);
        rest %= scale;
        scale /= 10;
    }
}

fn put_escaped(out: &mut Vec<u8>, text: &[u8], quotes: bool) {
    let mut index: usize = 0;
    while index < text.len() {
        let byte = text[index];
        if byte == b'\n' {
            out.extend_from_slice(b"\\n");
        } else {
            if byte == b'\\' || (byte == b'"' && quotes) {
                out.push(b'\\');
            }
            out.push(byte);
        }
        index += 1;
    }
}

pub struct Page {
    out: Vec<u8>,
}

impl Page {
    pub fn new() -> Page {
        Page { out: Vec::with_capacity(16 * 1024) }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    pub fn family(&mut self, name: &[u8], kind: Kind, help: &[u8]) {
        self.out.extend_from_slice(b"# HELP ");
        self.out.extend_from_slice(name);
        self.out.push(b' ');
        put_escaped(&mut self.out, help, false);
        self.out.extend_from_slice(b"\n# TYPE ");
        self.out.extend_from_slice(name);
        self.out.push(b' ');
        self.out.extend_from_slice(kind_name(kind));
        self.out.push(b'\n');
    }

    fn open(&mut self, name: &[u8], suffix: &[u8], labels: &[(&[u8], &[u8])]) {
        self.out.extend_from_slice(name);
        self.out.extend_from_slice(suffix);
        let mut index: usize = 0;
        while index < labels.len() {
            let (label, value) = labels[index];
            self.out.push(if index == 0 { b'{' } else { b',' });
            self.out.extend_from_slice(label);
            self.out.extend_from_slice(b"=\"");
            put_escaped(&mut self.out, value, true);
            self.out.push(b'"');
            index += 1;
        }
        if labels.len() > 0 {
            self.out.push(b'}');
        }
        self.out.push(b' ');
    }

    pub fn sample(&mut self, name: &[u8], labels: &[(&[u8], &[u8])], value: u64) {
        self.open(name, b"", labels);
        put_decimal(&mut self.out, value);
        self.out.push(b'\n');
    }

    pub fn seconds(&mut self, name: &[u8], labels: &[(&[u8], &[u8])], nanos: u64) {
        self.open(name, b"", labels);
        put_seconds(&mut self.out, nanos);
        self.out.push(b'\n');
    }

    pub fn counter(&mut self, name: &[u8], help: &[u8], total: u64) {
        self.family(name, Kind::Counter, help);
        self.sample(name, &[], total);
    }

    pub fn gauge(&mut self, name: &[u8], help: &[u8], value: Option<u64>) {
        if let Some(value) = value {
            self.family(name, Kind::Gauge, help);
            self.sample(name, &[], value);
        }
    }

    pub fn histogram(&mut self, name: &[u8], help: &[u8], histogram: &Histogram) {
        self.family(name, Kind::Histogram, help);
        let reading = histogram.read();
        let mut bucket: usize = 0;
        while bucket < BUCKETS {
            let mut bound: Vec<u8> = Vec::new();
            if bucket < BOUNDS {
                put_seconds(&mut bound, reading.bounds[bucket]);
            } else {
                bound.extend_from_slice(b"+Inf");
            }
            self.open(name, b"_bucket", &[(b"le", bound.as_slice())]);
            put_decimal(&mut self.out, reading.cumulative[bucket]);
            self.out.push(b'\n');
            bucket += 1;
        }
        self.open(name, b"_sum", &[]);
        put_seconds(&mut self.out, reading.sum);
        self.out.push(b'\n');
        self.open(name, b"_count", &[]);
        put_decimal(&mut self.out, reading.cumulative[BUCKETS - 1]);
        self.out.push(b'\n');
    }
}
