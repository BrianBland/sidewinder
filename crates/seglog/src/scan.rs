use crate::bytes::{get_u32, get_u64, put_u32, put_u64, sum};
use crate::dense::{Dense, Head, HEAD as START};
use crate::error::{Error, Flaw};
use crate::file::File;
use crate::log::{Body, Part, Row};

pub const FRAME: usize = 24;
const HEAD: usize = 16;
const STEP: usize = 4_194_304;
const MOST_PAYLOAD: u32 = 1_073_741_824;
const MOST_ROWS: u64 = 16_777_216;
const KIND_ROW: u32 = 1;
const KIND_CUT: u32 = 2;

#[derive(Clone, Copy)]
pub enum Frame {
    Row { number: u64, len: u32 },
    Cut { from: u64 },
}

impl Frame {
    fn write(self) -> [u8; HEAD] {
        let (number, len, kind) = match self {
            Frame::Row { number, len } => (number, len, KIND_ROW),
            Frame::Cut { from } => (from, 0, KIND_CUT),
        };
        let mut head = [0u8; HEAD];
        put_u64(head.as_mut_slice(), 0, number);
        put_u32(head.as_mut_slice(), 8, len);
        put_u32(head.as_mut_slice(), 12, kind);
        head
    }

    fn read(head: &[u8; HEAD]) -> Option<Frame> {
        let head = head.as_slice();
        let (number, len) = (get_u64(head, 0), get_u32(head, 8));
        match get_u32(head, 12) {
            KIND_ROW if len > 0 && len <= MOST_PAYLOAD && number < 1 << 62 => Some(Frame::Row { number, len }),
            KIND_CUT if len == 0 => Some(Frame::Cut { from: number }),
            _ => None,
        }
    }

    fn payload(&self) -> usize {
        match self {
            Frame::Row { len, .. } => *len as usize,
            Frame::Cut { .. } => 0,
        }
    }
}

fn padded(len: usize) -> usize {
    len.saturating_add(7) & !7
}

pub fn append_frame(out: &mut Vec<u8>, before: u64, frame: Frame, payload: &[u8]) -> u64 {
    let at = out.len();
    out.extend_from_slice([0u8; 8].as_slice());
    out.extend_from_slice(frame.write().as_slice());
    out.extend_from_slice(payload);
    out.resize(at.saturating_add(FRAME).saturating_add(padded(payload.len())), 0);
    let Some((place, body)) = out.get_mut(at..).and_then(|rest| rest.split_first_chunk_mut::<8>()) else { return before };
    let check = sum(before, body);
    *place = check.to_le_bytes();
    check
}

struct Window<'a> {
    file: &'a File,
    bytes: Vec<u8>,
    start: u64,
    used: usize,
}

impl Window<'_> {
    fn at(&self) -> u64 {
        self.start.saturating_add(self.used as u64)
    }

    fn holds(&mut self, len: usize) -> Result<bool, Error> {
        let whole = self.bytes.len();
        if whole.saturating_sub(self.used) >= len {
            return Ok(true);
        }
        self.start = self.at();
        self.bytes.drain(..self.used.min(whole));
        self.used = 0;
        let have = self.bytes.len();
        self.bytes.resize(have.saturating_add(len.max(STEP)), 0);
        let Some(rest) = self.bytes.get_mut(have..) else { return Ok(false) };
        let got = self.file.read_some(rest, self.start.saturating_add(have as u64))?;
        self.bytes.truncate(have.saturating_add(got));
        Ok(self.bytes.len() >= len)
    }

    fn ahead(&self, len: usize) -> Option<&[u8]> {
        self.bytes.get(self.used..)?.get(..len)
    }
}

fn next_frame<R: Row>(window: &mut Window, chain: u64, part: &mut Part<R>) -> Result<bool, Error> {
    if !window.holds(FRAME)? {
        return Ok(false);
    }
    let head = window.ahead(FRAME).and_then(|head| head.split_first_chunk::<8>());
    let Some((check, frame)) = head.and_then(|(check, head)| Some((u64::from_le_bytes(*check), Frame::read(head.first_chunk::<HEAD>()?)?))) else { return Ok(false) };
    let whole = FRAME.saturating_add(padded(frame.payload()));
    if !window.holds(whole)? {
        return Ok(false);
    }
    let offset = window.at().saturating_add(FRAME as u64);
    let Some(bytes) = window.ahead(whole) else { return Ok(false) };
    let Body::Open(open) = &mut part.body else { return Ok(false) };
    if bytes.get(8..).map(|body| sum(open.check, body)) != Some(check) {
        return Ok(false);
    }
    match frame {
        Frame::Cut { from } => part.cut(from),
        Frame::Row { number, len } => {
            if part.first < part.end && number >= part.first.saturating_add(MOST_ROWS) {
                return Ok(false);
            }
            let payload = bytes.get(FRAME..).and_then(|rest| rest.get(..len as usize)).unwrap_or(&[]);
            let Some((row, tags)) = R::index(chain, offset, payload) else { return Ok(false) };
            part.add(number, offset, len, row, tags.as_slice());
        }
    }
    window.used = window.used.saturating_add(whole);
    if let Body::Open(open) = &mut part.body {
        open.check = check;
        open.flushed = window.at();
    }
    Ok(true)
}

pub enum Found<R: Row> {
    Stub,
    Dense(Dense<R>),
    Open { part: Part<R>, torn: bool },
    Refused(Flaw),
}

fn look<R: Row>(file: &File, chain: u64, seq: u64) -> Result<Found<R>, Error> {
    let mut head = [0u8; START];
    if file.read_some(head.as_mut_slice(), 0)? < START || head == [0u8; START] {
        return Ok(Found::Stub);
    }
    if let Err(flaw) = Head::read(&head, chain, seq) {
        return Ok(Found::Refused(flaw));
    }
    let mut part = Part::open(seq);
    let mut window = Window { file, bytes: Vec::new(), start: START as u64, used: 0 };
    while next_frame(&mut window, chain, &mut part)? {}
    let torn = window.holds(1)?;
    Ok(Found::Open { part, torn })
}

pub fn inspect<R: Row>(file: &File, chain: u64, seq: u64) -> Found<R> {
    look(file, chain, seq).unwrap_or_else(|error| Found::Refused(error.flaw()))
}
