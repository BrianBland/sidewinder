use std::borrow::Cow;
use std::thread::JoinHandle;

use ::record::code::{self, Body, DICTIONARY_HASH, MAX_CODE};
use zstd::{Encoder, Past, choose};

use crate::hands::share;
use crate::io::Error;

pub const SAMPLE: usize = 32 << 20;
const DICTIONARY_SHARE: usize = 64;
const MOST_STEP: u64 = 16;
const LATER: usize = 512;
const SHARED_FROM: usize = 64 << 10;

pub type Code<'a> = ([u8; 32], &'a [u8]);
pub type Place = ([u8; 32], u64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    Live,
    Bulk,
}

#[derive(Default)]
struct Lesson {
    sample: Vec<u8>,
    later: Vec<Vec<u8>>,
}

enum Next {
    At(u64),
    Gathering(Lesson),
    Training(JoinHandle<Past>),
}

pub struct Packer {
    pace: Pace,
    sample: usize,
    newest: Option<(u64, Past)>,
    next: Next,
}

#[derive(Default)]
pub struct Packed {
    pub bytes: Vec<u8>,
    pub places: Vec<Place>,
}

impl Packed {
    fn push(&mut self, at: u64, hash: &[u8; 32], body: Body, bytes: &[u8]) -> Result<(), Error> {
        self.places.push((*hash, at.checked_add(self.bytes.len() as u64).ok_or(Error::Full)?));
        code::push(hash, body, bytes, &mut self.bytes).ok_or(Error::TooLarge)
    }
}

fn squeeze<'a>(newest: Option<&(u64, Past)>, code: &'a [u8]) -> (Body, Cow<'a, [u8]>) {
    let Some((place, past)) = newest else { return (Body::Plain, Cow::Borrowed(code)) };
    let mut packed = Vec::new();
    Encoder::new().compress(code, Some(past), &mut packed);
    if packed.len() < code.len() { (Body::Packed { dictionary: *place }, Cow::Owned(packed)) } else { (Body::Plain, Cow::Borrowed(code)) }
}

impl Packer {
    pub fn new(pace: Pace, sample: usize, newest: Option<(u64, Past)>) -> Packer {
        let mut packer = Packer { pace, sample, newest: None, next: Next::At(0) };
        if let Some((place, past)) = newest {
            packer.next = packer.after(place);
            packer.newest = Some((place, past));
        }
        packer
    }

    fn after(&self, place: u64) -> Next {
        let least = self.sample as u64;
        Next::At(place.saturating_add(place.clamp(least, least.saturating_mul(MOST_STEP))))
    }

    pub fn missed(&self, at: u64) -> Option<u64> {
        match self.next {
            Next::At(due) => Some(due).filter(|due| *due < at),
            Next::Gathering(_) | Next::Training(_) => None,
        }
    }

    pub fn recall(&mut self, code: Code<'_>, at: u64) -> bool {
        self.next = match std::mem::replace(&mut self.next, Next::At(u64::MAX)) {
            Next::At(_) => self.gather(Lesson::default(), &[code], at),
            Next::Gathering(lesson) => self.gather(lesson, &[code], at),
            Next::Training(thread) => Next::Training(thread),
        };
        matches!(self.next, Next::Gathering(_))
    }

    fn gather(&self, mut lesson: Lesson, codes: &[Code<'_>], at: u64) -> Next {
        for (_, code) in codes {
            if lesson.sample.len() < self.sample { lesson.sample.extend_from_slice(code) } else { lesson.later.push(code.to_vec()) }
        }
        if lesson.later.len() < LATER {
            return Next::Gathering(lesson);
        }
        let size = self.sample / DICTIONARY_SHARE;
        let started = std::thread::Builder::new().name("code-words".to_string()).spawn(move || Past::trained(choose(&lesson.sample, size), &lesson.later));
        started.map_or_else(|_| self.after(at), Next::Training)
    }

    fn learn(&mut self, codes: &[Code<'_>], at: u64, out: &mut Packed) -> Result<(), Error> {
        self.next = match std::mem::replace(&mut self.next, Next::At(u64::MAX)) {
            Next::At(due) if at < due => Next::At(due),
            Next::At(_) => self.gather(Lesson::default(), codes, at),
            Next::Gathering(lesson) => self.gather(lesson, codes, at),
            Next::Training(thread) if self.pace == Pace::Live && !thread.is_finished() => Next::Training(thread),
            Next::Training(thread) => {
                if let Some(past) = thread.join().ok().filter(|past| past.is_trained() && Body::Packed { dictionary: at }.word().is_some()) {
                    out.push(at, &DICTIONARY_HASH, Body::Dictionary, &past.dictionary())?;
                    self.newest = Some((at, past));
                }
                self.after(at)
            }
        };
        Ok(())
    }

    pub fn pack(&mut self, hands: usize, codes: &[Code<'_>], at: u64) -> Result<Packed, Error> {
        let mut packed = Packed::default();
        self.learn(codes, at, &mut packed)?;
        if codes.iter().any(|(_, code)| code.len() > MAX_CODE) {
            return Err(Error::TooLarge);
        }
        let newest = self.newest.as_ref();
        let whole: usize = codes.iter().map(|(_, code)| code.len()).sum();
        let bodies = share(if whole < SHARED_FROM { 1 } else { hands }, codes.to_vec(), |(_, code)| squeeze(newest, code))?;
        for ((hash, _), (body, bytes)) in codes.iter().zip(bodies) {
            packed.push(at, hash, body, &bytes)?;
        }
        Ok(packed)
    }
}
