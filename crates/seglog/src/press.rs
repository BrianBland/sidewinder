use std::sync::Arc;

use crate::dense::{self, Dense, Span};
use crate::error::Error;
use crate::file::{remove, sync_directory, File};
use crate::log::{Body, Log, Part, Row, Slot};
use crate::writer::Gate;

pub struct Loose<R: Row> {
    file: File,
    pub chain: u64,
    pub first: u64,
    pub slots: Vec<Slot<R>>,
}

impl<R: Row> Loose<R> {
    pub fn payload(&self, slot: &Slot<R>) -> Result<Vec<u8>, Error> {
        let mut payload = Vec::new();
        payload.resize(slot.len as usize, 0u8);
        self.file.read_exact(payload.as_mut_slice(), slot.offset)?;
        Ok(payload)
    }
}

pub struct Presser<R: Row> {
    log: Arc<Log<R>>,
}

impl<R: Row> Presser<R> {
    pub fn new(log: Arc<Log<R>>) -> Presser<R> {
        Presser { log }
    }

    fn take(&self) -> Option<(Span, Vec<Slot<R>>)> {
        let state = self.log.hold();
        let newest = state.parts.last()?;
        let ready = |part: &&Part<R>| part.seq != newest.seq && part.end.saturating_add(self.log.limits.loose) <= newest.end && part.is_to_press() && part.is_flushed();
        let part = state.parts.iter().find(ready)?;
        match &part.body {
            Body::Open(open) => Some((Span { chain: self.log.chain, seq: part.seq, first: part.first, rows: open.slots.len() as u64, lowest: open.lowest }, open.slots.clone())),
            Body::Dense(_) => None,
        }
    }

    fn write<G: Gate>(&self, span: Span, slots: Vec<Slot<R>>, gate: &G) -> Result<Dense<R>, Error> {
        let (prefix, chain, seq) = (self.log.prefix.as_slice(), span.chain, span.seq);
        let loose = Loose { file: File::to_read(prefix, seq, R::LOOSE)?, chain, first: span.first, slots };
        remove(prefix, seq, R::DENSE);
        let file = File::create(prefix, seq, R::DENSE)?;
        let dense = dense::write(&file, gate, span, |pieces| R::press(&loose, pieces))?;
        sync_directory(prefix)?;
        Ok(dense)
    }

    fn swap(&self, seq: u64, dense: Dense<R>) -> bool {
        let mut state = self.log.hold();
        let Some(part) = state.parts.iter_mut().find(|part| part.seq == seq) else { return false };
        let same = matches!(&part.body, Body::Open(open) if open.lowest == dense.lowest && open.slots.len() as u64 == dense.rows);
        if !same {
            return false;
        }
        let loose = std::mem::replace(&mut part.body, Body::Dense(Arc::new(dense)));
        state.presses = state.presses.saturating_add(1);
        drop(state);
        drop(loose);
        true
    }

    fn leave(&self, seq: u64) {
        for part in self.log.hold().parts.iter_mut().filter(|part| part.seq == seq) {
            if let Body::Open(open) = &mut part.body {
                open.stays = true;
            }
        }
    }

    pub fn press<G: Gate>(&self, gate: &G) -> Result<bool, Error> {
        let _one = self.log.pressing.hold();
        let Some((span, slots)) = self.take() else { return Ok(false) };
        self.log.hold().pressing = true;
        let (prefix, seq) = (self.log.prefix.as_slice(), span.seq);
        let written = self.write(span, slots, gate);
        let swapped = written.map(|dense| self.swap(seq, dense));
        self.log.hold().pressing = false;
        remove(prefix, seq, if swapped == Ok(true) { R::LOOSE } else { R::DENSE });
        if swapped == Err(Error::Damaged) {
            self.leave(seq);
        }
        match swapped {
            Ok(_) | Err(Error::Gone) => Ok(true),
            Err(error) => Err(error),
        }
    }
}
