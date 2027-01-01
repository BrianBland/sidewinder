use std::sync::Arc;

use seglog::{Flaw, Settings};

use crate::chart::{Annals, Join};
use crate::step::{Step, StepRow, Word};

pub type Writer = seglog::Writer<StepRow>;

pub struct Opened {
    pub annals: Arc<Annals>,
    pub writer: Writer,
    pub refused: Vec<(u64, Flaw)>,
    pub recovered: usize,
}

impl Annals {
    fn drop_unjoined(&self) {
        let mut newer: Option<Join> = None;
        for segment in self.log.segments(0, u64::MAX).iter().rev() {
            let last = segment.end.saturating_sub(1);
            let (Ok(Some(first)), Ok(Some(hash))) = (self.join(segment), self.hash_in(segment, last)) else { return self.log.drop_upto(segment.seq) };
            if newer.is_some_and(|newer| newer.base != last || newer.parent != hash) {
                return self.log.drop_upto(segment.seq);
            }
            newer = Some(first);
        }
    }
}

pub fn open<F: FnMut() -> Option<Step>>(settings: Settings, present: &[u64], number: u64, hash: &Word, mut older: F) -> Opened {
    let seglog::Opened { log, writer, refused, .. } = seglog::open::<StepRow>(settings, present);
    let annals = Annals::new(log, number, hash);
    annals.drop_unjoined();
    let mut steps: Vec<Step> = Vec::new();
    let mut want = (number, *hash);
    while !matches!(annals.hash_at(want.0), Ok(Some(found)) if found == want.1) {
        match older() {
            Some(step) if step.number == want.0 && step.hash == want.1 => {
                want = (step.base(), step.parent);
                steps.push(step);
            }
            _ => break,
        }
    }
    annals.rewind(want.0, &want.1);
    let recovered = steps.len();
    while let Some(step) = steps.pop() {
        annals.push(step);
    }
    Opened { annals: Arc::new(annals), writer, refused, recovered }
}
