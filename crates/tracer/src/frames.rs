use evm::Address;
use evm::Database;
use evm::Entered;
use evm::ExitStatus;
use evm::Fault;
use evm::FrameKind;
use evm::Journal;
use evm::Left;
use gas::Reserve;
use u256::U256;

use crate::run::Trouble;

#[derive(Clone, Copy, Default)]
pub struct Span {
    start: usize,
    len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum End {
    Success,
    Revert,
    Halt(Fault),
}

pub struct Frame {
    pub kind: FrameKind,
    pub depth: usize,
    pub parent: usize,
    pub from: Address,
    pub to: Address,
    pub value: U256,
    pub native: bool,
    pub calls: u32,
    pub gas: u64,
    pub reservoir: u64,
    pub used: u64,
    pub execution: u64,
    pub state: i64,
    pub end: End,
    pub input: Span,
    pub output: Span,
    first_log: usize,
}

impl Frame {
    pub fn creates(&self) -> bool {
        matches!(self.kind, FrameKind::Create | FrameKind::Create2)
    }

    pub fn moves_value(&self) -> bool {
        self.kind != FrameKind::StaticCall
    }
}

#[derive(Clone, Copy)]
pub struct Owned {
    pub frame: usize,
    pub position: u32,
}

pub struct Frames {
    pub all: Vec<Frame>,
    pub logs: Vec<Owned>,
    pub full: bool,
    pub coarse: bool,
    bytes: Vec<u8>,
    open: Vec<usize>,
    pub most_bytes: usize,
    top_only: bool,
    skipped: usize,
}

const FRAME_BYTES: usize = std::mem::size_of::<Frame>();

impl Frames {
    pub fn new(most_bytes: usize, top_only: bool) -> Frames {
        Frames { all: Vec::new(), logs: Vec::new(), full: false, coarse: false, bytes: Vec::new(), open: Vec::new(), most_bytes, top_only, skipped: 0 }
    }

    pub fn slice(&self, span: Span) -> Result<&[u8], Trouble> {
        let end = span.start.checked_add(span.len).ok_or(Trouble::BadFrame)?;
        self.bytes.get(span.start..end).ok_or(Trouble::BadFrame)
    }

    fn keep(&mut self, bytes: &[u8], near: Span) -> Span {
        if bytes.is_empty() {
            return Span::default();
        }
        if near.len == bytes.len() && self.slice(near).is_ok_and(|held| held == bytes) {
            return near;
        }
        if self.bytes.len().saturating_add(self.all.len().saturating_mul(FRAME_BYTES)).saturating_add(bytes.len()) > self.most_bytes {
            self.full = true;
            return Span::default();
        }
        let start = self.bytes.len();
        self.bytes.extend_from_slice(bytes);
        Span { start, len: bytes.len() }
    }

    fn settle_logs(&mut self, count: usize) {
        let Some(frame) = self.open.last().copied() else {
            return;
        };
        let Some(entry) = self.all.get(frame) else {
            return;
        };
        let position = entry.calls;
        while self.logs.len() < count {
            self.logs.push(Owned { frame, position });
        }
    }

    pub fn enter(&mut self, entered: &Entered) {
        if self.full {
            return;
        }
        if self.skipped == 0 {
            self.settle_logs(entered.logs);
        }
        if self.top_only && !self.open.is_empty() {
            self.skipped = self.skipped.saturating_add(1);
            return;
        }
        if self.bytes.len().saturating_add(self.all.len().saturating_add(1).saturating_mul(FRAME_BYTES)) > self.most_bytes {
            self.full = true;
            return;
        }
        let place = self.all.len();
        let mut parent = place;
        let mut near = Span::default();
        if let Some(top) = self.open.last().copied() {
            if let Some(entry) = self.all.get_mut(top) {
                entry.calls = entry.calls.saturating_add(1);
                near = entry.input;
                parent = top;
            }
        }
        let input = self.keep(entered.input, near);
        self.all.push(Frame {
            kind: entered.kind,
            depth: entered.depth,
            parent,
            from: entered.from,
            to: entered.to,
            value: entered.value,
            native: entered.native,
            calls: 0,
            gas: entered.gas,
            reservoir: entered.state_gas,
            used: 0,
            execution: 0,
            state: 0,
            end: End::Success,
            input,
            output: Span::default(),
            first_log: entered.logs,
        });
        self.open.push(place);
    }

    pub fn leave<D: Database>(&mut self, journal: &Journal<D>, left: &Left) {
        if self.full {
            return;
        }
        if self.skipped > 0 {
            self.skipped -= 1;
            while self.logs.len() < journal.logs().len() {
                self.logs.push(Owned { frame: usize::MAX, position: 0 });
            }
            self.logs.truncate(journal.logs().len());
            return;
        }
        let Some(place) = self.open.last().copied() else {
            return;
        };
        let end = match left.status {
            ExitStatus::Success => End::Success,
            ExitStatus::Revert => End::Revert,
            ExitStatus::Halt(reason) => End::Halt(left.fault.unwrap_or(Fault::Halt(reason))),
        };
        if end == End::Success {
            self.settle_logs(journal.logs().len());
        } else if let Some(entry) = self.all.get(place) {
            self.logs.truncate(entry.first_log);
        }
        if left.may_end_itself || matches!(end, End::Halt(Fault::Halt(_))) {
            self.coarse = true;
        }
        self.open.pop();
        let near = if place.saturating_add(1) < self.all.len() {
            self.all.last().map_or(Span::default(), |entry| entry.output)
        } else {
            Span::default()
        };
        let output = match end {
            End::Halt(_) => Span::default(),
            _ => self.keep(left.output, near),
        };
        let Some(frame) = self.all.get_mut(place) else {
            return;
        };
        let (execution, state) = net_use(frame.gas, frame.reservoir, left.gas, &left.reserve);
        frame.used = frame.gas.saturating_sub(left.gas);
        frame.execution = execution;
        frame.state = state;
        frame.end = end;
        frame.output = output;
    }
}

fn net_use(gas: u64, reservoir: u64, gas_left: u64, reserve: &Reserve) -> (u64, i64) {
    let state = (reservoir as i128) - (reserve.left as i128) + (reserve.spilled as i128);
    let execution = (gas as i128) - (gas_left as i128) - (reserve.spilled as i128);
    let state = if state < i64::MIN as i128 {
        i64::MIN
    } else if state > i64::MAX as i128 {
        i64::MAX
    } else {
        state as i64
    };
    let execution = if execution <= 0 {
        0
    } else if execution > u64::MAX as i128 {
        u64::MAX
    } else {
        execution as u64
    };
    (execution, state)
}
