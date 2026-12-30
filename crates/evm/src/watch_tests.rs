use crate::chosen::contest::{run_watched, Case, Obs};
use crate::interpreter::Choice;
use crate::types::{Address, Database, ExitStatus};
use crate::{Entered, Fault, FrameKind, Journal, Left, Sight, Stepped, Watch};

#[derive(PartialEq, Eq, Debug, Clone)]
enum Seen {
    In { kind: FrameKind, depth: usize, from: Address, to: Address, input: Vec<u8>, value: [u64; 4], gas: u64, state_gas: u64, native: bool, logs: usize },
    Out { depth: usize, output: Vec<u8>, gas: u64, state_gas: u64, status: u8 },
}

#[derive(Default)]
struct Recorder<const STEPS: bool> {
    seen: Vec<Seen>,
    open: Vec<Option<u64>>,
    kinds: Vec<FrameKind>,
    halts: usize,
    heirs: usize,
    ended: bool,
    steps: usize,
    wrong: Vec<String>,
    sight: Option<(usize, u8, u64)>,
}

impl<const STEPS: bool> Recorder<STEPS> {
    fn ensure(&mut self, holds: bool, what: &str) {
        if !holds && self.wrong.len() < 5 {
            self.wrong.push(format!("{what} at step {}\n", self.steps));
        }
    }
}

impl<const STEPS: bool> Watch for Recorder<STEPS> {
    const FRAMES: bool = true;
    const STEPS: bool = STEPS;

    fn enter<D: Database>(&mut self, _journal: &mut Journal<D>, entered: &Entered) {
        self.ensure(entered.depth == self.open.len(), "a frame opens at another depth");
        self.ensure(self.sight.is_none(), "a frame opens within a step");
        self.open.push(None);
        self.kinds.push(entered.kind);
        if entered.kind != FrameKind::SelfDestruct {
            self.seen.push(Seen::In {
                kind: entered.kind,
                depth: entered.depth,
                from: entered.from,
                to: entered.to,
                input: entered.input.to_vec(),
                value: entered.value.0,
                gas: entered.gas,
                state_gas: entered.state_gas,
                native: entered.native,
                logs: entered.logs,
            });
        }
    }

    fn leave<D: Database>(&mut self, _journal: &mut Journal<D>, left: &Left) {
        self.open.pop();
        self.ensure(left.depth == self.open.len(), "a frame closes at another depth");
        let status = match left.status {
            ExitStatus::Success => 0,
            ExitStatus::Revert => 1,
            ExitStatus::Halt(_) => 2,
        };
        self.ensure((status == 2) == left.fault.is_some(), "a fault without a halt or a halt without a fault");
        if STEPS {
            self.ensure(!matches!(left.fault, Some(Fault::Halt(_))), &format!("a fault that names nothing: {:?}", left.fault));
        }
        self.halts += (status == 2) as usize;
        self.ended |= left.may_end_itself;
        if self.kinds.pop() == Some(FrameKind::SelfDestruct) {
            self.heirs += 1;
        } else {
            self.seen.push(Seen::Out { depth: left.depth, output: left.output.to_vec(), gas: left.gas, state_gas: left.reserve.left, status });
        }
    }

    fn step<D: Database>(&mut self, _journal: &mut Journal<D>, sight: &Sight) -> bool {
        self.ensure(sight.depth == self.open.len(), "a step at another depth");
        self.ensure(self.sight.is_none(), "a step within a step");
        if let Some(Some(expected)) = self.open.last().copied() {
            self.ensure(expected == sight.gas, "gas that is not what the last step left");
        }
        self.sight = Some((sight.pc, sight.op, sight.gas));
        self.steps += 1;
        true
    }

    fn stepped<D: Database>(&mut self, _journal: &mut Journal<D>, stepped: &Stepped) {
        let Some((_, op, gas)) = self.sight.take() else {
            self.wrong.push("a step ends that never began\n".to_string());
            return;
        };
        self.ensure(stepped.cost <= gas, "a step that costs more than there was");
        let moves = matches!(op, 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa) || stepped.state_cost != 0;
        if let Some(last) = self.open.last_mut() {
            *last = if moves { None } else { Some(gas.wrapping_sub(stepped.cost)) };
        }
    }
}

fn class(status: &str) -> &str {
    if status.starts_with("Halt") { "Halt" } else { status }
}

pub fn traced_apart(case: &Case, reference: &Obs) -> Option<String> {
    let mut steps = Recorder::<true>::default();
    let mut got = run_watched(case, Choice::Plain, 0, &mut steps);
    if class(&got.status) == class(&reference.status) {
        got.status = reference.status.clone();
    }
    if steps.halts > 0 {
        (got.reads_acc, got.reads_sto, got.env_reads) = (reference.reads_acc.clone(), reference.reads_sto.clone(), reference.env_reads);
    }
    let mut told = String::new();
    if got != *reference {
        told.push_str(&crate::chosen::contest::first_diff(reference, &got));
    }
    for wrong in &steps.wrong {
        told.push_str(wrong);
    }
    let mut frames = Recorder::<false>::default();
    let whole = run_watched(case, Choice::Natural, 0, &mut frames);
    if whole != *reference {
        told.push_str("frames alone: ");
        told.push_str(&crate::chosen::contest::first_diff(reference, &whole));
    }
    for wrong in &frames.wrong {
        told.push_str(wrong);
    }
    if frames.seen != steps.seen {
        let at = frames.seen.iter().zip(&steps.seen).take_while(|(left, right)| left == right).count();
        told.push_str(&format!("frame event {at}:\n  engine {:?}\n  traced {:?}\n", frames.seen.get(at), steps.seen.get(at)));
    }
    if steps.heirs > 0 && !(frames.ended && steps.ended) {
        told.push_str(&format!("{} frames ended themselves, engine says {}, traced says {}\n", steps.heirs, frames.ended, steps.ended));
    }
    if told.is_empty() { None } else { Some(told) }
}
