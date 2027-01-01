#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Awaited {
    Block([u8; 32]),
    Import([u8; 32]),
    Slot(u64),
    Shuffling(u64, [u8; 32]),
    Payload([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Ignore(&'static str),
    Reject(&'static str),
    Wait(&'static str, Awaited),
}

pub type Verdict = Result<(), Refusal>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Accept,
    Ignore,
    Reject,
}

pub const MALFORMED: Refusal = Refusal::Reject("message is not well formed");
pub const TOO_OLD: Refusal = Refusal::Ignore("message is older than what is remembered");

pub fn kind(verdict: &Verdict) -> Kind {
    match verdict {
        Ok(()) => Kind::Accept,
        Err(Refusal::Ignore(_) | Refusal::Wait(_, _)) => Kind::Ignore,
        Err(Refusal::Reject(_)) => Kind::Reject,
    }
}
