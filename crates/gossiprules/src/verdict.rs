#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Awaited {
    Block([u8; 32]),
    Import([u8; 32]),
    Slot(u64),
    Shuffling(u64, [u8; 32]),
    Payload([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Ignore(&'static str),
    Reject(&'static str),
    Wait(&'static str, Awaited),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Accept,
    Ignore,
    Reject,
}

pub const MALFORMED: &str = "message is not well formed";
pub const TOO_OLD: &str = "message is older than what is remembered";

impl Verdict {
    pub fn kind(&self) -> Kind {
        match self {
            Verdict::Accept => Kind::Accept,
            Verdict::Ignore(_) => Kind::Ignore,
            Verdict::Wait(_, _) => Kind::Ignore,
            Verdict::Reject(_) => Kind::Reject,
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Verdict::Accept => "",
            Verdict::Ignore(reason) => reason,
            Verdict::Wait(reason, _) => reason,
            Verdict::Reject(reason) => reason,
        }
    }

    pub fn is_accept(&self) -> bool {
        match self {
            Verdict::Accept => true,
            _ => false,
        }
    }
}
