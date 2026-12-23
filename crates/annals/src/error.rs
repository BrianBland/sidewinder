#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Io(i32),
    Damaged,
    Stopped,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flaw {
    Foreign,
    Version(u32),
    Chain(u64),
    Damaged,
    Io(i32),
}

const ENOENT: i32 = 2;

impl From<ledger::Error> for Error {
    fn from(error: ledger::Error) -> Error {
        match error {
            ledger::Error::Io(errno) => Error::Io(errno),
            ledger::Error::Damaged => Error::Damaged,
            ledger::Error::Gone => Error::Io(ENOENT),
        }
    }
}

impl From<Error> for Flaw {
    fn from(error: Error) -> Flaw {
        match error {
            Error::Io(errno) => Flaw::Io(errno),
            Error::Damaged | Error::Stopped => Flaw::Damaged,
        }
    }
}
