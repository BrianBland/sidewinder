#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Io(i32),
    Damaged,
    Gone,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flaw {
    Foreign,
    Version(u32),
    Chain(u64),
    Damaged,
    Io(i32),
}

impl Error {
    pub fn flaw(self) -> Flaw {
        match self {
            Error::Io(errno) => Flaw::Io(errno),
            Error::Damaged | Error::Gone => Flaw::Damaged,
        }
    }
}
