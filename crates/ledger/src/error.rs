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
