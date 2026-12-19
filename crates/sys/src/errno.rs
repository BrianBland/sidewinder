use crate::raw;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Errno(pub i32);

pub fn last() -> Errno {
    let location = unsafe { raw::errno_location() };
    Errno(unsafe { location.read() })
}

pub fn check(result: i64) -> Result<i64, Errno> {
    if result == -1 {
        Err(last())
    } else {
        Ok(result)
    }
}

pub fn check_unit(result: i64) -> Result<(), Errno> {
    match check(result) {
        Ok(_) => Ok(()),
        Err(errno) => Err(errno),
    }
}
