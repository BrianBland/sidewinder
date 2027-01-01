use crate::raw;

pub use sys::Errno;

pub fn check(result: i64) -> Result<i64, Errno> {
    if result == -1 { Err(Errno(unsafe { raw::errno_location().read() })) } else { Ok(result) }
}

pub fn check_unit(result: i64) -> Result<(), Errno> {
    check(result).map(|_| ())
}
