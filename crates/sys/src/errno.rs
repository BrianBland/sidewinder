#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Errno(pub i32);

pub fn count(answer: isize) -> Result<usize, Errno> {
    if answer < 0 {
        Err(Errno(0isize.wrapping_sub(answer) as i32))
    } else {
        Ok(answer as usize)
    }
}

pub fn descriptor(answer: isize) -> Result<i32, Errno> {
    match count(answer) {
        Ok(fd) => Ok(fd as i32),
        Err(errno) => Err(errno),
    }
}

pub fn unit(answer: isize) -> Result<(), Errno> {
    match count(answer) {
        Ok(_) => Ok(()),
        Err(errno) => Err(errno),
    }
}

pub fn refusal(errno: i32) -> isize {
    0isize.wrapping_sub(errno as isize)
}
