use crate::kernel::calls as kernel;

pub fn gettid() -> i32 {
    kernel::gettid() as i32
}

pub fn getpid() -> i32 {
    kernel::getpid() as i32
}

pub fn lowest_priority() -> bool {
    kernel::setpriority(0, 0, 19) == 0
}
