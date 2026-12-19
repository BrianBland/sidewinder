use std::ffi::{c_int, c_long};

unsafe extern "C" {
    #[link_name = "syscall"]
    pub fn syscall0(number: c_long) -> c_long;

    #[link_name = "syscall"]
    pub fn syscall1(number: c_long, a: c_long) -> c_long;

    #[link_name = "syscall"]
    pub fn syscall2(number: c_long, a: c_long, b: c_long) -> c_long;

    #[link_name = "syscall"]
    pub fn syscall3(number: c_long, a: c_long, b: c_long, c: c_long) -> c_long;

    #[link_name = "syscall"]
    pub fn syscall4(number: c_long, a: c_long, b: c_long, c: c_long, d: c_long) -> c_long;

    #[link_name = "syscall"]
    pub fn syscall5(number: c_long, a: c_long, b: c_long, c: c_long, d: c_long, e: c_long) -> c_long;

    #[link_name = "syscall"]
    pub fn syscall6(number: c_long, a: c_long, b: c_long, c: c_long, d: c_long, e: c_long, f: c_long) -> c_long;

    #[link_name = "__errno_location"]
    pub fn errno_location() -> *mut c_int;
}
