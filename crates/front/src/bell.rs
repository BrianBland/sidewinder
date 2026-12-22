use sys::numbers::EFD_CLOEXEC;
use sys::numbers::EFD_NONBLOCK;
use sys::Errno;

const POLLIN: i64 = 1;

pub struct Bell {
    fd: i32,
}

impl Bell {
    pub fn new() -> Result<Bell, Errno> {
        match sys::file::eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK) {
            Ok(fd) => Ok(Bell { fd }),
            Err(errno) => Err(errno),
        }
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn ring(&self) {
        let _ = sys::file::write(self.fd, &1u64.to_le_bytes());
    }

    pub fn quiet(&self) {
        let mut count = [0u8; 8];
        let _ = sys::file::read(self.fd, &mut count);
    }

    pub fn wait(&self, timeout_millis: i32) {
        let mut entries = [sys::net::pollfd(self.fd, POLLIN)];
        match sys::net::poll(&mut entries, timeout_millis) {
            Ok(0) => {}
            _ => self.quiet(),
        }
    }
}

impl Drop for Bell {
    fn drop(&mut self) {
        let _ = sys::file::close(self.fd);
    }
}
