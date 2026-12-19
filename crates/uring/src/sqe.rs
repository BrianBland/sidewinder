use crate::layout::*;

pub type IoVec = [u64; 2];
pub type Timespec = [i64; 2];

pub const NO_FD: i32 = -1;
pub const CURRENT_POSITION: u64 = 0xffff_ffff_ffff_ffff;

pub fn iovec(base: *mut u8, len: usize) -> IoVec {
    [base as usize as u64, len as u64]
}

pub fn timespec(seconds: i64, nanos: i64) -> Timespec {
    [seconds, nanos]
}

#[derive(Clone, Copy)]
pub struct Sqe {
    bytes: [u8; SQE_SIZE],
}

impl Sqe {
    fn put_u16(&mut self, at: usize, value: u16) {
        let bytes = value.to_ne_bytes();
        let mut i = 0;
        while i < 2 {
            self.bytes[at + i] = bytes[i];
            i += 1;
        }
    }

    fn put_u32(&mut self, at: usize, value: u32) {
        let bytes = value.to_ne_bytes();
        let mut i = 0;
        while i < 4 {
            self.bytes[at + i] = bytes[i];
            i += 1;
        }
    }

    fn put_u64(&mut self, at: usize, value: u64) {
        let bytes = value.to_ne_bytes();
        let mut i = 0;
        while i < 8 {
            self.bytes[at + i] = bytes[i];
            i += 1;
        }
    }

    fn blank(opcode: u8, fd: i32, user_data: u64) -> Sqe {
        let mut sqe = Sqe { bytes: [0u8; SQE_SIZE] };
        sqe.bytes[SQE_OPCODE] = opcode;
        sqe.put_u32(SQE_FD, fd as u32);
        sqe.put_u64(SQE_USER_DATA, user_data);
        sqe
    }

    fn transfer(opcode: u8, fd: i32, address: usize, len: u32, offset: u64, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(opcode, fd, user_data);
        sqe.put_u64(SQE_ADDR, address as u64);
        sqe.put_u32(SQE_LEN, len);
        sqe.put_u64(SQE_OFF, offset);
        sqe
    }

    pub fn nop(user_data: u64) -> Sqe {
        Sqe::blank(IORING_OP_NOP, NO_FD, user_data)
    }

    pub fn read(fd: i32, buffer: *mut u8, len: u32, offset: u64, user_data: u64) -> Sqe {
        Sqe::transfer(IORING_OP_READ, fd, buffer as usize, len, offset, user_data)
    }

    pub fn write(fd: i32, data: *const u8, len: u32, offset: u64, user_data: u64) -> Sqe {
        Sqe::transfer(IORING_OP_WRITE, fd, data as usize, len, offset, user_data)
    }

    pub fn readv(fd: i32, iovecs: *const IoVec, count: u32, offset: u64, user_data: u64) -> Sqe {
        Sqe::transfer(IORING_OP_READV, fd, iovecs as usize, count, offset, user_data)
    }

    pub fn writev(fd: i32, iovecs: *const IoVec, count: u32, offset: u64, user_data: u64) -> Sqe {
        Sqe::transfer(IORING_OP_WRITEV, fd, iovecs as usize, count, offset, user_data)
    }

    pub fn read_fixed(fd: i32, buffer: *mut u8, len: u32, offset: u64, buffer_index: u16, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_READ_FIXED, fd, buffer as usize, len, offset, user_data);
        sqe.put_u16(SQE_BUF_INDEX, buffer_index);
        sqe
    }

    pub fn write_fixed(fd: i32, data: *const u8, len: u32, offset: u64, buffer_index: u16, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_WRITE_FIXED, fd, data as usize, len, offset, user_data);
        sqe.put_u16(SQE_BUF_INDEX, buffer_index);
        sqe
    }

    pub fn fsync(fd: i32, fsync_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(IORING_OP_FSYNC, fd, user_data);
        sqe.put_u32(SQE_FSYNC_FLAGS, fsync_flags);
        sqe
    }

    pub fn openat(directory_fd: i32, path_with_nul: *const u8, open_flags: u32, mode: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_OPENAT, directory_fd, path_with_nul as usize, mode, 0, user_data);
        sqe.put_u32(SQE_OPEN_FLAGS, open_flags);
        sqe
    }

    pub fn close(fd: i32, user_data: u64) -> Sqe {
        Sqe::blank(IORING_OP_CLOSE, fd, user_data)
    }

    pub fn send(fd: i32, data: *const u8, len: u32, msg_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_SEND, fd, data as usize, len, 0, user_data);
        sqe.put_u32(SQE_MSG_FLAGS, msg_flags);
        sqe
    }

    pub fn recv(fd: i32, buffer: *mut u8, len: u32, msg_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_RECV, fd, buffer as usize, len, 0, user_data);
        sqe.put_u32(SQE_MSG_FLAGS, msg_flags);
        sqe
    }

    pub fn accept(fd: i32, peer: *mut u8, peer_len: *mut u32, accept_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(IORING_OP_ACCEPT, fd, user_data);
        sqe.put_u64(SQE_ADDR, peer as usize as u64);
        sqe.put_u64(SQE_ADDR2, peer_len as usize as u64);
        sqe.put_u32(SQE_ACCEPT_FLAGS, accept_flags);
        sqe
    }

    pub fn connect(fd: i32, address: *const u8, address_len: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(IORING_OP_CONNECT, fd, user_data);
        sqe.put_u64(SQE_ADDR, address as usize as u64);
        sqe.put_u64(SQE_OFF, address_len as u64);
        sqe
    }

    pub fn timeout(duration: *const Timespec, completions: u32, timeout_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_TIMEOUT, NO_FD, duration as usize, 1, completions as u64, user_data);
        sqe.put_u32(SQE_TIMEOUT_FLAGS, timeout_flags);
        sqe
    }

    pub fn with_flags(self, flags: u8) -> Sqe {
        let mut sqe = self;
        sqe.bytes[SQE_FLAGS] = sqe.bytes[SQE_FLAGS] | flags;
        sqe
    }

    pub fn fixed_file(self) -> Sqe {
        self.with_flags(IOSQE_FIXED_FILE)
    }

    pub fn linked(self) -> Sqe {
        self.with_flags(IOSQE_IO_LINK)
    }

    pub fn user_data(&self) -> u64 {
        let mut bytes = [0u8; 8];
        let mut i = 0;
        while i < 8 {
            bytes[i] = self.bytes[SQE_USER_DATA + i];
            i += 1;
        }
        u64::from_ne_bytes(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SQE_SIZE] {
        &self.bytes
    }
}
