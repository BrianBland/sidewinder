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

macro_rules! put_u16 {
    ($bytes:expr, $at:expr, $value:expr) => {{
        let b = ($value as u16).to_ne_bytes();
        $bytes[$at] = b[0];
        $bytes[$at + 1] = b[1];
    }};
}

macro_rules! put_u32 {
    ($bytes:expr, $at:expr, $value:expr) => {{
        let b = ($value as u32).to_ne_bytes();
        $bytes[$at] = b[0];
        $bytes[$at + 1] = b[1];
        $bytes[$at + 2] = b[2];
        $bytes[$at + 3] = b[3];
    }};
}

macro_rules! put_u64 {
    ($bytes:expr, $at:expr, $value:expr) => {{
        let b = ($value as u64).to_ne_bytes();
        $bytes[$at] = b[0];
        $bytes[$at + 1] = b[1];
        $bytes[$at + 2] = b[2];
        $bytes[$at + 3] = b[3];
        $bytes[$at + 4] = b[4];
        $bytes[$at + 5] = b[5];
        $bytes[$at + 6] = b[6];
        $bytes[$at + 7] = b[7];
    }};
}

impl Sqe {
    fn blank(opcode: u8, fd: i32, user_data: u64) -> Sqe {
        let mut sqe = Sqe { bytes: [0u8; SQE_SIZE] };
        sqe.bytes[SQE_OPCODE] = opcode;
        put_u32!(sqe.bytes, SQE_FD, fd as u32);
        put_u64!(sqe.bytes, SQE_USER_DATA, user_data);
        sqe
    }

    fn transfer(opcode: u8, fd: i32, address: usize, len: u32, offset: u64, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(opcode, fd, user_data);
        put_u64!(sqe.bytes, SQE_ADDR, address as u64);
        put_u32!(sqe.bytes, SQE_LEN, len);
        put_u64!(sqe.bytes, SQE_OFF, offset);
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
        put_u16!(sqe.bytes, SQE_BUF_INDEX, buffer_index);
        sqe
    }

    pub fn write_fixed(fd: i32, data: *const u8, len: u32, offset: u64, buffer_index: u16, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_WRITE_FIXED, fd, data as usize, len, offset, user_data);
        put_u16!(sqe.bytes, SQE_BUF_INDEX, buffer_index);
        sqe
    }

    pub fn fsync(fd: i32, fsync_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(IORING_OP_FSYNC, fd, user_data);
        put_u32!(sqe.bytes, SQE_FSYNC_FLAGS, fsync_flags);
        sqe
    }

    pub fn openat(directory_fd: i32, path_with_nul: *const u8, open_flags: u32, mode: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_OPENAT, directory_fd, path_with_nul as usize, mode, 0, user_data);
        put_u32!(sqe.bytes, SQE_OPEN_FLAGS, open_flags);
        sqe
    }

    pub fn close(fd: i32, user_data: u64) -> Sqe {
        Sqe::blank(IORING_OP_CLOSE, fd, user_data)
    }

    pub fn send(fd: i32, data: *const u8, len: u32, msg_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_SEND, fd, data as usize, len, 0, user_data);
        put_u32!(sqe.bytes, SQE_MSG_FLAGS, msg_flags);
        sqe
    }

    pub fn recv(fd: i32, buffer: *mut u8, len: u32, msg_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_RECV, fd, buffer as usize, len, 0, user_data);
        put_u32!(sqe.bytes, SQE_MSG_FLAGS, msg_flags);
        sqe
    }

    pub fn accept(fd: i32, peer: *mut u8, peer_len: *mut u32, accept_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(IORING_OP_ACCEPT, fd, user_data);
        put_u64!(sqe.bytes, SQE_ADDR, peer as usize as u64);
        put_u64!(sqe.bytes, SQE_ADDR2, peer_len as usize as u64);
        put_u32!(sqe.bytes, SQE_ACCEPT_FLAGS, accept_flags);
        sqe
    }

    pub fn connect(fd: i32, address: *const u8, address_len: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::blank(IORING_OP_CONNECT, fd, user_data);
        put_u64!(sqe.bytes, SQE_ADDR, address as usize as u64);
        put_u64!(sqe.bytes, SQE_OFF, address_len as u64);
        sqe
    }

    pub fn timeout(duration: *const Timespec, completions: u32, timeout_flags: u32, user_data: u64) -> Sqe {
        let mut sqe = Sqe::transfer(IORING_OP_TIMEOUT, NO_FD, duration as usize, 1, completions as u64, user_data);
        put_u32!(sqe.bytes, SQE_TIMEOUT_FLAGS, timeout_flags);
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
        u64::from_ne_bytes([
            self.bytes[SQE_USER_DATA],
            self.bytes[SQE_USER_DATA + 1],
            self.bytes[SQE_USER_DATA + 2],
            self.bytes[SQE_USER_DATA + 3],
            self.bytes[SQE_USER_DATA + 4],
            self.bytes[SQE_USER_DATA + 5],
            self.bytes[SQE_USER_DATA + 6],
            self.bytes[SQE_USER_DATA + 7],
        ])
    }

    pub fn as_bytes(&self) -> &[u8; SQE_SIZE] {
        &self.bytes
    }
}
