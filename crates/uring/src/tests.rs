use sys::file;
use sysraw::memory::{Mapping, PAGE_4K};
use sys::net;
use sys::numbers::ENOMEM;
use sysraw::numbers::*;
use sys::time;

use crate::layout::*;
use crate::ring::{Config, Cqe, Ring};
use crate::sqe::{CURRENT_POSITION, Sqe, iovec, timespec};

fn pattern(i: usize, salt: usize) -> u8 {
    ((i * 37 + salt * 11 + 3) % 253) as u8
}

fn complete_one(ring: &mut Ring, sqe: Sqe) -> Cqe {
    assert!(unsafe { ring.push(&sqe) });
    assert!(ring.submit_and_wait(1).unwrap() == 1);
    let cqe = ring.pop().unwrap();
    assert!(cqe.user_data == sqe.user_data());
    assert!(ring.pop().is_none());
    cqe
}

fn hex_digit(nibble: u8) -> u8 {
    if nibble < 10 { b'0' + nibble } else { b'a' + (nibble - 10) }
}

fn temporary_file() -> i32 {
    let prefix = b"/tmp/sidewinder_uring_";
    let mut random = [0u8; 8];
    file::fill_random(&mut random).unwrap();
    let mut path = [0u8; 64];
    let mut len = 0;
    while len < prefix.len() {
        path[len] = prefix[len];
        len += 1;
    }
    let mut i = 0;
    while i < 8 {
        path[len] = hex_digit(random[i] >> 4);
        path[len + 1] = hex_digit(random[i] & 15);
        len += 2;
        i += 1;
    }
    match file::openat(AT_FDCWD, &path[0..len + 1], O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0o600) {
        Ok(fd) => {
            file::unlinkat(AT_FDCWD, &path[0..len + 1], 0).unwrap();
            fd
        }
        Err(_) => file::memfd_create(b"sidewinder_uring\0", MFD_CLOEXEC).unwrap(),
    }
}

#[test]
fn layout_matches_the_kernel_ring() {
    let ring = Ring::new(Config::new(8)).unwrap();
    assert!(ring.sq_entries() == 8);
    assert!(ring.cq_entries() == 16);
    assert!(ring.sq_space() == 8);
    assert!(ring.cq_ready() == 0);
    assert!(ring.single_mapping() == (ring.features() & IORING_FEAT_SINGLE_MMAP != 0));
    assert!(ring.mapped_bytes() >= 8 * SQE_SIZE + 16 * CQE_SIZE);
    let sized = Ring::new(Config::new(5).cq_entries(64)).unwrap();
    assert!(sized.sq_entries() == 8);
    assert!(sized.cq_entries() == 64);
    assert!(Ring::new(Config::new(0)).is_err());
}

#[test]
fn nops_round_trip_with_their_user_data() {
    let mut ring = Ring::new(Config::new(8)).unwrap();
    let tags = [0x1111_0000_0000_0001u64, 0xffff_ffff_ffff_fffe, 42];
    let mut i = 0;
    while i < 3 {
        assert!(unsafe { ring.push(&Sqe::nop(tags[i])) });
        i += 1;
    }
    assert!(ring.sq_space() == 5);
    assert!(ring.cq_ready() == 0);
    assert!(ring.submit_and_wait(3).unwrap() == 3);
    assert!(ring.sq_space() == 8);
    assert!(ring.cq_ready() == 3);
    let mut seen = [false; 3];
    let mut popped = 0;
    while popped < 3 {
        let cqe = ring.pop().unwrap();
        assert!(cqe.result == 0);
        let mut j = 0;
        while j < 3 {
            if cqe.user_data == tags[j] {
                assert!(!seen[j]);
                seen[j] = true;
            }
            j += 1;
        }
        popped += 1;
    }
    assert!(seen[0] && seen[1] && seen[2]);
    assert!(ring.pop().is_none());
    assert!(ring.sq_dropped() == 0 && ring.cq_overflow() == 0);
}

#[test]
fn full_submission_queue_refuses_more() {
    let mut ring = Ring::new(Config::new(2)).unwrap();
    assert!(unsafe { ring.push(&Sqe::nop(1)) });
    assert!(unsafe { ring.push(&Sqe::nop(2)) });
    assert!(!unsafe { ring.push(&Sqe::nop(3)) });
    assert!(ring.submit().unwrap() == 2);
    assert!(unsafe { ring.push(&Sqe::nop(3)) });
    assert!(ring.submit_and_wait(3).unwrap() == 1);
    let mut sum = 0;
    while let Some(cqe) = ring.pop() {
        sum += cqe.user_data;
    }
    assert!(sum == 6);
}

#[test]
fn write_then_read_a_file_through_the_ring() {
    let mut ring = Ring::new(Config::new(4)).unwrap();
    let fd = temporary_file();
    let len = 3 * PAGE_4K + 123;
    let mut written = Mapping::anonymous(len, 0).unwrap();
    let read_back = Mapping::anonymous(len, 0).unwrap();
    {
        let bytes = unsafe { written.as_mut_slice() };
        let mut i = 0;
        while i < len {
            bytes[i] = pattern(i, 1);
            i += 1;
        }
    }
    let offset = 517u64;
    let write = complete_one(&mut ring, Sqe::write(fd, written.as_ptr(), len as u32, offset, 10));
    assert!(write.result == len as i32);

    let mut probe = [0u8; 300];
    assert!(file::pread(fd, &mut probe, offset + 4000).unwrap() == 300);
    let mut i = 0;
    while i < 300 {
        assert!(probe[i] == pattern(4000 + i, 1));
        i += 1;
    }
    assert!(file::pread(fd, &mut probe, offset + len as u64).unwrap() == 0);

    let sync = complete_one(&mut ring, Sqe::fsync(fd, 0, 11));
    assert!(sync.result == 0);
    let data_sync = complete_one(&mut ring, Sqe::fsync(fd, IORING_FSYNC_DATASYNC, 12));
    assert!(data_sync.result == 0);

    let read = complete_one(&mut ring, Sqe::read(fd, read_back.as_ptr(), len as u32, offset, 13));
    assert!(read.result == len as i32);
    {
        let bytes = unsafe { read_back.as_slice() };
        let mut j = 0;
        while j < len {
            assert!(bytes[j] == pattern(j, 1));
            j += 1;
        }
    }
    let short = complete_one(&mut ring, Sqe::read(fd, read_back.as_ptr(), 100, offset + len as u64 - 40, 14));
    assert!(short.result == 40);
    let bad = complete_one(&mut ring, Sqe::read(-1, read_back.as_ptr(), 100, 0, 15));
    assert!(bad.result == -EBADF);
    let unsynced = complete_one(&mut ring, Sqe::fsync(-1, 0, 16));
    assert!(unsynced.result == -EBADF);
    file::close(fd).unwrap();
}

#[test]
fn vectored_io_gathers_and_scatters() {
    let mut ring = Ring::new(Config::new(4)).unwrap();
    let fd = temporary_file();
    let mut head = [0u8; 100];
    let mut tail = [0u8; 200];
    let mut i = 0;
    while i < 100 {
        head[i] = pattern(i, 2);
        i += 1;
    }
    while i < 300 {
        tail[i - 100] = pattern(i, 2);
        i += 1;
    }
    let out = [iovec(head.as_mut_slice().as_mut_ptr(), 100), iovec(tail.as_mut_slice().as_mut_ptr(), 200)];
    let write = complete_one(&mut ring, Sqe::writev(fd, out.as_slice().as_ptr(), 2, 0, 20));
    assert!(write.result == 300);
    let mut first = [0u8; 250];
    let mut second = [0u8; 50];
    let into = [iovec(first.as_mut_slice().as_mut_ptr(), 250), iovec(second.as_mut_slice().as_mut_ptr(), 50)];
    let read = complete_one(&mut ring, Sqe::readv(fd, into.as_slice().as_ptr(), 2, 0, 21));
    assert!(read.result == 300);
    let mut j = 0;
    while j < 250 {
        assert!(first[j] == pattern(j, 2));
        j += 1;
    }
    while j < 300 {
        assert!(second[j - 250] == pattern(j, 2));
        j += 1;
    }
    let early = complete_one(&mut ring, Sqe::write(fd, tail.as_slice().as_ptr(), 4, CURRENT_POSITION, 22));
    assert!(early.result == 4);
    let late = complete_one(&mut ring, Sqe::write(fd, tail.as_slice()[4..8].as_ptr(), 4, CURRENT_POSITION, 23));
    assert!(late.result == 4);
    let mut start = [0u8; 9];
    assert!(file::pread(fd, &mut start, 0).unwrap() == 9);
    let mut k = 0;
    while k < 8 {
        assert!(start[k] == pattern(100 + k, 2));
        k += 1;
    }
    assert!(start[8] == pattern(8, 2));
    file::close(fd).unwrap();
}

#[test]
fn timeout_fires_after_its_duration() {
    let mut ring = Ring::new(Config::new(4)).unwrap();
    let duration_nanos = 20_000_000i64;
    let duration = timespec(0, duration_nanos);
    let before = time::monotonic_nanos();
    let cqe = complete_one(&mut ring, Sqe::timeout(&duration, 0, 0, 30));
    let elapsed = time::monotonic_nanos() - before;
    assert!(cqe.result == -ETIME);
    assert!(elapsed >= duration_nanos as u64);
    assert!(elapsed < 20_000_000_000);

    let long = timespec(30, 0);
    assert!(unsafe { ring.push(&Sqe::timeout(&long, 1, 0, 31)) });
    assert!(unsafe { ring.push(&Sqe::nop(32)) });
    let started = time::monotonic_nanos();
    assert!(ring.submit_and_wait(2).unwrap() == 2);
    assert!(time::monotonic_nanos() - started < 20_000_000_000);
    let mut timeout_result = 1;
    let mut nop_result = 1;
    while let Some(done) = ring.pop() {
        if done.user_data == 31 {
            timeout_result = done.result;
        }
        if done.user_data == 32 {
            nop_result = done.result;
        }
    }
    assert!(timeout_result == 0 && nop_result == 0);
}

#[test]
fn openat_and_close_through_the_ring() {
    let mut ring = Ring::new(Config::new(4)).unwrap();
    let path = b"/\0";
    let flags = (O_RDONLY | O_DIRECTORY | O_CLOEXEC) as u32;
    let opened = complete_one(&mut ring, Sqe::openat(AT_FDCWD, path.as_slice().as_ptr(), flags, 0, 40));
    assert!(opened.result >= 0);
    let missing = b"/nonexistent_sidewinder_uring/x\0";
    let failed = complete_one(&mut ring, Sqe::openat(AT_FDCWD, missing.as_slice().as_ptr(), O_RDONLY as u32, 0, 41));
    assert!(failed.result == -ENOENT);
    let mut entry = [0u8; 8];
    match file::pread(opened.result, &mut entry, 0) {
        Ok(_) => assert!(false),
        Err(errno) => assert!(errno.0 == EISDIR),
    }
    let closed = complete_one(&mut ring, Sqe::close(opened.result, 42));
    assert!(closed.result == 0);
    let invalid = complete_one(&mut ring, Sqe::close(-1, 43));
    assert!(invalid.result == -EBADF);
}

#[test]
fn registered_buffers_and_files_carry_fixed_io() {
    let mut ring = Ring::new(Config::new(4)).unwrap();
    let fd = temporary_file();
    let len = 2 * PAGE_4K;
    let mut source = Mapping::anonymous(len, 0).unwrap();
    let target = Mapping::anonymous(len, 0).unwrap();
    {
        let bytes = unsafe { source.as_mut_slice() };
        let mut i = 0;
        while i < len {
            bytes[i] = pattern(i, 3);
            i += 1;
        }
    }
    let buffers = [iovec(source.as_ptr(), len), iovec(target.as_ptr(), len)];
    let mut outcome = unsafe { ring.register_buffers(&buffers) };
    let mut waits = 0;
    while waits < 400 && matches!(outcome, Err(error) if error.0 == ENOMEM) {
        time::nanosleep(0, 50_000_000).unwrap();
        outcome = unsafe { ring.register_buffers(&buffers) };
        waits += 1;
    }
    outcome.unwrap();
    ring.register_files(&[fd]).unwrap();

    let write = complete_one(&mut ring, Sqe::write_fixed(0, source.as_ptr(), len as u32, 0, 0, 50).fixed_file());
    assert!(write.result == len as i32);
    let read = complete_one(&mut ring, Sqe::read_fixed(0, target.as_ptr(), len as u32, 0, 1, 51).fixed_file());
    assert!(read.result == len as i32);
    {
        let bytes = unsafe { target.as_slice() };
        let mut j = 0;
        while j < len {
            assert!(bytes[j] == pattern(j, 3));
            j += 1;
        }
    }
    let wrong_buffer = complete_one(&mut ring, Sqe::read_fixed(0, source.as_ptr(), 16, 0, 1, 52).fixed_file());
    assert!(wrong_buffer.result == -EFAULT);
    let wrong_file = complete_one(&mut ring, Sqe::read_fixed(7, target.as_ptr(), 16, 0, 1, 53).fixed_file());
    assert!(wrong_file.result == -EBADF);

    ring.unregister_files().unwrap();
    ring.unregister_buffers().unwrap();
    assert!(ring.unregister_buffers().is_err());
    let unregistered = complete_one(&mut ring, Sqe::read_fixed(fd, target.as_ptr(), 16, 0, 1, 54));
    assert!(unregistered.result == -EFAULT);
    file::close(fd).unwrap();
}

#[test]
fn poll_drives_a_chain_past_the_ring_size() {
    let mut ring = Ring::new(Config::new(2)).unwrap();
    let total = 23u64;
    let mut completed = 0u64;
    let mut sum = 0u64;
    assert!(unsafe { ring.push(&Sqe::nop(1)) });
    let mut rounds = 0;
    while completed < total {
        let handled = ring
            .poll(1, |ring: &mut Ring, cqe: Cqe| {
                completed += 1;
                sum += cqe.user_data;
                assert!(cqe.result == 0);
                if cqe.user_data < total {
                    assert!(unsafe { ring.push(&Sqe::nop(cqe.user_data + 1)) });
                }
            })
            .unwrap();
        assert!(handled >= 1);
        rounds += 1;
        assert!(rounds <= 64);
    }
    assert!(completed == total);
    assert!(sum == total * (total + 1) / 2);
    assert!(ring.cq_ready() == 0 && ring.sq_space() == 2);
    assert!(ring.poll(0, |_ring: &mut Ring, _cqe: Cqe| assert!(false)).unwrap() == 0);
}

#[test]
fn eventfd_counts_completions() {
    let mut ring = Ring::new(Config::new(4)).unwrap();
    let eventfd = file::eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK).unwrap();
    ring.register_eventfd(eventfd).unwrap();
    assert!(unsafe { ring.push(&Sqe::nop(60)) });
    assert!(unsafe { ring.push(&Sqe::nop(61)) });
    assert!(ring.submit_and_wait(2).unwrap() == 2);
    let mut counter = [0u8; 8];
    assert!(file::read(eventfd, &mut counter).unwrap() == 8);
    let signals = u64::from_ne_bytes(counter);
    assert!(signals >= 1 && signals <= 2);
    ring.unregister_eventfd().unwrap();
    file::close(eventfd).unwrap();
}

#[test]
fn a_ring_keeps_the_limits_of_its_workers() {
    std::thread::spawn(|| {
        let ring = Ring::new(Config::new(4)).unwrap();
        let (bounded, unbounded) = ring.most_workers(1, 0).unwrap();
        assert!(bounded > 1 && unbounded > 1);
        assert_eq!(ring.most_workers(0, 3), Ok((1, unbounded)));
        assert_eq!(ring.most_workers(0, 0), Ok((1, 3)));
    })
    .join()
    .unwrap();
}

#[test]
fn loopback_tcp_through_the_ring() {
    let mut ring = Ring::new(Config::new(8)).unwrap();
    let listener = net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).unwrap();
    net::bind(listener, &net::sockaddr_in([127, 0, 0, 1], 0)).unwrap();
    net::listen(listener, 4).unwrap();
    let mut bound = [0u8; SOCKADDR_IN_SIZE];
    net::getsockname(listener, &mut bound).unwrap();
    let port = net::sockaddr_port(&bound).unwrap();
    let client = net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).unwrap();

    let target = net::sockaddr_in([127, 0, 0, 1], port);
    let mut peer = [0u8; SOCKADDR_IN_SIZE];
    let mut peer_len = [SOCKADDR_IN_SIZE as u32; 1];
    let accept = Sqe::accept(
        listener,
        peer.as_mut_slice().as_mut_ptr(),
        peer_len.as_mut_slice().as_mut_ptr(),
        SOCK_CLOEXEC as u32,
        70,
    );
    let connect = Sqe::connect(client, target.as_slice().as_ptr(), SOCKADDR_IN_SIZE as u32, 71);
    assert!(unsafe { ring.push(&accept) });
    assert!(unsafe { ring.push(&connect) });
    assert!(ring.submit_and_wait(2).unwrap() == 2);
    let mut server = -1;
    let mut connected = -1;
    while let Some(cqe) = ring.pop() {
        if cqe.user_data == 70 {
            server = cqe.result;
        }
        if cqe.user_data == 71 {
            connected = cqe.result;
        }
    }
    assert!(server >= 0 && connected == 0);
    assert!(peer_len[0] as usize == SOCKADDR_IN_SIZE);
    let mut client_name = [0u8; SOCKADDR_IN_SIZE];
    net::getsockname(client, &mut client_name).unwrap();
    assert!(net::sockaddr_port(&peer) == net::sockaddr_port(&client_name));

    let message = b"blocks over io_uring";
    let mut received = [0u8; 64];
    let recv = Sqe::recv(server, received.as_mut_slice().as_mut_ptr(), 64, 0, 72);
    let send = Sqe::send(client, message.as_slice().as_ptr(), message.len() as u32, MSG_NOSIGNAL as u32, 73);
    assert!(unsafe { ring.push(&recv) });
    assert!(unsafe { ring.push(&send) });
    assert!(ring.submit_and_wait(2).unwrap() == 2);
    let mut received_len = -1;
    let mut sent_len = -1;
    while let Some(cqe) = ring.pop() {
        if cqe.user_data == 72 {
            received_len = cqe.result;
        }
        if cqe.user_data == 73 {
            sent_len = cqe.result;
        }
    }
    assert!(sent_len == message.len() as i32 && received_len == message.len() as i32);
    let mut i = 0;
    while i < message.len() {
        assert!(received[i] == message[i]);
        i += 1;
    }
    let closed = complete_one(&mut ring, Sqe::close(server, 74));
    assert!(closed.result == 0);
    assert!(file::read(client, &mut received).unwrap() == 0);
    file::close(client).unwrap();
    file::close(listener).unwrap();
}

#[test]
fn sqpoll_thread_consumes_submissions() {
    let mut ring = match Ring::new(Config::new(4).sqpoll(50)) {
        Ok(ring) => ring,
        Err(errno) => {
            assert!(errno.0 == EPERM);
            return;
        }
    };
    assert!(ring.setup_flags() & IORING_SETUP_SQPOLL != 0);
    let mut round = 0u64;
    while round < 6 {
        assert!(unsafe { ring.push(&Sqe::nop(100 + round)) });
        ring.submit_and_wait(1).unwrap();
        let cqe = ring.pop().unwrap();
        assert!(cqe.user_data == 100 + round && cqe.result == 0);
        if round == 2 {
            time::nanosleep(0, 120_000_000).unwrap();
        }
        round += 1;
    }
    assert!(ring.pop().is_none());
}
