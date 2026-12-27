use crate::errno::Errno;
use crate::file;
use crate::net;
use crate::numbers::*;
use crate::thread;
use crate::time;

fn fails_with<T>(result: Result<T, Errno>, code: i32) -> bool {
    match result {
        Ok(_) => false,
        Err(errno) => errno.0 == code,
    }
}

#[test]
fn monotonic_clocks_advance_across_a_sleep() {
    let sleep_nanos = 3_000_000;
    let before = time::clock_gettime(CLOCK_MONOTONIC).unwrap();
    let raw_before = time::clock_nanos(CLOCK_MONOTONIC_RAW).unwrap();
    time::nanosleep(0, sleep_nanos).unwrap();
    let after = time::clock_gettime(CLOCK_MONOTONIC).unwrap();
    let raw_after = time::clock_nanos(CLOCK_MONOTONIC_RAW).unwrap();
    assert!(before.1 >= 0 && before.1 < time::NANOS_PER_SECOND);
    assert!(after.1 >= 0 && after.1 < time::NANOS_PER_SECOND);
    let elapsed = (after.0 - before.0) * time::NANOS_PER_SECOND + (after.1 - before.1);
    assert!(elapsed >= sleep_nanos);
    assert!(elapsed < 30 * time::NANOS_PER_SECOND);
    assert!(raw_after > raw_before);
    assert!(raw_after - raw_before >= (sleep_nanos as u64) / 2);
    let wall = time::clock_gettime(CLOCK_REALTIME).unwrap();
    assert!(wall.0 > before.0);
    assert!(fails_with(time::clock_gettime(-1), EINVAL));
}

#[test]
fn getrandom_fills_distinct_buffers() {
    let mut first = [0u8; 64];
    let mut second = [0u8; 64];
    file::fill_random(&mut first).unwrap();
    file::fill_random(&mut second).unwrap();
    let mut nonzero = 0;
    let mut differing = 0;
    let mut i = 0;
    while i < 64 {
        if first[i] != 0 {
            nonzero += 1;
        }
        if first[i] != second[i] {
            differing += 1;
        }
        i += 1;
    }
    assert!(nonzero > 32);
    assert!(differing > 32);
    let mut tail = [0u8; 16];
    assert!(file::getrandom(&mut tail[0..8], GRND_NONBLOCK).unwrap() == 8);
    let mut k = 8;
    while k < 16 {
        assert!(tail[k] == 0);
        k += 1;
    }
}

#[test]
fn failed_calls_report_errno() {
    assert!(fails_with(file::close(-1), EBADF));
    assert!(fails_with(file::openat(AT_FDCWD, b"/nonexistent_sidewinder_sys/x\0", O_RDONLY, 0), ENOENT));
    assert!(fails_with(file::openat(AT_FDCWD, b"missing_nul", O_RDONLY, 0), EINVAL));
}

#[test]
fn eventfd_counter_accumulates() {
    let fd = file::eventfd2(3, EFD_CLOEXEC | EFD_NONBLOCK).unwrap();
    assert!(file::write(fd, &5u64.to_ne_bytes()).unwrap() == 8);
    assert!(file::write(fd, &7u64.to_ne_bytes()).unwrap() == 8);
    let mut counter = [0u8; 8];
    assert!(file::read(fd, &mut counter).unwrap() == 8);
    assert!(u64::from_ne_bytes(counter) == 15);
    assert!(fails_with(file::read(fd, &mut counter), EAGAIN));
    file::close(fd).unwrap();
}

#[test]
fn loopback_tcp_carries_bytes() {
    let listener = net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).unwrap();
    net::setsockopt_i32(listener, SOL_SOCKET, SO_REUSEADDR, 1).unwrap();
    assert!(net::getsockopt_i32(listener, SOL_SOCKET, SO_REUSEADDR).unwrap() == 1);
    net::bind(listener, &net::sockaddr_in([127, 0, 0, 1], 0)).unwrap();
    net::listen(listener, 4).unwrap();
    let mut bound = [0u8; SOCKADDR_IN_SIZE];
    assert!(net::getsockname(listener, &mut bound).unwrap() == SOCKADDR_IN_SIZE);
    let port = net::sockaddr_port(&bound).unwrap();
    assert!(port != 0);
    assert!(bound[SOCKADDR_IN_ADDRESS] == 127 && bound[SOCKADDR_IN_ADDRESS + 3] == 1);

    let client = net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).unwrap();
    net::setsockopt_i32(client, IPPROTO_TCP, TCP_NODELAY, 1).unwrap();
    net::connect(client, &net::sockaddr_in([127, 0, 0, 1], port)).unwrap();
    let mut peer = [0u8; SOCKADDR_IN_SIZE];
    let (server, peer_len) = net::accept4(listener, &mut peer, SOCK_CLOEXEC).unwrap();
    assert!(peer_len == SOCKADDR_IN_SIZE);
    let mut client_name = [0u8; SOCKADDR_IN_SIZE];
    net::getsockname(client, &mut client_name).unwrap();
    assert!(net::sockaddr_port(&peer) == net::sockaddr_port(&client_name));

    let message = b"sidewinder over loopback";
    assert!(file::write(client, message).unwrap() == message.len());
    net::shutdown(client, SHUT_WR).unwrap();
    let mut received = [0u8; 64];
    let mut total = 0;
    loop {
        let count = file::read(server, &mut received[total..64]).unwrap();
        if count == 0 {
            break;
        }
        total += count;
    }
    assert!(total == message.len());
    let mut i = 0;
    while i < total {
        assert!(received[i] == message[i]);
        i += 1;
    }
    assert!(net::connect(listener, &net::sockaddr_in([127, 0, 0, 1], port)).is_err());
    file::close(server).unwrap();
    file::close(client).unwrap();
    file::close(listener).unwrap();
}

#[test]
fn poll_and_datagrams_report_readiness() {
    let receiver = net::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0).unwrap();
    net::bind(receiver, &net::sockaddr_in([127, 0, 0, 1], 0)).unwrap();
    let mut bound = [0u8; SOCKADDR_IN_SIZE];
    net::getsockname(receiver, &mut bound).unwrap();
    let sender = net::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0).unwrap();
    net::bind(sender, &net::sockaddr_in([127, 0, 0, 1], 0)).unwrap();
    let mut sender_name = [0u8; SOCKADDR_IN_SIZE];
    net::getsockname(sender, &mut sender_name).unwrap();

    let mut buffer = [0u8; 64];
    let mut from = [0u8; SOCKADDR_IN_SIZE];
    match net::recvfrom(receiver, &mut buffer, 0, &mut from) {
        Ok(_) => assert!(false),
        Err(errno) => assert!(errno.0 == EAGAIN),
    }
    let mut entries = [net::pollfd(receiver, POLLIN)];
    assert!(net::poll(&mut entries, 0).unwrap() == 0);
    assert!(net::pollfd_revents(&entries[0]) == 0);

    let message = b"datagram";
    assert!(net::sendto(sender, message, 0, &bound).unwrap() == message.len());
    entries[0] = net::pollfd(receiver, POLLIN | POLLOUT);
    assert!(net::poll(&mut entries, 1000).unwrap() == 1);
    assert!(net::pollfd_revents(&entries[0]) & POLLIN != 0);
    assert!(net::pollfd_revents(&entries[0]) & POLLOUT != 0);
    let (count, from_len) = net::recvfrom(receiver, &mut buffer, 0, &mut from).unwrap();
    assert!(count == message.len());
    assert!(from_len == SOCKADDR_IN_SIZE);
    assert!(net::sockaddr_port(&from) == net::sockaddr_port(&sender_name));
    assert!(&buffer[0..count] == &message[..]);

    let listener = net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).unwrap();
    net::bind(listener, &net::sockaddr_in([127, 0, 0, 1], 0)).unwrap();
    net::listen(listener, 2).unwrap();
    let mut listen_name = [0u8; SOCKADDR_IN_SIZE];
    net::getsockname(listener, &mut listen_name).unwrap();
    let client = net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0).unwrap();
    match net::connect(client, &listen_name) {
        Ok(()) => {}
        Err(errno) => assert!(errno.0 == EINPROGRESS),
    }
    let mut connect_wait = [net::pollfd(client, POLLOUT)];
    assert!(net::poll(&mut connect_wait, 1000).unwrap() == 1);
    assert!(net::getsockopt_i32(client, SOL_SOCKET, SO_ERROR).unwrap() == 0);
    let mut peer = [0u8; SOCKADDR_IN_SIZE];
    let (server, _) = net::accept4(listener, &mut peer, SOCK_CLOEXEC).unwrap();
    assert!(net::send(client, message, MSG_NOSIGNAL).unwrap() == message.len());
    let mut server_wait = [net::pollfd(server, POLLIN)];
    assert!(net::poll(&mut server_wait, 1000).unwrap() == 1);
    assert!(net::recv(server, &mut buffer, 0).unwrap() == message.len());
    file::close(server).unwrap();
    let mut hangup = [net::pollfd(client, POLLIN)];
    assert!(net::poll(&mut hangup, 1000).unwrap() == 1);
    assert!(net::recv(client, &mut buffer, 0).unwrap() == 0);
    file::close(client).unwrap();
    file::close(listener).unwrap();
    file::close(sender).unwrap();
    file::close(receiver).unwrap();
}

#[test]
fn memfd_holds_positional_writes_and_ids_are_live() {
    let fd = file::memfd_create(b"sys-test\0", MFD_CLOEXEC).unwrap();
    assert!(file::pwrite(fd, b"sidewinder", 3).unwrap() == 10);
    let mut back = [0u8; 16];
    assert!(file::pread(fd, &mut back, 0).unwrap() == 13);
    assert!(&back[3..13] == &b"sidewinder"[..]);
    assert!(back[0] == 0 && back[13] == 0);
    file::ftruncate(fd, 5).unwrap();
    assert!(file::pread(fd, &mut back, 0).unwrap() == 5);
    file::fsync(fd).unwrap();
    file::close(fd).unwrap();
    assert!(fails_with(file::memfd_create(b"inner\0nul\0", 0), EINVAL));
    assert!(fails_with(file::openat(AT_FDCWD, b"/tmp\0", O_RDONLY | O_DIRECT, 0), EINVAL));
    assert!(thread::gettid() > 0 && thread::getpid() > 0);
    assert!(net::poll(&mut [], 1).unwrap() == 0);
}

fn niceness() -> Option<i64> {
    let stat = std::fs::read_to_string("/proc/thread-self/stat").ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(16)?.parse().ok()
}

#[test]
fn a_thread_that_takes_the_lowest_priority_has_it_and_the_others_keep_theirs() {
    let before = niceness().expect("the niceness of this thread");
    let lowered = std::thread::spawn(|| (thread::lowest_priority(), niceness())).join().expect("the thread ends");
    assert_eq!(lowered, (true, Some(19)));
    assert_eq!(niceness(), Some(before));
}
