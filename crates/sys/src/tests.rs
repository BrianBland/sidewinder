use std::sync::atomic::AtomicU32;

use crate::errno::Errno;
use crate::file;
use crate::memory::{self, HugeArena, Mapping, PAGE_2M, PAGE_4K, PageBacking};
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

fn pattern(i: usize) -> u8 {
    ((i * 31 + 7) % 251) as u8
}

#[test]
fn anonymous_mapping_starts_zeroed_and_keeps_writes() {
    let len = 16 * PAGE_4K;
    let mut mapping = Mapping::anonymous(len, 0).unwrap();
    assert!(mapping.len() == len);
    assert!(mapping.address() % PAGE_4K == 0);
    let bytes = unsafe { mapping.as_mut_slice() };
    let mut i = 0;
    while i < len {
        assert!(bytes[i] == 0);
        bytes[i] = pattern(i);
        i += 1;
    }
    let mut j = 0;
    while j < len {
        assert!(bytes[j] == pattern(j));
        j += 1;
    }
}

#[test]
fn madvise_dontneed_discards_private_pages() {
    let len = 4 * PAGE_4K;
    let mut mapping = Mapping::anonymous(len, MAP_POPULATE).unwrap();
    {
        let bytes = unsafe { mapping.as_mut_slice() };
        bytes[0] = 0xa5;
        bytes[len - 1] = 0x5a;
    }
    mapping.advise(MADV_DONTNEED).unwrap();
    let bytes = unsafe { mapping.as_slice() };
    assert!(bytes[0] == 0 && bytes[len - 1] == 0);
}

#[test]
fn shared_file_mapping_is_visible_through_the_descriptor() {
    let len = 3 * PAGE_4K;
    let fd = file::memfd_create(b"sys_shared\0", MFD_CLOEXEC).unwrap();
    file::ftruncate(fd, len as u64).unwrap();
    let mut mapping = Mapping::shared_file(fd, 0, len, 0).unwrap();
    {
        let bytes = unsafe { mapping.as_mut_slice() };
        let mut i = 0;
        while i < len {
            bytes[i] = pattern(i);
            i += 1;
        }
    }
    let mut copy = [0u8; 256];
    let offset = PAGE_4K + 100;
    assert!(file::pread(fd, &mut copy, offset as u64).unwrap() == 256);
    let mut j = 0;
    while j < 256 {
        assert!(copy[j] == pattern(offset + j));
        j += 1;
    }
    let update = [0xeeu8; 8];
    assert!(file::pwrite(fd, &update, 5).unwrap() == 8);
    let bytes = unsafe { mapping.as_slice() };
    assert!(bytes[4] == pattern(4) && bytes[5] == 0xee && bytes[12] == 0xee && bytes[13] == pattern(13));
    file::close(fd).unwrap();
}

#[test]
fn raw_mmap_and_munmap_round_trip() {
    let len = 2 * PAGE_4K;
    let address = unsafe { memory::mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) }.unwrap();
    assert!(address != 0 && address % PAGE_4K == 0);
    unsafe { memory::munmap(address, len) }.unwrap();
    assert!(fails_with(unsafe { memory::munmap(address + 1, len) }, EINVAL));
    assert!(fails_with(unsafe { memory::mmap(0, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) }, EINVAL));
}

#[test]
fn mremap_grows_and_keeps_contents() {
    let len = 2 * PAGE_4K;
    let mut mapping = Mapping::anonymous(len, 0).unwrap();
    {
        let bytes = unsafe { mapping.as_mut_slice() };
        let mut i = 0;
        while i < len {
            bytes[i] = pattern(i);
            i += 1;
        }
    }
    mapping.grow(64 * PAGE_4K).unwrap();
    assert!(mapping.len() == 64 * PAGE_4K);
    let bytes = unsafe { mapping.as_mut_slice() };
    let mut j = 0;
    while j < len {
        assert!(bytes[j] == pattern(j));
        j += 1;
    }
    assert!(bytes[64 * PAGE_4K - 1] == 0);
    bytes[64 * PAGE_4K - 1] = 1;
}

#[test]
fn mprotect_read_only_makes_kernel_writes_fault() {
    let len = PAGE_4K;
    let fd = file::memfd_create(b"sys_protect\0", MFD_CLOEXEC).unwrap();
    assert!(file::write(fd, &[7u8; 64]).unwrap() == 64);
    let mut mapping = Mapping::anonymous(len, 0).unwrap();
    {
        let bytes = unsafe { mapping.as_mut_slice() };
        assert!(file::pread(fd, &mut bytes[0..64], 0).unwrap() == 64);
        assert!(bytes[63] == 7);
    }
    unsafe { mapping.protect(PROT_READ) }.unwrap();
    {
        let bytes = unsafe { mapping.as_mut_slice() };
        assert!(fails_with(file::pread(fd, &mut bytes[0..64], 0), EFAULT));
    }
    unsafe { mapping.protect(PROT_READ | PROT_WRITE) }.unwrap();
    {
        let bytes = unsafe { mapping.as_mut_slice() };
        assert!(file::pread(fd, &mut bytes[64..128], 0).unwrap() == 64);
        assert!(bytes[127] == 7);
    }
    file::close(fd).unwrap();
}

fn check_arena(mut arena: HugeArena, min_len: usize) {
    assert!(arena.len() >= min_len);
    assert!(arena.len() % PAGE_2M == 0);
    assert!(arena.mapping().address() % PAGE_2M == 0);
    let len = arena.len();
    let bytes = unsafe { arena.as_mut_slice() };
    assert!(bytes[0] == 0 && bytes[min_len - 1] == 0);
    bytes[0] = 0x11;
    bytes[min_len - 1] = 0x22;
    bytes[len - 1] = 0x33;
    assert!(bytes[0] == 0x11 && bytes[min_len - 1] == 0x22 && bytes[len - 1] == 0x33);
}

#[test]
fn huge_arena_falls_back_to_a_usable_mapping() {
    let min_len = 3 * PAGE_2M + 5;
    let arena = HugeArena::new(min_len).unwrap();
    check_arena(arena, min_len);
}

#[test]
fn huge_arena_fallback_tiers_report_what_they_are() {
    let min_len = PAGE_2M + 1;
    let transparent = HugeArena::starting_at(min_len, PageBacking::Transparent).unwrap();
    let backing = transparent.backing();
    assert!(backing == PageBacking::Transparent || backing == PageBacking::Base);
    assert!(transparent.len() == 2 * PAGE_2M);
    check_arena(transparent, min_len);
    let explicit = HugeArena::starting_at(min_len, PageBacking::Huge2M).unwrap();
    assert!(explicit.backing() != PageBacking::Huge1G);
    check_arena(explicit, min_len);
    let base = HugeArena::starting_at(min_len, PageBacking::Base).unwrap();
    assert!(base.backing() == PageBacking::Base);
    assert!(base.len() == PAGE_2M + PAGE_4K);
    assert!(HugeArena::starting_at(0, PageBacking::Base).is_err());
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
fn pinning_to_the_current_cpu_holds() {
    let mut saved = [0u64; 16];
    let written = thread::sched_getaffinity(0, &mut saved).unwrap();
    assert!(written > 0 && written <= 128);
    let (cpu, _) = thread::getcpu().unwrap();
    thread::pin_to_cpu(cpu as usize).unwrap();
    let mut pinned = [0u64; 16];
    thread::sched_getaffinity(0, &mut pinned).unwrap();
    let mut i = 0;
    while i < 16 {
        let expected = if i == (cpu as usize) / 64 { 1u64 << (cpu % 64) } else { 0 };
        assert!(pinned[i] == expected);
        i += 1;
    }
    assert!(thread::getcpu().unwrap().0 == cpu);
    thread::sched_setaffinity(0, &saved[0..written / 8]).unwrap();
}

#[test]
fn thread_name_round_trips_through_the_kernel() {
    let original = thread::thread_name().unwrap();
    thread::set_thread_name(b"sw-sys-test-name-too-long").unwrap();
    let name = thread::thread_name().unwrap();
    let expected = b"sw-sys-test-nam";
    let mut i = 0;
    while i < 15 {
        assert!(name[i] == expected[i]);
        i += 1;
    }
    assert!(name[15] == 0);
    let mut len = 0;
    while len < 16 && original[len] != 0 {
        len += 1;
    }
    thread::set_thread_name(&original[0..len]).unwrap();
    assert!(thread::gettid() > 0 && thread::getpid() > 0);
}

#[test]
fn futex_wait_checks_value_and_times_out() {
    let word = AtomicU32::new(4);
    assert!(thread::futex_wake(&word, 1).unwrap() == 0);
    assert!(fails_with(thread::futex_wait(&word, 5, None), EAGAIN));
    let before = time::monotonic_nanos();
    assert!(fails_with(thread::futex_wait(&word, 4, Some((0, 2_000_000))), ETIMEDOUT));
    assert!(time::monotonic_nanos() - before >= 2_000_000);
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
