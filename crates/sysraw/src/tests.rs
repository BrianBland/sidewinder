use crate::errno::Errno;
use sys::file;
use crate::memory::{self, HugeArena, Mapping, PAGE_2M, PAGE_4K, PageBacking};
use crate::numbers::*;
use crate::signal;
use crate::thread;

const SYS_TGKILL: i64 = 234;
const SIGUSR1: u32 = 10;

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

fn check_arena(mut arena: HugeArena, min_len: usize) {
    assert!(arena.len() >= min_len);
    let len = arena.len();
    let bytes = unsafe { arena.as_mut_slice() };
    assert!(bytes[0] == 0 && bytes[min_len - 1] == 0);
    bytes[0] = 0x11;
    bytes[min_len - 1] = 0x22;
    bytes[len - 1] = 0x33;
    assert!(bytes[0] == 0x11 && bytes[min_len - 1] == 0x22 && bytes[len - 1] == 0x33);
}

#[test]
fn an_arena_has_the_page_size_asked_for() {
    let min_len = PAGE_2M + 1;
    let transparent = HugeArena::starting_at(min_len, PageBacking::Transparent).unwrap();
    assert!(transparent.len() == 2 * PAGE_2M && transparent.mapping().address() % PAGE_2M == 0);
    check_arena(transparent, min_len);
    let base = HugeArena::starting_at(min_len, PageBacking::Base).unwrap();
    assert!(base.len() == PAGE_2M + PAGE_4K);
    check_arena(base, min_len);
    assert!(HugeArena::starting_at(0, PageBacking::Base).is_err());
}

#[test]
fn free_large_blocks_are_added_up_over_all_zones() {
    let text = "Node 0, zone      DMA      0      0      0      0      0      0      0      0      1      1      2\nNode 0, zone   Normal  35352  61975  42486  30865  35590  29198  19307   8724     64      3      0\n";
    assert!(memory::free_large_bytes(text) == PAGE_2M + 2 * 2 * PAGE_2M + 3 * PAGE_2M);
    assert!(memory::free_large_bytes("Node 0, zone   Normal  7 7 7 7 7 7 7 7 7\n") == 0);
    assert!(memory::free_large_bytes("") == 0);
    let own = std::fs::read_to_string("/proc/buddyinfo").unwrap();
    assert!(own.lines().all(|line| line.split_whitespace().count() == 15));
}

#[test]
fn a_kernel_that_mostly_fails_to_make_large_pages_is_known_by_its_counters() {
    let text = |made: u64, failed: u64| format!("compact_stall 9\ncompact_fail {}\ncompact_success {}\ncompact_daemon_wake 5\n", failed, made);
    assert!(memory::rarely_makes_large_pages(&text(7_489_996, 52_240_037)));
    assert!(memory::rarely_makes_large_pages(&text(249, 751)));
    assert!(!memory::rarely_makes_large_pages(&text(250, 750)));
    assert!(!memory::rarely_makes_large_pages(&text(0, 999)));
    assert!(!memory::rarely_makes_large_pages(""));
}

#[test]
fn collapsing_keeps_every_byte() {
    let mut arena = HugeArena::starting_at(2 * PAGE_2M, PageBacking::Base).unwrap();
    let head = arena.as_ptr() as usize % PAGE_2M;
    let bytes = unsafe { arena.as_mut_slice() };
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = (index * 31 >> 7) as u8;
    }
    let merged = arena.collapse(0);
    assert!(merged.is_err() || head == 0);
    assert!(arena.collapse(PAGE_4K).is_err());
    assert!(arena.collapse(arena.len()).is_err());
    let bytes = unsafe { arena.as_slice() };
    assert!(bytes.iter().enumerate().all(|(index, byte)| *byte == (index * 31 >> 7) as u8));
}

#[test]
fn a_thread_bound_to_one_cpu_stays_bound() {
    let mut saved = [0u64; 16];
    let written = thread::sched_getaffinity(0, &mut saved).unwrap();
    assert!(written > 0 && written <= 128);
    let word = saved.iter().position(|bits| *bits != 0).unwrap();
    let mut one = [0u64; 16];
    one[word] = saved[word] & saved[word].wrapping_neg();
    thread::sched_setaffinity(0, &one).unwrap();
    let mut bound = [0u64; 16];
    thread::sched_getaffinity(0, &mut bound).unwrap();
    assert_eq!(bound, one);
    thread::sched_setaffinity(0, &saved[0..written / 8]).unwrap();
}

fn policy(tid: i32) -> u64 {
    thread::sched_attr(tid).unwrap()[0] >> 32
}

#[test]
fn a_thread_that_turns_nicer_keeps_its_policy_and_its_slice() {
    let tid = thread::gettid();
    if policy(tid) != 0 {
        return;
    }
    let slice = thread::sched_attr(tid).unwrap()[3];
    thread::set_nice(tid, 7).unwrap();
    assert_eq!((thread::nice(tid).unwrap(), policy(tid)), (7, 0));
    assert_eq!(thread::sched_attr(tid).unwrap()[3], slice);
}

#[test]
fn a_blocked_signal_waits_to_be_taken_once() {
    let watched = [SIGUSR1, signal::SIGTERM];
    signal::block(&watched).unwrap();
    assert!(signal::take(&watched).unwrap().is_none());
    let own = [sys::thread::getpid() as i64, thread::gettid() as i64, SIGUSR1 as i64];
    crate::errno::check_unit(unsafe { crate::raw::syscall3(SYS_TGKILL, own[0], own[1], own[2]) }).unwrap();
    assert!(signal::take(&[signal::SIGTERM]).unwrap().is_none());
    assert!(signal::take(&watched).unwrap() == Some(SIGUSR1));
    assert!(signal::take(&watched).unwrap().is_none());
    assert!(fails_with(signal::block(&[0]), EINVAL));
    assert!(fails_with(signal::take(&[65]), EINVAL));
}

#[test]
fn a_lock_has_one_holder_until_the_file_is_closed() {
    let name = format!("/tmp/sysraw-lock-{}\0", thread::gettid()).into_bytes();
    let own = || crate::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644).unwrap();
    let first = own();
    let second = own();
    assert!(crate::file::lock_alone(first) == Ok(true));
    assert!(crate::file::lock_alone(second) == Ok(false));
    assert!(crate::file::lock_alone(first) == Ok(true));
    file::close(first).unwrap();
    assert!(crate::file::lock_alone(second) == Ok(true));
    file::close(second).unwrap();
    file::unlinkat(AT_FDCWD, name.as_slice(), 0).unwrap();
}

#[test]
fn written_pages_are_sent_to_the_disk_and_a_closed_file_is_an_error() {
    let name = format!("/tmp/sysraw-write-out-{}\0", thread::gettid()).into_bytes();
    let fd = file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644).unwrap();
    assert_eq!(file::pwrite(fd, &[7; 10_000], 0), Ok(10_000));
    crate::file::write_out(fd, 0, 10_000).unwrap();
    assert!(crate::file::free_bytes(fd).is_ok());
    file::close(fd).unwrap();
    file::unlinkat(AT_FDCWD, name.as_slice(), 0).unwrap();
    assert_eq!(crate::file::write_out(-1, 0, 1), Err(Errno(EBADF)));
    assert_eq!(crate::file::free_bytes(-1), Err(Errno(EBADF)));
}
