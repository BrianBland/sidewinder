use sys::file;
use sysraw::memory::PAGE_4K;
use sysraw::numbers::{EBADF, MFD_CLOEXEC};

use crate::{Cqe, Ring, Sqe};

fn pattern(i: usize) -> u8 {
    ((i * 37 + 14) % 253) as u8
}

fn complete_one(ring: &mut Ring, sqe: Sqe) -> i32 {
    assert!(unsafe { ring.push(&sqe) });
    assert_eq!(ring.submit_and_wait(1), Ok(1));
    let cqe = ring.pop().unwrap();
    assert_eq!((cqe.user_data, ring.pop()), (sqe.user_data, None));
    cqe.result
}

fn failing(user_data: u64) -> Sqe {
    Sqe::read(-1, std::ptr::null_mut(), 0, 0, user_data)
}

#[test]
fn a_ring_has_the_entries_asked_for_and_the_kernels_layout() {
    assert_eq!((size_of::<Sqe>(), size_of::<Cqe>()), (64, 16));
    let ring = Ring::new(5).unwrap();
    assert_eq!((ring.sq_entries(), ring.cq_entries(), ring.sq_space()), (8, 16, 8));
    assert!(Ring::new(0).is_err());
}

#[test]
fn a_full_queue_refuses_more_and_every_entry_completes_once() {
    let mut ring = Ring::new(2).unwrap();
    let (mut pushed, mut sum) = (0u64, 0u64);
    for _ in 0..12 {
        while unsafe { ring.push(&failing(pushed + 1)) } {
            pushed += 1;
        }
        assert_eq!((ring.sq_space(), ring.submit_and_wait(2)), (0, Ok(2)));
        while let Some(cqe) = ring.pop() {
            assert_eq!(cqe.result, -EBADF);
            sum += cqe.user_data;
        }
    }
    assert_eq!((pushed, sum), (24, 24 * 25 / 2));
    assert_eq!(ring.submit_and_wait(0), Ok(0));
}

#[test]
fn completions_past_the_queue_are_kept_until_they_are_popped() {
    let mut ring = Ring::new(4).unwrap();
    for round in 0..5u64 {
        for entry in 0..4 {
            assert!(unsafe { ring.push(&failing(round * 4 + entry)) });
        }
        assert_eq!(ring.submit_and_wait(0), Ok(4));
    }
    let mut seen = 0u32;
    while seen.count_ones() < 20 {
        while let Some(cqe) = ring.pop() {
            assert_eq!(seen >> cqe.user_data & 1, 0);
            seen |= 1 << cqe.user_data;
        }
        ring.submit_and_wait(0).unwrap();
    }
}

#[test]
fn what_is_written_into_a_file_is_read_back() {
    let mut ring = Ring::new(4).unwrap();
    let fd = file::memfd_create(b"sidewinder_uring\0", MFD_CLOEXEC).unwrap();
    let source: Vec<u8> = (0..2 * PAGE_4K).map(pattern).collect();
    let len = source.len();
    assert_eq!(complete_one(&mut ring, Sqe::write(fd, source.as_ptr(), len as u32, 517, 20)), len as i32);
    let mut back = vec![0u8; len];
    assert_eq!(complete_one(&mut ring, Sqe::read(fd, back.as_mut_ptr(), len as u32, 517, 22)), len as i32);
    assert!(back == source);
    assert_eq!(complete_one(&mut ring, Sqe::read(fd, back.as_mut_ptr(), 100, 517 + len as u64 - 40, 23)), 40);
    assert_eq!(complete_one(&mut ring, Sqe::read(-1, back.as_mut_ptr(), 100, 0, 24)), -EBADF);
    file::close(fd).unwrap();
}

#[test]
fn a_ring_keeps_the_limits_of_its_workers() {
    std::thread::spawn(|| {
        let ring = Ring::new(4).unwrap();
        let (bounded, unbounded) = ring.most_workers(1, 0).unwrap();
        assert!(bounded > 1 && unbounded > 1);
        assert_eq!(ring.most_workers(0, 3), Ok((1, unbounded)));
        assert_eq!(ring.most_workers(0, 0), Ok((1, 3)));
    })
    .join()
    .unwrap();
}
