use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use crate::threads::finished;

#[test]
fn every_job_is_done_once_and_in_its_place() {
    let calls = AtomicUsize::new(0);
    let jobs: Vec<u64> = (0..64).collect();
    let work = |job: u64| -> u64 {
        calls.fetch_add(1, Ordering::Relaxed);
        job * job
    };
    let done = crate::each(jobs.clone(), &work);
    assert_eq!(done.len(), 64);
    for (job, found) in jobs.iter().zip(done.iter()) {
        assert_eq!(*found, Some(job * job));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 64);
    assert_eq!(crate::all(jobs.clone(), &work), jobs.iter().map(|job| job * job).collect::<Vec<u64>>());
    assert!(crate::each(Vec::<u64>::new(), &work).is_empty());
}

#[test]
fn the_work_of_a_refused_thread_is_done_by_the_caller() {
    let calls = AtomicUsize::new(0);
    let work = |job: u64| -> u64 {
        calls.fetch_add(1, Ordering::Relaxed);
        job + 100
    };
    let slots: Vec<(Option<u64>, Option<u64>)> = vec![(Some(1), None), (None, Some(7)), (Some(3), None), (None, None)];
    assert_eq!(finished(slots, &work), vec![Some(101), Some(7), Some(103), None]);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn a_job_may_lend_what_it_changes() {
    let mut cells = vec![0u64; 8];
    let jobs: Vec<(usize, &mut u64)> = cells.iter_mut().enumerate().collect();
    let done = crate::each(jobs, &|job: (usize, &mut u64)| {
        *job.1 = job.0 as u64 + 1;
    });
    assert_eq!(done.len(), 8);
    assert_eq!(cells, vec![1, 2, 3, 4, 5, 6, 7, 8]);
}
