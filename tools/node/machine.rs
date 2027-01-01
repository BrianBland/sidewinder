use sys::numbers::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDWR};

use crate::halt;
use crate::memory;
use crate::run::claim;
use crate::say;

const LEAST_KERNEL: (u32, u32) = (5, 15);
const OPEN_FILES: u64 = 1 << 16;
const FEWEST_OPEN_FILES: u64 = 1024;
const RLIMIT_NOFILE: i32 = 7;
const CLOCK_IS_NOT_SYNCHRONISED: i32 = 5;
const TIMEX_BYTES: usize = 256;
const RING_PARAMETER_WORDS: usize = 30;
const ENOSYS: i32 = 38;
const GB: u64 = 1 << 30;

unsafe extern "C" {
    fn getrlimit(resource: i32, limits: *mut [u64; 2]) -> i32;
    fn setrlimit(resource: i32, limits: *const [u64; 2]) -> i32;
    fn adjtimex(state: *mut u64) -> i32;
}

enum Verdict {
    Fine(String),
    Doubtful(String),
    Refused(String),
}

struct Finding {
    name: &'static str,
    verdict: Verdict,
}

fn kernel() -> Verdict {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut parts = release.split(|letter: char| !letter.is_ascii_digit()).map(|part| part.parse::<u32>().unwrap_or(0));
    let found = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    if found < LEAST_KERNEL {
        return Verdict::Refused(format!("Linux {}: the store needs {}.{} or newer", release.trim(), LEAST_KERNEL.0, LEAST_KERNEL.1));
    }
    Verdict::Fine(format!("Linux {}", release.trim()))
}

fn ring() -> Verdict {
    let mut parameters = [0u32; RING_PARAMETER_WORDS];
    match unsafe { sysraw::ioring::io_uring_setup(4, parameters.as_mut_ptr() as usize) } {
        Ok(ring) => {
            let _ = sys::file::close(ring);
            Verdict::Fine(String::from("allowed"))
        }
        Err(errno) if errno.0 == ENOSYS => Verdict::Refused(String::from("this kernel has none, and the store cannot work without it")),
        Err(errno) => Verdict::Refused(format!(
            "{}. On the host: sysctl kernel.io_uring_disabled=0. In Docker: --security-opt seccomp=unconfined",
            std::io::Error::from_raw_os_error(errno.0)
        )),
    }
}

fn open_files() -> Verdict {
    let mut limits = [0u64; 2];
    if unsafe { getrlimit(RLIMIT_NOFILE, &mut limits) } != 0 {
        return Verdict::Doubtful(String::from("the limit cannot be read"));
    }
    let [now, most] = limits;
    let wanted = OPEN_FILES.min(most).max(now);
    let reached = if unsafe { setrlimit(RLIMIT_NOFILE, &[wanted, most]) } == 0 { wanted } else { now };
    if reached < FEWEST_OPEN_FILES {
        return Verdict::Refused(format!("only {}: sockets and files need {}. Raise it: ulimit -n 4096", reached, FEWEST_OPEN_FILES));
    }
    Verdict::Fine(reached.to_string())
}

fn clock() -> Verdict {
    match unsafe { adjtimex([0u64; TIMEX_BYTES / 8].as_mut_ptr()) } {
        CLOCK_IS_NOT_SYNCHRONISED => Verdict::Doubtful(String::from("not synchronised, and the node judges by it how far the tip is. Turn NTP on: timedatectl set-ntp true")),
        state if state < 0 => Verdict::Doubtful(String::from("the kernel does not say whether it is synchronised")),
        _ => Verdict::Fine(String::from("synchronised")),
    }
}

fn free_with_direct_writes(directory: &str) -> Result<u64, sys::Errno> {
    let path = format!("{}/.probe\0", directory);
    let file = sysraw::file::openat(AT_FDCWD, path.as_bytes(), O_RDWR | O_CREAT | O_DIRECT | O_CLOEXEC, 0o600)?;
    let free = sysraw::file::free_bytes(file);
    let _ = sys::file::close(file);
    let _ = std::fs::remove_file(path.trim_end_matches('\0'));
    free
}

fn disk(directory: &str, first_needs_gb: Option<u64>) -> Verdict {
    match free_with_direct_writes(directory) {
        Err(errno) => Verdict::Refused(format!(
            "{} takes no direct writes ({}). Use ext4 or xfs on a local disk, not tmpfs or a network share",
            directory,
            std::io::Error::from_raw_os_error(errno.0)
        )),
        Ok(free) => match first_needs_gb.filter(|needed| free < needed * GB) {
            Some(needed) => Verdict::Refused(format!("{} GB free in {}, and the first sync takes {} GB", free / GB, directory, needed)),
            None => Verdict::Fine(format!("{} GB free in {}, direct writes work", free / GB, directory)),
        },
    }
}

fn look(directory: &str, first_needs_gb: Option<u64>) -> Vec<Finding> {
    vec![
        Finding { name: "kernel", verdict: kernel() },
        Finding { name: "io_uring", verdict: ring() },
        Finding { name: "open files", verdict: open_files() },
        Finding { name: "clock", verdict: clock() },
        Finding { name: "disk", verdict: disk(directory, first_needs_gb) },
    ]
}

pub fn prepare(directories: &[&str], first_needs_gb: Option<u64>) {
    let Some(home) = directories.first() else { return };
    std::fs::create_dir_all(home).unwrap_or_else(|error| halt::stop(&format!("the data directory {} cannot be made: {}", home, error)));
    let findings = if cfg!(engine_fixtures) { Vec::new() } else { look(home, first_needs_gb) };
    for Finding { name, verdict } in findings {
        match verdict {
            Verdict::Fine(_) => {}
            Verdict::Doubtful(text) => say::alarm(&format!("E\t{}\t{}", name, text)),
            Verdict::Refused(text) => halt::stop(&format!("{}: {}", name, text)),
        }
    }
    claim(directories);
}

fn nearest(directory: &str) -> &str {
    let there = std::path::Path::new(directory).ancestors().find(|path| path.is_dir()).and_then(|path| path.to_str());
    there.filter(|path| !path.is_empty()).unwrap_or(".")
}

pub fn show(home: &str, first_needs_gb: Option<u64>, plan: Result<memory::Plan, String>) -> bool {
    let mut findings = look(nearest(home), first_needs_gb);
    findings.push(Finding { name: "memory", verdict: plan.map_or_else(Verdict::Refused, |plan| Verdict::Fine(plan.words())) });
    for Finding { name, verdict } in &findings {
        let (mark, text) = match verdict {
            Verdict::Fine(text) => ("ok", text),
            Verdict::Doubtful(text) => ("warn", text),
            Verdict::Refused(text) => ("FAIL", text),
        };
        halt::write_line(&mut std::io::stdout(), &format!("{:<5} {:<11} {}\n", mark, name, text));
    }
    !findings.iter().any(|finding| matches!(finding.verdict, Verdict::Refused(_)))
}
