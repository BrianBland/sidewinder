use crate::chain;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn ptrace(request: i64, pid: i32, address: usize, data: usize) -> i64;
    fn prctl(option: i32, two: usize, three: usize, four: usize, five: usize) -> i32;
    fn raise(signal: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn execvp(file: *const i8, argv: *const *const i8) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Filter {
    code: u16,
    yes: u8,
    no: u8,
    value: u32,
}

#[repr(C)]
struct Program {
    len: u16,
    filter: *const Filter,
}

const TRACEME: i64 = 0;
const CONTINUE: i64 = 7;
const GET_REGISTERS: i64 = 12;
const SET_REGISTERS: i64 = 13;
const SET_OPTIONS: i64 = 0x4200;
const OPTIONS: usize = 0x2 | 0x4 | 0x8 | 0x80 | 0x10_0000;
const WAIT_ALL: i32 = 0x4000_0000;
const SIGSTOP: i32 = 19;
const SIGTRAP: i32 = 5;
const SIGKILL: i32 = 9;
const KILL: i64 = 0;
const EVENT_SECCOMP: i32 = 7;
const ALLOW: u32 = 0x7fff_0000;
const TRACE: u32 = 0x7ff0_0000;
const RAX: usize = 10;
const SYNC_FILE_RANGE: u32 = 277;
const ORIG_RAX: usize = 15;
const RDI: usize = 14;

fn calls(name: &str) -> &'static [u32] {
    match name {
        "write" => &[1, 18, 20, 296],
        "sync" => &[74, 75, SYNC_FILE_RANGE],
        "ring" => &[426],
        "ring-setup" => &[425],
        "open" => &[2, 257],
        "resize" => &[77, 285],
        "rename" => &[82, 264, 316],
        "read" => &[17, 295],
        "map" => &[9],
        "thread" => &[56, 435],
        other => panic!("unknown call class {}", other),
    }
}

fn number(name: &str) -> i64 {
    match name {
        "KILL" => KILL,
        "EIO" => 5,
        "ENOMEM" => 12,
        "ENOSPC" => 28,
        "EMFILE" => 24,
        "EAGAIN" => 11,
        "EINTR" => 4,
        other => panic!("unknown error {}", other),
    }
}

fn files(dir: &str) -> Vec<(PathBuf, Metadata)> {
    let mut found = Vec::new();
    let mut directories = vec![PathBuf::from(dir)];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(directory) else { continue };
        for path in entries.filter_map(|entry| entry.ok()).map(|entry| entry.path()) {
            match std::fs::metadata(&path) {
                Ok(file) if file.is_dir() => directories.push(path),
                Ok(file) => found.push((path, file)),
                Err(_) => {}
            }
        }
    }
    found
}

fn sizes(dir: &str) -> BTreeMap<u64, u64> {
    files(dir).into_iter().map(|(_, file)| (file.ino(), file.len())).collect()
}

fn lose_unsynced(dir: &str, synced: &BTreeMap<u64, u64>) {
    for (path, file) in files(dir) {
        let kept = synced.get(&file.ino()).copied().unwrap_or(0);
        let written_through_the_ring = path.extension().is_some_and(|kind| kind == "pages" || kind == "dwb");
        if !written_through_the_ring && file.len() > kept {
            println!("LOST {} of {} bytes of {}", file.len() - kept, file.len(), path.display());
            std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(kept).unwrap();
        }
    }
}

pub fn run(args: &[String]) -> ! {
    let split = args.iter().position(|arg| arg == "--").unwrap();
    let (options, command) = (&args[..split], &args[split + 1..]);
    let wanted = calls(chain::value(options, "--call").unwrap());
    let error = number(chain::value(options, "--error").unwrap());
    let after: u64 = chain::value(options, "--after").unwrap().parse().unwrap();
    let times: u64 = chain::value(options, "--times").map_or(u64::MAX, |text| text.parse().unwrap());
    let cut = chain::value(options, "--power-cut");
    let mut synced = cut.map_or(BTreeMap::new(), sizes);
    let mut traced = wanted.to_vec();
    if cut.is_some() {
        traced.extend(calls("sync").iter().filter(|call| !wanted.contains(call)));
    }
    let words: Vec<CString> = command.iter().map(|word| CString::new(word.as_str()).unwrap()).collect();
    let mut argv: Vec<*const i8> = words.iter().map(|word| word.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut filter = vec![Filter { code: 0x20, yes: 0, no: 0, value: 0 }];
    for (index, call) in traced.iter().enumerate() {
        filter.push(Filter { code: 0x15, yes: (traced.len() - index) as u8, no: 0, value: *call });
    }
    filter.push(Filter { code: 0x06, yes: 0, no: 0, value: ALLOW });
    filter.push(Filter { code: 0x06, yes: 0, no: 0, value: TRACE });
    let program = Program { len: filter.len() as u16, filter: filter.as_ptr() };
    let child = unsafe { fork() };
    if child == 0 {
        unsafe {
            ptrace(TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            prctl(38, 1, 0, 0, 0);
            prctl(22, 2, &program as *const Program as usize, 0, 0);
            execvp(argv[0], argv.as_ptr());
            std::process::abort();
        }
    }
    let mut status = 0i32;
    let mut seen = 0u64;
    let mut told = 0u64;
    unsafe {
        waitpid(child, &mut status, 0);
        ptrace(SET_OPTIONS, child, 0, OPTIONS);
        ptrace(CONTINUE, child, 0, 0);
    }
    loop {
        let pid = unsafe { waitpid(-1, &mut status, WAIT_ALL) };
        if pid < 0 {
            std::process::exit(99);
        }
        if status & 0x7f == 0 || (status & 0x7f) != 0x7f {
            if pid == child {
                if let (Some(dir), true) = (cut, status & 0x7f == SIGKILL) {
                    lose_unsynced(dir, &synced);
                }
                std::process::exit(if status & 0x7f == 0 { (status >> 8) & 0xff } else { 128 + (status & 0x7f) });
            }
            continue;
        }
        let signal = (status >> 8) & 0xff;
        let event = (status >> 16) & 0xff;
        if event == EVENT_SECCOMP {
            let mut registers = [0u64; 27];
            unsafe { ptrace(GET_REGISTERS, pid, 0, registers.as_mut_ptr() as usize) };
            let call = registers[ORIG_RAX] as u32;
            let console = call <= 1 && registers[RDI] <= 2;
            let counted = wanted.contains(&call) && !console;
            seen += counted as u64;
            let hit = counted && seen > after && seen - after <= times;
            if hit && told < 5 {
                println!("FAULT call {} count {} error {}", call, seen, error);
                told += 1;
            }
            if hit && error == KILL {
                unsafe { kill(child, SIGKILL) };
                continue;
            }
            if hit {
                registers[ORIG_RAX] = u64::MAX;
                registers[RAX] = (-error) as u64;
                unsafe { ptrace(SET_REGISTERS, pid, 0, registers.as_ptr() as usize) };
            } else if cut.is_some() && call != SYNC_FILE_RANGE && calls("sync").contains(&call) {
                if let Ok(file) = std::fs::metadata(format!("/proc/{}/fd/{}", child, registers[RDI])) {
                    synced.insert(file.ino(), file.len());
                }
            }
        }
        let pass = if event != 0 || signal == SIGTRAP || signal == SIGSTOP { 0 } else { signal };
        unsafe { ptrace(CONTINUE, pid, 0, pass as usize) };
    }
}
