use crate::io::{Error, File, WRITE, io, locked, path, read_full, sync_directory, write_all};
use crate::record;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use sys::numbers::{AT_FDCWD, EIO, ENOENT, O_RDONLY, O_RDWR, O_TRUNC};

pub use ::record::journal::{SEGMENT_HEADER, SEGMENT_MAGIC};

const QUEUE_LIMIT: usize = 64 << 20;
const SPARE_BUFFERS: usize = 4;

enum Job {
    Write { offset: u64, bytes: Vec<u8> },
    Rotate,
}

struct Desk {
    fd: File,
    seq: u64,
    jobs: VecDeque<Job>,
    queued: usize,
    busy: bool,
    closed: bool,
    written: (u64, u64),
    failed: Option<Error>,
    spare: Vec<Vec<u8>>,
}

struct Room {
    desk: Mutex<Desk>,
    work: Condvar,
    idle: Condvar,
}

fn enter(room: &Room) -> MutexGuard<'_, Desk> {
    locked(room.desk.lock())
}

fn status(desk: &Desk) -> Result<(), Error> {
    desk.failed.map_or(Ok(()), Err)
}

fn perform(prefix: &[u8], fd: i32, seq: u64, job: &Job) -> Result<Option<File>, Error> {
    match job {
        Job::Write { offset, bytes } => {
            write_all(fd, bytes.as_slice(), *offset)?;
            Ok(None)
        }
        Job::Rotate => {
            io(sys::file::fsync(fd))?;
            Ok(Some(create_segment(prefix, seq + 1)?))
        }
    }
}

fn write_jobs(room: Arc<Room>, prefix: Vec<u8>) {
    let mut desk = enter(&room);
    loop {
        let job = match desk.jobs.pop_front() {
            Some(job) => job,
            None => {
                if desk.closed {
                    return;
                }
                desk = locked(room.work.wait(desk));
                continue;
            }
        };
        if desk.failed.is_none() {
            desk.busy = true;
            let (fd, seq) = (desk.fd.0, desk.seq);
            drop(desk);
            let outcome = perform(prefix.as_slice(), fd, seq, &job);
            desk = enter(&room);
            desk.busy = false;
            match (outcome, &job) {
                (Err(error), _) => desk.failed = Some(error),
                (Ok(Some(next)), _) => {
                    desk.fd = next;
                    desk.seq = seq + 1;
                    desk.written = (seq + 1, SEGMENT_HEADER);
                }
                (Ok(None), Job::Write { offset, bytes }) => desk.written = (seq, *offset + bytes.len() as u64),
                (Ok(None), _) => {}
            }
        }
        if let Job::Write { bytes, .. } = job {
            desk.queued -= bytes.len();
            if desk.spare.len() < SPARE_BUFFERS {
                desk.spare.push(bytes);
            }
        }
        room.idle.notify_all();
    }
}

pub struct Tail {
    room: Arc<Room>,
    target: (u64, u64),
}

impl Tail {
    pub fn wait(&self) -> Result<(), Error> {
        let mut desk = enter(&self.room);
        while desk.written < self.target {
            status(&desk)?;
            desk = locked(self.room.idle.wait(desk));
        }
        Ok(())
    }
}

pub struct Wal {
    prefix: Vec<u8>,
    seq: u64,
    offset: u64,
    limit: u64,
    room: Arc<Room>,
    writer: Option<JoinHandle<()>>,
}

pub fn segment_name(seq: u64) -> Vec<u8> {
    format!(".wal.{seq:016x}").into_bytes()
}

pub fn open_segment(prefix: &[u8], seq: u64, flags: i64) -> Result<Option<File>, Error> {
    let Some(fd) = File::open(prefix, segment_name(seq).as_slice(), flags)? else { return Ok(None) };
    let mut header = [0u8; 16];
    let got = read_full(fd.0, header.as_mut_slice(), 0)?;
    Ok((got == 16 && record::matches_segment(&header, seq)).then_some(fd))
}

pub fn remove_segment(prefix: &[u8], seq: u64) -> bool {
    sys::file::unlinkat(AT_FDCWD, path(prefix, segment_name(seq).as_slice()).as_slice(), 0).is_ok()
}

pub fn read_record(fd: i32, offset: u64, out: &mut Vec<u8>) -> Result<bool, Error> {
    out.clear();
    out.resize(record::RECORD_HEADER, 0);
    if read_full(fd, out.as_mut_slice(), offset)? != record::RECORD_HEADER {
        return Ok(false);
    }
    let Some(total) = record::frame_size(out.as_slice()) else { return Ok(false) };
    out.resize(total, 0);
    let body = out.get_mut(record::RECORD_HEADER..).ok_or(Error::Corrupt(crate::io::CORRUPT_WAL))?;
    let at = offset.checked_add(record::RECORD_HEADER as u64).ok_or(Error::Corrupt(crate::io::CORRUPT_WAL))?;
    if read_full(fd, body, at)? != body.len() {
        return Ok(false);
    }
    Ok(record::valid(out.as_slice()))
}

fn create_segment(prefix: &[u8], seq: u64) -> Result<File, Error> {
    let fd = File::open(prefix, segment_name(seq).as_slice(), WRITE | O_TRUNC)?.ok_or(Error::Io(ENOENT))?;
    let header = record::segment_header(seq);
    write_all(fd.0, header.as_slice(), 0)?;
    fd.sync()?;
    sync_directory(prefix)?;
    Ok(fd)
}

impl Wal {
    fn start(prefix: &[u8], seq: u64, fd: File, limit: u64) -> Result<Wal, Error> {
        let desk = Desk {
            fd,
            seq,
            jobs: VecDeque::new(),
            queued: 0,
            busy: false,
            closed: false,
            written: (seq, SEGMENT_HEADER),
            failed: None,
            spare: Vec::new(),
        };
        let room = Arc::new(Room { desk: Mutex::new(desk), work: Condvar::new(), idle: Condvar::new() });
        let shared = Arc::clone(&room);
        let name = prefix.to_vec();
        let writer = std::thread::Builder::new().name("wal".to_string()).spawn(move || write_jobs(shared, name)).map_err(|_| Error::Io(EIO))?;
        Ok(Wal { prefix: prefix.to_vec(), seq, offset: SEGMENT_HEADER, limit, room, writer: Some(writer) })
    }

    pub fn create(prefix: &[u8], seq: u64, limit: u64) -> Result<Wal, Error> {
        let fd = create_segment(prefix, seq)?;
        Wal::start(prefix, seq, fd, limit)
    }

    pub fn open(prefix: &[u8], seq: u64, limit: u64) -> Result<Option<Wal>, Error> {
        open_segment(prefix, seq, O_RDWR)?.map(|fd| Wal::start(prefix, seq, fd, limit)).transpose()
    }

    fn quiet(&self) -> Result<MutexGuard<'_, Desk>, Error> {
        let mut desk = enter(&self.room);
        while desk.busy || desk.jobs.len() > 0 {
            desk = locked(self.room.idle.wait(desk));
        }
        status(&desk)?;
        Ok(desk)
    }

    pub fn settle(&mut self, seq: u64, offset: u64) -> Result<(), Error> {
        let mut desk = self.quiet()?;
        if seq != desk.seq {
            desk.fd = match open_segment(self.prefix.as_slice(), seq, O_RDWR)? {
                Some(fd) => fd,
                None => create_segment(self.prefix.as_slice(), seq)?,
            };
            desk.seq = seq;
        }
        io(sys::file::ftruncate(desk.fd.0, offset))?;
        desk.written = (seq, offset);
        drop(desk);
        self.seq = seq;
        self.offset = offset;
        Ok(())
    }

    pub fn written_fd(&self) -> Result<i32, Error> {
        Ok(self.quiet()?.fd.0)
    }

    pub fn tail(&self) -> Tail {
        Tail { room: Arc::clone(&self.room), target: (self.seq, self.offset) }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<(u64, u64), Error> {
        let mut desk = enter(&self.room);
        while desk.queued > QUEUE_LIMIT && desk.failed.is_none() {
            desk = locked(self.room.idle.wait(desk));
        }
        status(&desk)?;
        if self.offset >= self.limit {
            self.seq = self.seq.checked_add(1).ok_or(Error::Full)?;
            desk.jobs.push_back(Job::Rotate);
            self.offset = SEGMENT_HEADER;
        }
        let mut copy = desk.spare.pop().unwrap_or_default();
        copy.clear();
        copy.extend_from_slice(bytes);
        desk.queued += bytes.len();
        desk.jobs.push_back(Job::Write { offset: self.offset, bytes: copy });
        drop(desk);
        self.room.work.notify_one();
        let at = self.offset;
        self.offset += bytes.len() as u64;
        Ok((self.seq, at))
    }

    pub fn read(&self, seq: u64, offset: u64, out: &mut Vec<u8>) -> Result<bool, Error> {
        let desk = self.quiet()?;
        if seq == desk.seq {
            return read_record(desk.fd.0, offset, out);
        }
        drop(desk);
        match open_segment(self.prefix.as_slice(), seq, O_RDONLY)? {
            Some(fd) => read_record(fd.0, offset, out),
            None => Ok(false),
        }
    }
}

impl Drop for Wal {
    fn drop(&mut self) {
        enter(&self.room).closed = true;
        self.room.work.notify_one();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}
