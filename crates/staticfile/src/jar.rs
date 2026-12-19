use crate::Error;
use crate::config::{Config, parse};
use sys::file;
use sys::numbers::{AT_FDCWD, EINTR, O_CLOEXEC, O_RDONLY};

const CONFIG_LIMIT: usize = 4096;
pub const MAX_READ: u64 = 1 << 31;

enum Source {
    File(i32),
    Memory(Vec<u8>),
}

pub struct Jar {
    pub config: Config,
    data: Source,
    offsets: Source,
    offset_size: usize,
}

impl Drop for Jar {
    fn drop(&mut self) {
        if let Source::File(fd) = self.data {
            let _ = file::close(fd);
        }
        if let Source::File(fd) = self.offsets {
            let _ = file::close(fd);
        }
    }
}

fn open_read_only(path: &[u8], extension: &[u8]) -> Result<i32, Error> {
    let mut path_with_nul: Vec<u8> = Vec::with_capacity(path.len() + extension.len() + 1);
    path_with_nul.extend_from_slice(path);
    path_with_nul.extend_from_slice(extension);
    path_with_nul.push(0);
    match file::openat(AT_FDCWD, &path_with_nul, O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => Ok(fd),
        Err(errno) => Err(Error::Io(errno.0)),
    }
}

fn read_some(source: &Source, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
    match source {
        Source::File(fd) => {
            let mut filled = 0;
            let length = buffer.len();
            while filled < length {
                match file::pread(*fd, &mut buffer[filled..length], offset + filled as u64) {
                    Ok(0) => break,
                    Ok(count) => filled += count,
                    Err(errno) => {
                        if errno.0 != EINTR {
                            return Err(Error::Io(errno.0));
                        }
                    }
                }
            }
            Ok(filled)
        }
        Source::Memory(bytes) => {
            if offset >= bytes.len() as u64 {
                return Ok(0);
            }
            let from = offset as usize;
            let count = if bytes.len() - from < buffer.len() { bytes.len() - from } else { buffer.len() };
            buffer[..count].copy_from_slice(&bytes[from..from + count]);
            Ok(count)
        }
    }
}

fn read_exact(source: &Source, buffer: &mut [u8], offset: u64) -> Result<(), Error> {
    if read_some(source, buffer, offset)? != buffer.len() {
        return Err(Error::ShortRead);
    }
    Ok(())
}

fn finish(config: Config, data: Source, offsets: Source) -> Result<Jar, Error> {
    let mut jar = Jar { config, data, offsets, offset_size: 0 };
    let mut first = [0u8; 1];
    read_exact(&jar.offsets, &mut first, 0)?;
    if first[0] == 0 || first[0] > 8 {
        return Err(Error::InconsistentOffsets);
    }
    jar.offset_size = first[0] as usize;
    Ok(jar)
}

impl Jar {
    pub fn open(path: &[u8]) -> Result<Jar, Error> {
        let config_fd = open_read_only(path, b".conf")?;
        let config_source = Source::File(config_fd);
        let mut buffer = [0u8; CONFIG_LIMIT];
        let read = read_some(&config_source, &mut buffer, 0);
        let _ = file::close(config_fd);
        let length = read?;
        if length == CONFIG_LIMIT {
            return Err(Error::BadConfig);
        }
        let config = parse(&buffer[..length])?;
        let data_fd = open_read_only(path, b"")?;
        let offsets_fd = match open_read_only(path, b".off") {
            Ok(fd) => fd,
            Err(error) => {
                let _ = file::close(data_fd);
                return Err(error);
            }
        };
        finish(config, Source::File(data_fd), Source::File(offsets_fd))
    }

    pub fn from_memory(config: &[u8], offsets: Vec<u8>, data: Vec<u8>) -> Result<Jar, Error> {
        let config = parse(config)?;
        finish(config, Source::Memory(data), Source::Memory(offsets))
    }

    pub fn read_rows(&self, first_row: u64, row_count: usize, rows: &mut Rows) -> Result<(), Error> {
        rows.offsets.clear();
        rows.data.clear();
        rows.columns = self.config.columns;
        if first_row > self.config.rows || row_count as u64 > self.config.rows - first_row {
            return Err(Error::OutOfRange);
        }
        let width = self.offset_size;
        let value_count = row_count * self.config.columns;
        rows.raw.clear();
        rows.raw.resize((value_count + 1) * width, 0);
        let first_value = first_row * self.config.columns as u64;
        read_exact(&self.offsets, rows.raw.as_mut_slice(), 1 + first_value * width as u64)?;
        let mut index = 0;
        let mut previous = 0u64;
        while index <= value_count {
            let mut value = 0u64;
            let mut byte = 0;
            while byte < width {
                value |= (rows.raw[index * width + byte] as u64) << (8 * byte as u32);
                byte += 1;
            }
            if value < previous {
                return Err(Error::InconsistentOffsets);
            }
            previous = value;
            rows.offsets.push(value);
            index += 1;
        }
        let start = rows.offsets[0];
        if previous - start > MAX_READ {
            return Err(Error::RowTooLarge);
        }
        rows.data.resize((previous - start) as usize, 0);
        read_exact(&self.data, rows.data.as_mut_slice(), start)
    }
}

pub struct Rows {
    raw: Vec<u8>,
    offsets: Vec<u64>,
    data: Vec<u8>,
    columns: usize,
}

impl Rows {
    pub fn new() -> Rows {
        Rows { raw: Vec::new(), offsets: Vec::new(), data: Vec::new(), columns: 1 }
    }

    pub fn len(&self) -> usize {
        if self.offsets.len() == 0 { 0 } else { (self.offsets.len() - 1) / self.columns }
    }

    pub fn value(&self, row: usize, column: usize) -> &[u8] {
        let index = row * self.columns + column;
        let base = self.offsets[0];
        let start = (self.offsets[index] - base) as usize;
        let end = (self.offsets[index + 1] - base) as usize;
        &self.data[start..end]
    }
}
