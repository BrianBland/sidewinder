use std::path::Path;

const CHUNK: usize = 1 << 20;
const KEPT_BEHIND: usize = 4 << 20;
const BLOCK: usize = 512;
const NAME_AT_MOST: usize = 4096;
const FILE_AT_MOST: u64 = 1 << 30;

struct Crc {
    tables: Vec<[u32; 256]>,
    state: u32,
}

impl Crc {
    fn new() -> Crc {
        let mut first = [0u32; 256];
        for (index, entry) in first.iter_mut().enumerate() {
            let mut value = index as u32;
            for _ in 0..8 {
                value = if value & 1 == 1 { (value >> 1) ^ 0xedb8_8320 } else { value >> 1 };
            }
            *entry = value;
        }
        let mut tables = vec![first];
        for level in 1..8 {
            let mut next = [0u32; 256];
            for (index, entry) in next.iter_mut().enumerate() {
                let before = tables[level - 1][index];
                *entry = (before >> 8) ^ first[(before & 0xff) as usize];
            }
            tables.push(next);
        }
        Crc { tables, state: !0 }
    }

    fn add(&mut self, data: &[u8]) {
        let tables = &self.tables;
        let mut state = self.state;
        let (words, tail) = data.as_chunks::<8>();
        for word in words {
            let low = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) ^ state;
            let high = u32::from_le_bytes([word[4], word[5], word[6], word[7]]);
            state = tables[7][(low & 0xff) as usize]
                ^ tables[6][((low >> 8) & 0xff) as usize]
                ^ tables[5][((low >> 16) & 0xff) as usize]
                ^ tables[4][(low >> 24) as usize]
                ^ tables[3][(high & 0xff) as usize]
                ^ tables[2][((high >> 8) & 0xff) as usize]
                ^ tables[1][((high >> 16) & 0xff) as usize]
                ^ tables[0][(high >> 24) as usize];
        }
        for byte in tail {
            state = tables[0][((state ^ *byte as u32) & 0xff) as usize] ^ (state >> 8);
        }
        self.state = state;
    }

    fn value(&self) -> u32 {
        !self.state
    }
}

fn gzip_start(input: &[u8]) -> Result<usize, String> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 8 {
        return Err("not a gzip file".to_string());
    }
    let flags = input[3];
    if flags & 0xe0 != 0 {
        return Err("a gzip header with unknown flags".to_string());
    }
    let mut at = 10usize;
    if flags & 4 != 0 {
        let length = *input.get(at).ok_or("a short gzip header")? as usize | (*input.get(at + 1).ok_or("a short gzip header")? as usize) << 8;
        at += 2 + length;
    }
    for flag in [8u8, 16] {
        if flags & flag != 0 {
            loop {
                let byte = *input.get(at).ok_or("a short gzip header")?;
                at += 1;
                if byte == 0 {
                    break;
                }
            }
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    if at > input.len() {
        return Err("a short gzip header".to_string());
    }
    Ok(at)
}

struct Unpacked<'a> {
    input: &'a [u8],
    stream: inflate::Stream<'a>,
    held: Vec<u8>,
    used: usize,
    crc: Crc,
    size: u64,
}

impl<'a> Unpacked<'a> {
    fn fill(&mut self, wanted: usize) -> Result<bool, String> {
        while self.held.len() - self.used < wanted && !self.stream.done() {
            let before = self.held.len();
            let more = if wanted > CHUNK { wanted } else { CHUNK };
            self.stream.more(&mut self.held, self.used + more).map_err(|fault| format!("the archive does not inflate: {fault:?}"))?;
            self.crc.add(&self.held[before..]);
            self.size += (self.held.len() - before) as u64;
        }
        Ok(self.held.len() - self.used >= wanted)
    }

    fn passed(&mut self, count: usize) {
        self.used += count;
        if self.used >= KEPT_BEHIND {
            self.used -= inflate::forget(&mut self.held, self.used);
        }
    }

    fn take(&mut self, count: usize) -> Result<Vec<u8>, String> {
        if !self.fill(count)? {
            return Err("the archive ends inside an entry".to_string());
        }
        let bytes = self.held[self.used..self.used + count].to_vec();
        self.passed(count);
        Ok(bytes)
    }

    fn skip(&mut self, count: u64) -> Result<(), String> {
        let mut left = count;
        while left > 0 {
            let step = if left > CHUNK as u64 { CHUNK } else { left as usize };
            if !self.fill(step)? {
                return Err("the archive ends inside an entry".to_string());
            }
            self.passed(step);
            left -= step as u64;
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), String> {
        while !self.stream.done() || self.held.len() > self.used {
            self.fill(1)?;
            let rest = self.held.len() - self.used;
            self.passed(rest);
        }
        let end = self.stream.end();
        let trailer = self.input.get(end..end + 8).ok_or("the gzip file has no trailer")?;
        let sum = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if sum != self.crc.value() || size != self.size as u32 {
            return Err("the gzip file has another checksum or size than its trailer says".to_string());
        }
        if self.input.len() > end + 8 {
            return Err("the gzip file has more than one member".to_string());
        }
        Ok(())
    }
}

fn number(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut value: u64 = 0;
        for (at, byte) in field.iter().enumerate() {
            let byte = if at == 0 { byte & 0x7f } else { *byte };
            value = value.checked_mul(256).and_then(|value| value.checked_add(byte as u64)).ok_or("a tar number is too large")?;
        }
        return Ok(value);
    }
    let mut value: u64 = 0;
    for byte in field {
        match byte {
            b'0'..=b'7' => value = value.checked_mul(8).and_then(|value| value.checked_add((byte - b'0') as u64)).ok_or("a tar number is too large")?,
            b' ' | 0 => {}
            _ => return Err("a tar number is not octal".to_string()),
        }
    }
    Ok(value)
}

fn text(field: &[u8]) -> Result<String, String> {
    let end = field.iter().position(|byte| *byte == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec()).map_err(|_| "a tar name is not UTF-8".to_string())
}

fn pax_path(records: &[u8]) -> Option<String> {
    let mut at = 0usize;
    while at < records.len() {
        let space = records[at..].iter().position(|byte| *byte == b' ')?;
        let length: usize = std::str::from_utf8(&records[at..at + space]).ok()?.parse().ok()?;
        if length <= space + 1 || at + length > records.len() {
            return None;
        }
        let record = &records[at + space + 1..at + length - 1];
        if let Some(path) = record.strip_prefix(b"path=") {
            return String::from_utf8(path.to_vec()).ok();
        }
        at += length;
    }
    None
}

pub trait Sink {
    fn wants(&mut self, name: &str) -> bool;
    fn file(&mut self, name: String, bytes: Option<Vec<u8>>);
}

pub fn files(path: &Path, sink: &mut dyn Sink) -> Result<(), String> {
    let input = std::fs::read(path).map_err(|fault| format!("{}: {fault}", path.display()))?;
    let start = gzip_start(&input)?;
    let stream = inflate::Stream::new(&input, start).map_err(|fault| format!("{fault:?}"))?;
    let mut unpacked = Unpacked { input: &input, stream, held: Vec::new(), used: 0, crc: Crc::new(), size: 0 };
    let mut long_name: Option<String> = None;
    loop {
        if !unpacked.fill(BLOCK)? {
            break;
        }
        let header = unpacked.take(BLOCK)?;
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let mut sum: u64 = 0;
        for (at, byte) in header.iter().enumerate() {
            sum += if (148..156).contains(&at) { 32 } else { *byte as u64 };
        }
        if sum != number(&header[148..156])? {
            return Err("a tar header has another checksum than it says".to_string());
        }
        let size = number(&header[124..136])?;
        let padded = size.checked_add(511).ok_or("a tar entry is too large")? / 512 * 512;
        let kind = header[156];
        if kind == b'L' || kind == b'x' {
            if size > NAME_AT_MOST as u64 {
                return Err("a tar name is too long".to_string());
            }
            let bytes = unpacked.take(padded as usize)?;
            long_name = if kind == b'L' { Some(text(&bytes[..size as usize])?) } else { pax_path(&bytes[..size as usize]).or(long_name) };
            continue;
        }
        let mut name = text(&header[..100])?;
        if &header[257..263] == b"ustar\0" && header[345] != 0 {
            name = format!("{}/{name}", text(&header[345..500])?);
        }
        if let Some(long) = long_name.take() {
            name = long;
        }
        if kind != b'0' && kind != 0 {
            unpacked.skip(padded)?;
            continue;
        }
        if sink.wants(&name) {
            if size > FILE_AT_MOST {
                return Err(format!("{name} is larger than this tool reads"));
            }
            let mut bytes = unpacked.take(padded as usize)?;
            bytes.truncate(size as usize);
            sink.file(name, Some(bytes));
        } else {
            unpacked.skip(padded)?;
            sink.file(name, None);
        }
    }
    unpacked.finish()
}
