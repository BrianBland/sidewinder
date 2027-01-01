use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::yaml::{self, Node};

const BLOCK: usize = 512;
const LARGEST: u64 = 1 << 30;

pub struct Case {
    pub preset: String,
    pub fork: String,
    pub runner: String,
    pub handler: String,
    pub suite: String,
    pub name: String,
    files: BTreeMap<String, Vec<u8>>,
}

impl Case {
    pub fn label(&self) -> String {
        format!("{}/{}/{}/{}/{}/{}", self.preset, self.fork, self.runner, self.handler, self.suite, self.name)
    }

    pub fn has(&self, name: &str) -> bool {
        self.files.contains_key(name)
    }

    pub fn text(&self, name: &str) -> Option<String> {
        String::from_utf8(self.files.get(name)?.clone()).ok()
    }

    pub fn yaml(&self, name: &str) -> Result<Node, String> {
        yaml::parse(&self.text(name).unwrap_or_default())
    }

    pub fn ssz(&self, name: &str) -> Option<Vec<u8>> {
        let mut plain = Vec::new();
        snappy::decompress(self.files.get(&format!("{name}.ssz_snappy"))?, LARGEST as usize, &mut plain).ok()?;
        Some(plain)
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Keep {
    Run,
    OtherFork,
    Skip,
}

fn text(field: &[u8]) -> Result<String, String> {
    let end = field.iter().position(|byte| *byte == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec()).map_err(|_| "a tar name is not UTF-8".to_string())
}

fn octal(field: &[u8]) -> Result<u64, String> {
    u64::from_str_radix(text(field)?.trim(), 8).map_err(|fault| format!("a tar number: {fault}"))
}

fn entry(tar: &mut impl Read) -> Result<Option<(u8, String, Vec<u8>)>, String> {
    let mut header = [0u8; BLOCK];
    tar.read_exact(&mut header).map_err(|fault| format!("a tar header: {fault}"))?;
    if header == [0u8; BLOCK] {
        return Ok(None);
    }
    let sum: u64 = header.iter().enumerate().map(|(at, byte)| if (148..156).contains(&at) { 32 } else { *byte as u64 }).sum();
    let size = octal(&header[124..136])?;
    if sum != octal(&header[148..155])? || size > LARGEST {
        return Err("a tar header does not hold".into());
    }
    let mut bytes = vec![0u8; size.next_multiple_of(BLOCK as u64) as usize];
    tar.read_exact(&mut bytes).map_err(|fault| format!("a tar entry: {fault}"))?;
    bytes.truncate(size as usize);
    Ok(Some((header[156], text(&header[..100])?, bytes)))
}

pub fn cases(path: &Path, sort: &dyn Fn(&Case) -> Keep, emit: &mut dyn FnMut(Case, Keep)) -> Result<(), String> {
    let mut gzip = Command::new("gzip").arg("-dc").arg(path).stdout(Stdio::piped()).spawn().map_err(|fault| fault.to_string())?;
    let mut tar = gzip.stdout.take().ok_or("gzip has no output")?;
    let mut long_name: Option<String> = None;
    let mut open: Option<(Case, Keep)> = None;
    while let Some((kind, short_name, bytes)) = entry(&mut tar)? {
        if kind == b'L' {
            long_name = Some(text(&bytes)?);
            continue;
        }
        let name = long_name.take().unwrap_or(short_name);
        let parts: Vec<&str> = name.splitn(8, '/').collect();
        let &["tests", preset, fork, runner, handler, suite, case, file] = parts.as_slice() else { continue };
        let [preset, fork, runner, handler, suite, name] = [preset, fork, runner, handler, suite, case].map(str::to_string);
        let fresh = Case { preset, fork, runner, handler, suite, name, files: BTreeMap::new() };
        if open.as_ref().is_none_or(|(held, _)| held.label() != fresh.label()) {
            let keep = sort(&fresh);
            if let Some((done, keep)) = open.replace((fresh, keep)) {
                emit(done, keep);
            }
        }
        if let (b'0', Some((case, Keep::Run))) = (kind, open.as_mut()) {
            case.files.insert(file.to_string(), bytes);
        }
    }
    if let Some((done, keep)) = open {
        emit(done, keep);
    }
    std::io::copy(&mut tar, &mut std::io::sink()).map_err(|fault| fault.to_string())?;
    let ended = gzip.wait().map_err(|fault| fault.to_string())?;
    if ended.success() { Ok(()) } else { Err(format!("gzip: {ended}")) }
}
