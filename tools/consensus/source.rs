use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub enum Files {
    Folder(PathBuf),
    Held(BTreeMap<String, Vec<u8>>),
}

pub struct Case {
    pub preset: String,
    pub fork: String,
    pub runner: String,
    pub handler: String,
    pub suite: String,
    pub name: String,
    pub files: Files,
}

impl Case {
    pub fn label(&self) -> String {
        format!("{}/{}/{}/{}/{}/{}", self.preset, self.fork, self.runner, self.handler, self.suite, self.name)
    }

    pub fn raw(&self, name: &str) -> Option<Vec<u8>> {
        match &self.files {
            Files::Folder(path) => std::fs::read(path.join(name)).ok(),
            Files::Held(held) => held.get(name).cloned(),
        }
    }

    pub fn has(&self, name: &str) -> bool {
        match &self.files {
            Files::Folder(path) => path.join(name).exists(),
            Files::Held(held) => held.contains_key(name),
        }
    }

    pub fn text(&self, name: &str) -> Option<String> {
        String::from_utf8(self.raw(name)?).ok()
    }

    pub fn ssz(&self, name: &str) -> Option<Vec<u8>> {
        let packed = self.raw(&format!("{name}.ssz_snappy"))?;
        let mut plain = Vec::new();
        snappy::decompress(&packed, 1 << 30, &mut plain).ok()?;
        Some(plain)
    }
}

fn folders(path: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match std::fs::read_dir(path) {
        Ok(entries) => entries.filter_map(|entry| entry.ok()).map(|entry| entry.path()).filter(|path| path.is_dir()).collect(),
        Err(_) => Vec::new(),
    };
    out.sort();
    out
}

fn name_of(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().to_string()).unwrap_or_default()
}

pub fn folder_cases(root: &Path, out: &mut Vec<Case>) {
    let tests = if root.join("tests").is_dir() { root.join("tests") } else { root.to_path_buf() };
    for preset in folders(&tests) {
        for fork in folders(&preset) {
            for runner in folders(&fork) {
                for handler in folders(&runner) {
                    for suite in folders(&handler) {
                        for case in folders(&suite) {
                            out.push(Case {
                                preset: name_of(&preset),
                                fork: name_of(&fork),
                                runner: name_of(&runner),
                                handler: name_of(&handler),
                                suite: name_of(&suite),
                                name: name_of(&case),
                                files: Files::Folder(case),
                            });
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Keep {
    Run,
    OtherFork,
    Skip,
}

struct Grouping<'a> {
    sort: &'a dyn Fn(&[&str]) -> Keep,
    emit: &'a mut dyn FnMut(Case),
    other: &'a mut dyn FnMut(&str, &str),
    key: String,
    keep: Keep,
    parts: Vec<String>,
    held: BTreeMap<String, Vec<u8>>,
}

impl Grouping<'_> {
    fn flush(&mut self) {
        if self.parts.len() == 6 {
            match self.keep {
                Keep::Run => (self.emit)(Case {
                    preset: self.parts[0].clone(),
                    fork: self.parts[1].clone(),
                    runner: self.parts[2].clone(),
                    handler: self.parts[3].clone(),
                    suite: self.parts[4].clone(),
                    name: self.parts[5].clone(),
                    files: Files::Held(std::mem::take(&mut self.held)),
                }),
                Keep::OtherFork => (self.other)(&self.parts[0], &self.parts[1]),
                Keep::Skip => {}
            }
        }
        self.parts.clear();
        self.held.clear();
    }

    fn enter(&mut self, name: &str) -> Option<String> {
        let mut parts: Vec<&str> = name.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
        if parts.first() == Some(&"tests") {
            parts.remove(0);
        }
        if parts.len() < 7 {
            return None;
        }
        let key = parts[..6].join("/");
        if key != self.key {
            self.flush();
            self.keep = (self.sort)(&parts[..6]);
            self.parts = parts[..6].iter().map(|part| part.to_string()).collect();
            self.key = key;
        }
        Some(parts[6..].join("/"))
    }
}

impl crate::archive::Sink for Grouping<'_> {
    fn wants(&mut self, name: &str) -> bool {
        self.enter(name).is_some() && self.keep == Keep::Run
    }

    fn file(&mut self, name: String, bytes: Option<Vec<u8>>) {
        if let (Some(rest), Some(bytes)) = (self.enter(&name), bytes) {
            if self.keep == Keep::Run {
                self.held.insert(rest, bytes);
            }
        }
    }
}

pub fn archive_cases(path: &Path, sort: &dyn Fn(&[&str]) -> Keep, emit: &mut dyn FnMut(Case), other: &mut dyn FnMut(&str, &str)) -> Result<(), String> {
    let mut grouping = Grouping { sort, emit, other, key: String::new(), keep: Keep::Skip, parts: Vec::new(), held: BTreeMap::new() };
    crate::archive::files(path, &mut grouping)?;
    grouping.flush();
    Ok(())
}
