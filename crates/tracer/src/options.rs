use json::Kind;
use json::Value;

use crate::steps::StepOptions;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Families {
    pub trace: bool,
    pub state_diff: bool,
    pub vm_trace: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Prestate {
    pub diff: bool,
    pub disable_code: bool,
    pub disable_storage: bool,
    pub include_empty: bool,
}

#[derive(Clone)]
pub enum Tracer {
    Steps(StepOptions),
    Calls { top_only: bool, with_log: bool },
    Flat { natives: bool, convert: bool },
    Selectors,
    Prestate(Prestate),
    Parity(Families),
    Noop,
    Mux(Vec<(Vec<u8>, Tracer)>),
}

const MOST_IN_MUX: usize = 16;
const DEEPEST_MUX: usize = 2;

fn flag(options: Option<&Value>, name: &[u8]) -> Result<bool, Vec<u8>> {
    let Some(value) = options.and_then(|options| options.get(name)) else {
        return Ok(false);
    };
    if value.is_null() {
        return Ok(false);
    }
    value.as_bool().ok_or_else(|| [name, b" must be a boolean"].concat())
}

fn count(options: Option<&Value>, name: &[u8]) -> Result<u64, Vec<u8>> {
    let Some(value) = options.and_then(|options| options.get(name)) else {
        return Ok(0);
    };
    if value.is_null() {
        return Ok(0);
    }
    value.as_u64().ok_or_else(|| [name, b" must be a number"].concat())
}

fn looks_like_script(name: &[u8]) -> bool {
    name.iter().any(|byte| matches!(byte, b'{' | b'(' | b';' | b' ' | b'\n'))
}

pub fn named(name: &[u8], config: Option<&Value>, depth: usize) -> Result<Tracer, Vec<u8>> {
    let config = config.filter(|config| !config.is_null());
    if config.is_some_and(|config| config.kind() != Kind::Object) {
        return Err(b"tracerConfig must be an object".to_vec());
    }
    match name {
        b"callTracer" => Ok(Tracer::Calls { top_only: flag(config, b"onlyTopCall")?, with_log: flag(config, b"withLog")? }),
        b"flatCallTracer" => Ok(Tracer::Flat { natives: flag(config, b"includePrecompiles")?, convert: flag(config, b"convertParityErrors")? }),
        b"4byteTracer" => Ok(Tracer::Selectors),
        b"noopTracer" => Ok(Tracer::Noop),
        b"prestateTracer" => {
            let prestate = Prestate {
                diff: flag(config, b"diffMode")?,
                disable_code: flag(config, b"disableCode")?,
                disable_storage: flag(config, b"disableStorage")?,
                include_empty: flag(config, b"includeEmpty")?,
            };
            if prestate.diff && prestate.include_empty {
                return Err(b"cannot use diffMode with includeEmpty".to_vec());
            }
            Ok(Tracer::Prestate(prestate))
        }
        b"muxTracer" => {
            if depth >= DEEPEST_MUX {
                return Err(b"muxTracer is nested too deep".to_vec());
            }
            let mut parts = Vec::new();
            if let Some(config) = config {
                let mut entries = config.iter_object();
                while let Some((key, value)) = entries.next() {
                    if parts.len() == MOST_IN_MUX {
                        return Err(b"too many tracers in muxTracer".to_vec());
                    }
                    let mut name = Vec::new();
                    if !key.unescape_into(&mut name) {
                        return Err(b"malformed tracer name".to_vec());
                    }
                    if parts.iter().any(|(held, _): &(Vec<u8>, Tracer)| *held == name) {
                        return Err(b"a tracer is named twice in muxTracer".to_vec());
                    }
                    let tracer = named(name.as_slice(), Some(&value), depth.saturating_add(1))?;
                    parts.push((name, tracer));
                }
            }
            Ok(Tracer::Mux(parts))
        }
        name if looks_like_script(name) => Err(b"JavaScript tracers are not supported".to_vec()),
        name => {
            let mut text = b"tracer not found: ".to_vec();
            text.extend_from_slice(&name[..name.len().min(64)]);
            Err(text)
        }
    }
}

impl Tracer {
    pub fn parse(options: Option<&Value>) -> Result<Tracer, Vec<u8>> {
        let options = options.filter(|options| !options.is_null());
        if options.is_some_and(|options| options.kind() != Kind::Object) {
            return Err(b"trace options must be an object".to_vec());
        }
        if let Some(tracer) = options.and_then(|options| options.get(b"tracer")) {
            if !tracer.is_null() {
                let mut name = Vec::new();
                if tracer.kind() != Kind::String || !tracer.unescape_into(&mut name) {
                    return Err(b"tracer must be a string".to_vec());
                }
                if !name.is_empty() {
                    let config = options.and_then(|options| options.get(b"tracerConfig"));
                    return named(name.as_slice(), config.as_ref(), 0);
                }
            }
        }
        Ok(Tracer::Steps(StepOptions {
            disable_stack: flag(options, b"disableStack")?,
            disable_storage: flag(options, b"disableStorage")?,
            enable_memory: flag(options, b"enableMemory")?,
            enable_return_data: flag(options, b"enableReturnData")?,
            limit: count(options, b"limit")?,
        }))
    }

    pub fn families(kinds: &Value) -> Result<Families, Vec<u8>> {
        if kinds.kind() != Kind::Array {
            return Err(b"trace types must be an array".to_vec());
        }
        let mut families = Families::default();
        let mut entries = kinds.iter_array();
        while let Some(kind) = entries.next() {
            if kind.str_equals(b"trace") {
                families.trace = true;
            } else if kind.str_equals(b"stateDiff") {
                families.state_diff = true;
            } else if kind.str_equals(b"vmTrace") {
                families.vm_trace = true;
            } else {
                return Err(b"unknown trace type, want trace, vmTrace or stateDiff".to_vec());
            }
        }
        Ok(families)
    }

    pub fn steps(&self) -> bool {
        match self {
            Tracer::Steps(_) | Tracer::Prestate(_) => true,
            Tracer::Parity(families) => families.vm_trace,
            Tracer::Mux(parts) => parts.iter().any(|(_, tracer)| tracer.steps()),
            _ => false,
        }
    }
}
