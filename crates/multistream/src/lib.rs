#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const HEADER: &[u8] = b"/multistream/1.0.0";
pub const NOT_AVAILABLE: &[u8] = b"na";
pub const MAX_MESSAGE_BYTES: usize = 1024;
pub const MAX_PROPOSALS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLength,
    MessageTooLarge,
    MissingNewline,
    UnexpectedHeader,
    UnexpectedResponse,
    NoProtocolAccepted,
    TooManyProposals,
    NotStarted,
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub consumed: usize,
    pub selected: Option<usize>,
}

pub fn put_message(out: &mut Vec<u8>, line: &[u8]) {
    protobuf::put_varint(out, line.len() as u64 + 1);
    out.extend_from_slice(line);
    out.push(b'\n');
}

fn next_line(input: &[u8], at: usize) -> Result<Option<(usize, usize, usize)>, Error> {
    let span = match protobuf::read_frame(input, at, MAX_MESSAGE_BYTES) {
        Ok(Some(span)) => span,
        Ok(None) => return Ok(None),
        Err(protobuf::Error::FrameTooLarge) => return Err(Error::MessageTooLarge),
        Err(_) => return Err(Error::InvalidLength),
    };
    if span.len() == 0 || input[span.end - 1] != b'\n' {
        return Err(Error::MissingNewline);
    }
    Ok(Some((span.start, span.end - 1, span.end)))
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    for index in 0..left.len() {
        if left[index] != right[index] {
            return false;
        }
    }
    true
}

fn copy_names(names: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut copied = Vec::new();
    for index in 0..names.len() {
        let mut name = Vec::new();
        name.extend_from_slice(names[index]);
        copied.push(name);
    }
    copied
}

pub struct Dialer {
    protocols: Vec<Vec<u8>>,
    proposed: usize,
    started: bool,
    header_received: bool,
    finished: bool,
}

impl Dialer {
    pub fn new(protocols: &[&[u8]]) -> Dialer {
        Dialer { protocols: copy_names(protocols), proposed: 0, started: false, header_received: false, finished: false }
    }

    pub fn start(&mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.started {
            return Err(Error::Finished);
        }
        if self.protocols.is_empty() {
            self.finished = true;
            return Err(Error::NoProtocolAccepted);
        }
        self.started = true;
        put_message(out, HEADER);
        put_message(out, &self.protocols[0]);
        Ok(())
    }

    pub fn receive(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Step, Error> {
        if !self.started {
            return Err(Error::NotStarted);
        }
        if self.finished {
            return Err(Error::Finished);
        }
        let mut at = 0;
        loop {
            let (start, end, next) = match next_line(input, at) {
                Ok(Some(found)) => found,
                Ok(None) => return Ok(Step { consumed: at, selected: None }),
                Err(error) => {
                    self.finished = true;
                    return Err(error);
                }
            };
            let line = &input[start..end];
            at = next;
            if !self.header_received {
                if !same_bytes(line, HEADER) {
                    self.finished = true;
                    return Err(Error::UnexpectedHeader);
                }
                self.header_received = true;
            } else if same_bytes(line, &self.protocols[self.proposed]) {
                self.finished = true;
                return Ok(Step { consumed: at, selected: Some(self.proposed) });
            } else if same_bytes(line, NOT_AVAILABLE) {
                self.proposed += 1;
                if self.proposed == self.protocols.len() {
                    self.finished = true;
                    return Err(Error::NoProtocolAccepted);
                }
                put_message(out, &self.protocols[self.proposed]);
            } else {
                self.finished = true;
                return Err(Error::UnexpectedResponse);
            }
        }
    }
}

pub struct Listener {
    supported: Vec<Vec<u8>>,
    header_received: bool,
    proposals: usize,
    finished: bool,
}

impl Listener {
    pub fn new(supported: &[&[u8]]) -> Listener {
        Listener { supported: copy_names(supported), header_received: false, proposals: 0, finished: false }
    }

    pub fn receive(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Step, Error> {
        if self.finished {
            return Err(Error::Finished);
        }
        let mut at = 0;
        loop {
            let (start, end, next) = match next_line(input, at) {
                Ok(Some(found)) => found,
                Ok(None) => return Ok(Step { consumed: at, selected: None }),
                Err(error) => {
                    self.finished = true;
                    return Err(error);
                }
            };
            let line = &input[start..end];
            at = next;
            if !self.header_received {
                if !same_bytes(line, HEADER) {
                    self.finished = true;
                    return Err(Error::UnexpectedHeader);
                }
                self.header_received = true;
                put_message(out, HEADER);
                continue;
            }
            for index in 0..self.supported.len() {
                if same_bytes(line, &self.supported[index]) {
                    self.finished = true;
                    put_message(out, line);
                    return Ok(Step { consumed: at, selected: Some(index) });
                }
            }
            self.proposals += 1;
            if self.proposals > MAX_PROPOSALS {
                self.finished = true;
                return Err(Error::TooManyProposals);
            }
            put_message(out, NOT_AVAILABLE);
        }
    }
}
