#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

const MOST_DEPTH: usize = 32;

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(pairs) => pairs.iter().find(|pair| pair.0 == key).map(|pair| &pair.1),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }

    pub fn number(&self) -> Option<u64> {
        self.text().and_then(|text| text.parse().ok())
    }

    pub fn flag(&self) -> Option<bool> {
        match self.text() {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        }
    }

    pub fn list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn pairs(&self) -> &[(String, Value)] {
        match self {
            Value::Map(pairs) => pairs.as_slice(),
            _ => &[],
        }
    }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

fn plain(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    let text = if text.len() >= 2 && ((text.starts_with('\'') && text.ends_with('\'')) || (text.starts_with('"') && text.ends_with('"'))) {
        &text[1..text.len() - 1]
    } else {
        text
    };
    text.to_string()
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn line_end(&self) -> usize {
        let mut end = self.at;
        while end < self.text.len() && self.text[end] != b'\n' {
            end += 1;
        }
        end
    }

    fn next_line(&mut self) {
        self.at = self.line_end();
        if self.at < self.text.len() {
            self.at += 1;
        }
    }

    fn skip_blank(&mut self) {
        loop {
            let end = self.line_end();
            let line = &self.text[self.at..end];
            let body: Vec<u8> = line.iter().copied().filter(|byte| *byte != b' ' && *byte != b'\r').collect();
            if self.at >= self.text.len() || !(body.is_empty() || body[0] == b'#') {
                return;
            }
            self.next_line();
        }
    }

    fn indent(&self) -> Option<usize> {
        if self.at >= self.text.len() {
            return None;
        }
        let mut at = self.at;
        while at < self.text.len() && self.text[at] == b' ' {
            at += 1;
        }
        Some(at - self.at)
    }

    fn dash_at(&self, at: usize) -> bool {
        self.text.get(at) == Some(&b'-') && matches!(self.text.get(at + 1), None | Some(b' ') | Some(b'\n') | Some(b'\r'))
    }

    fn key_ahead(&self) -> bool {
        let end = self.line_end();
        let mut at = self.at;
        while at < end && self.text[at] == b' ' {
            at += 1;
        }
        let start = at;
        while at < end && (self.text[at].is_ascii_alphanumeric() || self.text[at] == b'_') {
            at += 1;
        }
        at > start && self.text.get(at) == Some(&b':') && matches!(self.text.get(at + 1), None | Some(b' ') | Some(b'\n') | Some(b'\r'))
    }

    fn spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.at += 1;
        }
    }

    fn white(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\n') | Some(b'\r') | Some(b'\t')) {
            self.at += 1;
        }
    }

    fn flow(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MOST_DEPTH {
            return Err("nested too deeply".into());
        }
        self.white();
        match self.peek() {
            Some(b'{') => {
                self.at += 1;
                let mut pairs = Vec::new();
                loop {
                    self.white();
                    match self.peek() {
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Value::Map(pairs));
                        }
                        Some(b',') => self.at += 1,
                        None => return Err("a mapping does not end".into()),
                        _ => {
                            let start = self.at;
                            while !matches!(self.peek(), None | Some(b':') | Some(b',') | Some(b'}')) {
                                self.at += 1;
                            }
                            if self.peek() != Some(b':') {
                                return Err("a key without a value".into());
                            }
                            let key = plain(&self.text[start..self.at]);
                            self.at += 1;
                            pairs.push((key, self.flow(depth + 1)?));
                        }
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.white();
                    match self.peek() {
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Value::List(items));
                        }
                        Some(b',') => self.at += 1,
                        None => return Err("a list does not end".into()),
                        _ => items.push(self.flow(depth + 1)?),
                    }
                }
            }
            Some(quote) if quote == b'\'' || quote == b'"' => {
                let start = self.at;
                self.at += 1;
                while !matches!(self.peek(), None | Some(b'\n')) && self.peek() != Some(quote) {
                    self.at += 1;
                }
                if self.peek() != Some(quote) {
                    return Err("a quoted word does not end".into());
                }
                self.at += 1;
                Ok(Value::Text(plain(&self.text[start..self.at])))
            }
            _ => {
                let start = self.at;
                while !matches!(self.peek(), None | Some(b',') | Some(b']') | Some(b'}') | Some(b'\n')) {
                    self.at += 1;
                }
                Ok(Value::Text(plain(&self.text[start..self.at])))
            }
        }
    }

    fn rest(&mut self, depth: usize) -> Result<Value, String> {
        self.spaces();
        let value = match self.peek() {
            Some(b'{') | Some(b'[') => self.flow(depth + 1)?,
            _ => Value::Text(plain(&self.text[self.at..self.line_end()])),
        };
        self.next_line();
        Ok(value)
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        if depth > MOST_DEPTH {
            return Err("nested too deeply".into());
        }
        let mut items = Vec::new();
        loop {
            self.skip_blank();
            if self.indent() != Some(indent) || !self.dash_at(self.at + indent) {
                return Ok(Value::List(items));
            }
            self.at += indent + 1;
            self.spaces();
            if matches!(self.peek(), None | Some(b'\n') | Some(b'\r')) {
                self.next_line();
                self.skip_blank();
                match self.indent() {
                    Some(inner) if inner > indent => items.push(self.block(inner, depth + 1)?),
                    _ => items.push(Value::Text(String::new())),
                }
            } else if self.key_ahead() {
                let column = self.at - self.line_start();
                items.push(self.mapping(column, true, depth + 1)?);
            } else {
                items.push(self.rest(depth)?);
            }
        }
    }

    fn line_start(&self) -> usize {
        let mut at = self.at;
        while at > 0 && self.text[at - 1] != b'\n' {
            at -= 1;
        }
        at
    }

    fn mapping(&mut self, indent: usize, mut inside: bool, depth: usize) -> Result<Value, String> {
        if depth > MOST_DEPTH {
            return Err("nested too deeply".into());
        }
        let mut pairs = Vec::new();
        loop {
            if !inside {
                self.skip_blank();
                if self.indent() != Some(indent) || self.dash_at(self.at + indent) || !self.key_ahead() {
                    return Ok(Value::Map(pairs));
                }
                self.at += indent;
            }
            inside = false;
            let start = self.at;
            while !matches!(self.peek(), None | Some(b':')) {
                self.at += 1;
            }
            if self.peek().is_none() {
                return Err("a key without a value".into());
            }
            let key = plain(&self.text[start..self.at]);
            self.at += 1;
            self.spaces();
            if !matches!(self.peek(), None | Some(b'\n') | Some(b'\r')) {
                pairs.push((key, self.rest(depth)?));
                continue;
            }
            self.next_line();
            self.skip_blank();
            let value = match self.indent() {
                Some(inner) if inner >= indent && self.dash_at(self.at + inner) => self.sequence(inner, depth + 1)?,
                Some(inner) if inner > indent => self.block(inner, depth + 1)?,
                _ => Value::Text(String::new()),
            };
            pairs.push((key, value));
        }
    }

    fn block(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        if self.dash_at(self.at + indent) {
            self.sequence(indent, depth)
        } else if self.key_ahead() {
            self.mapping(indent, false, depth)
        } else {
            self.at += indent;
            self.rest(depth)
        }
    }
}

pub fn parse(text: &str) -> Result<Value, String> {
    let mut reader = Reader { text: text.as_bytes(), at: 0 };
    reader.skip_blank();
    let value = match reader.indent() {
        Some(indent) => reader.block(indent, 0)?,
        None => Value::List(Vec::new()),
    };
    reader.skip_blank();
    if reader.at < reader.text.len() {
        let line = String::from_utf8_lossy(&reader.text[reader.at..reader.line_end()]).to_string();
        return Err(format!("not understood: {line}"));
    }
    Ok(value)
}
