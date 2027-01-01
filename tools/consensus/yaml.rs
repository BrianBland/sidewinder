pub enum Node {
    Text(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

static NOTHING: Node = Node::Text(String::new());

impl Node {
    pub fn find(&self, key: &str) -> Option<&Node> {
        self.pairs().iter().find(|pair| pair.0 == key).map(|pair| &pair.1)
    }

    pub fn get(&self, key: &str) -> &Node {
        self.find(key).unwrap_or(&NOTHING)
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Node::Text(text) if !text.is_empty() => Some(text.as_str()),
            Node::Text(_) | Node::List(_) | Node::Map(_) => None,
        }
    }

    pub fn number(&self) -> Option<u64> {
        self.text().and_then(|text| text.parse().ok())
    }

    pub fn flag(&self) -> Option<bool> {
        self.text().and_then(|text| text.parse().ok())
    }

    pub fn root(&self) -> Option<[u8; 32]> {
        root32(self.text()?)
    }

    pub fn list(&self) -> Option<&[Node]> {
        match self {
            Node::List(items) => Some(items.as_slice()),
            Node::Text(_) | Node::Map(_) => None,
        }
    }

    pub fn pairs(&self) -> &[(String, Node)] {
        match self {
            Node::Map(pairs) => pairs.as_slice(),
            Node::Text(_) | Node::List(_) => &[],
        }
    }
}

pub fn root32(text: &str) -> Option<[u8; 32]> {
    let digits = text.strip_prefix("0x")?;
    let mut out = [0u8; 32];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(digits.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    (digits.len() == 64).then_some(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold("0x".to_string(), |text, byte| text + &format!("{byte:02x}"))
}

struct Line {
    indent: usize,
    text: String,
}

fn depth_change(text: &str, quote: &mut Option<char>) -> i64 {
    let mut change = 0i64;
    for letter in text.chars() {
        match *quote {
            Some(open) => {
                if letter == open {
                    *quote = None;
                }
            }
            None => match letter {
                '"' => *quote = Some('"'),
                '{' | '[' => change += 1,
                '}' | ']' => change -= 1,
                _ => {}
            },
        }
    }
    change
}

fn key_end(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
        at += 1;
    }
    if at == 0 || at >= bytes.len() || bytes[at] != b':' {
        return None;
    }
    if at + 1 == bytes.len() || bytes[at + 1] == b' ' {
        Some(at)
    } else {
        None
    }
}

fn lines_of(text: &str) -> Result<Vec<Line>, String> {
    let mut out: Vec<Line> = Vec::new();
    let mut depth = 0i64;
    let mut quote: Option<char> = None;
    for raw in text.lines() {
        let body = raw.trim();
        if body.is_empty() || (depth == 0 && body.starts_with('#')) {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        let joins = match out.last() {
            Some(last) => depth > 0 || (indent > last.indent && !body.starts_with("- ") && key_end(body).is_none()),
            None => false,
        };
        if joins {
            let last = out.last_mut().ok_or("no line")?;
            last.text.push(' ');
            last.text.push_str(body);
        } else {
            out.push(Line { indent, text: body.to_string() });
        }
        depth += depth_change(body, &mut quote);
        if depth < 0 {
            return Err("a bracket closes too often".into());
        }
    }
    if depth != 0 {
        return Err("a bracket stays open".into());
    }
    Ok(out)
}

fn unquote(text: &str) -> String {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && ((bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'') || (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')) {
        return text[1..text.len() - 1].replace("''", "'");
    }
    text.to_string()
}

struct Flow<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Flow<'a> {
    fn skip(&mut self) {
        while self.at < self.bytes.len() && self.bytes[self.at] == b' ' {
            self.at += 1;
        }
    }

    fn scalar(&mut self, in_map_key: bool) -> Result<String, String> {
        self.skip();
        let start = self.at;
        if self.at < self.bytes.len() && (self.bytes[self.at] == b'\'' || self.bytes[self.at] == b'"') {
            let open = self.bytes[self.at];
            self.at += 1;
            loop {
                if self.at >= self.bytes.len() {
                    return Err("a quote stays open".into());
                }
                if self.bytes[self.at] == open {
                    if open == b'\'' && self.at + 1 < self.bytes.len() && self.bytes[self.at + 1] == b'\'' {
                        self.at += 2;
                        continue;
                    }
                    self.at += 1;
                    break;
                }
                self.at += 1;
            }
        } else {
            while self.at < self.bytes.len() {
                let byte = self.bytes[self.at];
                if byte == b',' || byte == b'}' || byte == b']' {
                    break;
                }
                if in_map_key && byte == b':' && (self.at + 1 >= self.bytes.len() || self.bytes[self.at + 1] == b' ') {
                    break;
                }
                self.at += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| "text is not UTF-8")?;
        Ok(unquote(text))
    }

    fn value(&mut self) -> Result<Node, String> {
        self.skip();
        match self.bytes.get(self.at) {
            Some(b'{') => {
                self.at += 1;
                let mut pairs: Vec<(String, Node)> = Vec::new();
                loop {
                    self.skip();
                    if self.bytes.get(self.at) == Some(&b'}') {
                        self.at += 1;
                        return Ok(Node::Map(pairs));
                    }
                    let key = self.scalar(true)?;
                    self.skip();
                    if self.bytes.get(self.at) != Some(&b':') {
                        return Err("a key without a value".into());
                    }
                    self.at += 1;
                    let value = self.value()?;
                    pairs.push((key, value));
                    self.skip();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {}
                        _ => return Err("a map does not close".into()),
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items: Vec<Node> = Vec::new();
                loop {
                    self.skip();
                    if self.bytes.get(self.at) == Some(&b']') {
                        self.at += 1;
                        return Ok(Node::List(items));
                    }
                    items.push(self.value()?);
                    self.skip();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b']') => {}
                        _ => return Err("a list does not close".into()),
                    }
                }
            }
            _ => Ok(Node::Text(self.scalar(false)?)),
        }
    }
}

fn inline(text: &str) -> Result<Node, String> {
    let text = text.trim();
    if text.starts_with('{') || text.starts_with('[') {
        let mut flow = Flow { bytes: text.as_bytes(), at: 0 };
        let node = flow.value()?;
        flow.skip();
        if flow.at != text.len() {
            return Err("text after a closed bracket".into());
        }
        return Ok(node);
    }
    Ok(Node::Text(unquote(text)))
}

fn is_item(line: &Line) -> bool {
    line.text.starts_with("- ") || line.text == "-"
}

fn block(lines: &mut [Line], at: &mut usize, indent: usize) -> Result<Node, String> {
    if is_item(&lines[*at]) {
        let mut items: Vec<Node> = Vec::new();
        while *at < lines.len() && lines[*at].indent == indent && is_item(&lines[*at]) {
            let rest = lines[*at].text[1..].trim_start().to_string();
            if key_end(&rest).is_some() {
                let inner = indent + lines[*at].text.len() - rest.len();
                lines[*at] = Line { indent: inner, text: rest };
                items.push(block(lines, at, inner)?);
            } else {
                *at += 1;
                items.push(inline(&rest)?);
            }
        }
        return Ok(Node::List(items));
    }
    let mut pairs: Vec<(String, Node)> = Vec::new();
    while *at < lines.len() && lines[*at].indent == indent {
        let line = &lines[*at];
        let end = key_end(&line.text).ok_or_else(|| format!("not a key: {}", line.text))?;
        let key = line.text[..end].to_string();
        let rest = line.text[end + 1..].trim().to_string();
        *at += 1;
        if !rest.is_empty() {
            pairs.push((key, inline(&rest)?));
            continue;
        }
        let nested = *at < lines.len() && (lines[*at].indent > indent || (lines[*at].indent == indent && is_item(&lines[*at])));
        if nested {
            let inner = lines[*at].indent;
            pairs.push((key, block(lines, at, inner)?));
        } else {
            pairs.push((key, Node::Text(String::new())));
        }
    }
    Ok(Node::Map(pairs))
}

pub fn parse(text: &str) -> Result<Node, String> {
    let mut lines = lines_of(text)?;
    if lines.is_empty() {
        return Ok(Node::Map(Vec::new()));
    }
    if lines.len() == 1 && lines[0].text.starts_with(['{', '[']) {
        return inline(&lines[0].text);
    }
    let (mut at, indent) = (0, lines[0].indent);
    let node = block(&mut lines, &mut at, indent)?;
    if at != lines.len() {
        return Err(format!("line not read: {}", lines[at].text));
    }
    Ok(node)
}
