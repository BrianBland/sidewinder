pub enum Node {
    Text(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

static NOTHING: Node = Node::Text(String::new());

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Node::Map(pairs) => pairs.iter().find(|pair| pair.0 == key).map(|pair| &pair.1),
            _ => None,
        }
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Node::Text(text)) => Some(text.as_str()),
            _ => None,
        }
    }

    pub fn number(&self, key: &str) -> Option<u64> {
        self.text(key).and_then(|text| text.parse().ok())
    }

    pub fn flag(&self, key: &str) -> bool {
        self.text(key) == Some("true")
    }

    pub fn items(&self, key: &str) -> &[Node] {
        match self.get(key) {
            Some(Node::List(items)) => items.as_slice(),
            _ => &[],
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Node::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }

    pub fn keys(&self) -> Vec<&str> {
        match self {
            Node::Map(pairs) => pairs.iter().map(|pair| pair.0.as_str()).collect(),
            _ => Vec::new(),
        }
    }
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

fn block(lines: &[Line], at: &mut usize, indent: usize) -> Result<Node, String> {
    if lines[*at].text.starts_with("- ") || lines[*at].text == "-" {
        let mut items: Vec<Node> = Vec::new();
        while *at < lines.len() && lines[*at].indent == indent && (lines[*at].text.starts_with("- ") || lines[*at].text == "-") {
            let rest = lines[*at].text[1..].trim().to_string();
            *at += 1;
            let Some(end) = key_end(&rest) else {
                items.push(inline(&rest)?);
                continue;
            };
            let mut pairs: Vec<(String, Node)> = vec![(rest[..end].to_string(), inline(&rest[end + 1..])?)];
            while *at < lines.len() && lines[*at].indent > indent && !lines[*at].text.starts_with("- ") {
                let line = &lines[*at];
                let end = key_end(&line.text).ok_or_else(|| format!("not a key: {}", line.text))?;
                pairs.push((line.text[..end].to_string(), inline(&line.text[end + 1..])?));
                *at += 1;
            }
            items.push(Node::Map(pairs));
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
        let nested = *at < lines.len() && (lines[*at].indent > indent || (lines[*at].indent == indent && lines[*at].text.starts_with("- ")));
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
    let lines = lines_of(text)?;
    if lines.is_empty() {
        return Ok(Node::Map(Vec::new()));
    }
    let mut at = 0;
    let node = block(&lines, &mut at, lines[0].indent)?;
    if at != lines.len() {
        return Err(format!("line not read: {}", lines[at].text));
    }
    Ok(node)
}

pub fn nothing() -> &'static Node {
    &NOTHING
}
