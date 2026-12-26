pub struct Yaml {
    pub pairs: Vec<(String, Vec<String>)>,
}

fn clean(word: &str) -> String {
    word.trim().trim_matches(|c| c == '\'' || c == '"').to_string()
}

impl Yaml {
    pub fn parse(text: &str) -> Yaml {
        let mut pairs: Vec<(String, Vec<String>)> = Vec::new();
        for line in text.lines() {
            let line = line.trim_end();
            let body = line.trim_start();
            if body.is_empty() || body.starts_with('#') {
                continue;
            }
            if let Some(item) = body.strip_prefix("- ") {
                if let Some((key, value)) = item.split_once(": ") {
                    pairs.push((clean(key), vec![clean(value)]));
                } else if let Some(last) = pairs.last_mut() {
                    last.1.push(clean(item));
                }
                continue;
            }
            let body = body.trim_start_matches('{').trim_end_matches('}');
            for part in body.split(", ") {
                match part.split_once(':') {
                    Some((key, value)) => {
                        let value = value.trim();
                        let mut values: Vec<String> = Vec::new();
                        if value.starts_with('[') {
                            for word in value.trim_matches(|c| c == '[' || c == ']').split(',') {
                                if !word.trim().is_empty() {
                                    values.push(clean(word));
                                }
                            }
                        } else if !value.is_empty() {
                            values.push(clean(value));
                        }
                        pairs.push((clean(key), values));
                    }
                    None => {
                        if pairs.is_empty() {
                            pairs.push((String::new(), vec![clean(part)]));
                        }
                    }
                }
            }
        }
        Yaml { pairs }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs.iter().find(|pair| pair.0 == key).and_then(|pair| pair.1.first()).map(|value| value.as_str())
    }

    pub fn list(&self, key: &str) -> Vec<String> {
        self.pairs.iter().find(|pair| pair.0 == key).map(|pair| pair.1.clone()).unwrap_or_default()
    }

    pub fn number(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|value| value.parse().ok())
    }

    pub fn all(&self, key: &str) -> Vec<String> {
        self.pairs.iter().filter(|pair| pair.0 == key).filter_map(|pair| pair.1.first().cloned()).collect()
    }
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim().trim_start_matches("0x");
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for at in 0..text.len() / 2 {
        out.push(u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()?);
    }
    Some(out)
}

pub fn root32(text: &str) -> Option<[u8; 32]> {
    unhex(text)?.try_into().ok()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
