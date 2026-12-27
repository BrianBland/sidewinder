use http::Download;
use http::Limits;
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

const MOST_MOVES: usize = 4;
const READ_BYTES: usize = 1 << 18;
const PATIENCE: Duration = Duration::from_secs(30);

pub struct Url {
    secure: bool,
    host: String,
    port: u16,
    target: String,
}

impl Url {
    pub fn parse(url: &str) -> Result<Url, String> {
        let (secure, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
            (Some(rest), _) => (true, rest),
            (_, Some(rest)) => (false, rest),
            _ => return Err(format!("{url}: an address begins with https:// or http://")),
        };
        let (authority, path) = rest.find(['/', '?', '#']).and_then(|at| rest.split_at_checked(at)).unwrap_or((rest, ""));
        let path = path.split('#').next().unwrap_or("");
        let target = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().map_err(|_| format!("{url}: no such port"))?),
            _ => (authority, if secure { 443 } else { 80 }),
        };
        if host.is_empty() || host.contains('@') || !url.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!("{url}: not an address this node understands"));
        }
        Ok(Url { secure, host: host.to_string(), port, target })
    }

    fn moved(&self, location: &str) -> Result<Url, String> {
        if location.starts_with('/') && !location.starts_with("//") {
            return Ok(Url { secure: self.secure, host: self.host.clone(), port: self.port, target: location.to_string() });
        }
        let next = Url::parse(location)?;
        if self.secure && !next.secure {
            return Err(format!("{}: sends us on without encryption", self.host));
        }
        Ok(next)
    }
}

enum Line {
    Plain,
    Sealed(Box<tls::Client>),
}

fn random() -> Result<[u8; 32], String> {
    let mut bytes = [0u8; 32];
    sys::file::fill_random(&mut bytes).map_err(|_| "the system gave no random bytes".to_string())?;
    Ok(bytes)
}

fn attempt(url: &Url, accept: &str, most: usize, sink: &mut dyn FnMut(Option<usize>, &[u8]) -> Result<(), String>) -> Result<Option<Url>, String> {
    let fail = |what: &str| format!("{}: {}", url.host, what);
    let bare = url.host.trim_start_matches('[').trim_end_matches(']');
    let mut stream = TcpStream::connect((bare, url.port)).map_err(|error| fail(&error.to_string()))?;
    stream.set_read_timeout(Some(PATIENCE)).and_then(|_| stream.set_write_timeout(Some(PATIENCE))).map_err(|error| fail(&error.to_string()))?;
    let mut line = if url.secure {
        Line::Sealed(Box::new(tls::Client::without_identity_check(url.host.as_bytes(), &random()?, &random()?, &random()?)))
    } else {
        Line::Plain
    };
    let mut request = Vec::new();
    let headers: [(&[u8], &[u8]); 2] = [(b"Accept", accept.as_bytes()), (b"Connection", b"close")];
    let usual = url.port == if url.secure { 443 } else { 80 };
    let host = if usual { url.host.clone() } else { format!("{}:{}", url.host, url.port) };
    http::write_request(&mut request, b"GET", url.target.as_bytes(), host.as_bytes(), &headers, &[]);
    if let Line::Sealed(client) = &mut line {
        client.send(&request);
        request = client.take_output();
    }
    stream.write_all(&request).map_err(|error| fail(&error.to_string()))?;

    let mut download = Download::new(Limits { max_body_bytes: most, ..http::DEFAULT_LIMITS });
    let (mut raw, mut plain, mut body) = (vec![0u8; READ_BYTES], Vec::new(), Vec::new());
    while !download.is_done() {
        let got = stream.read(&mut raw).map_err(|error| fail(&error.to_string()))?;
        let heard = match &mut line {
            Line::Plain => raw.get(..got).unwrap_or_default(),
            Line::Sealed(client) => {
                plain.clear();
                client.receive(raw.get(..got).unwrap_or_default(), &mut plain).map_err(|error| fail(&format!("the encrypted connection failed ({error:?})")))?;
                let answer = client.take_output();
                stream.write_all(&answer).map_err(|error| fail(&error.to_string()))?;
                plain.as_slice()
            }
        };
        download.receive(heard, &mut body).map_err(|error| fail(&format!("an answer we cannot read ({error:?})")))?;
        if download.status() == Some(200) {
            sink(download.length(), &body)?;
        }
        body.clear();
        let over = match &line {
            Line::Plain => got == 0,
            Line::Sealed(client) if got == 0 && !client.is_closed() => return Err(fail("the connection was cut")),
            Line::Sealed(client) => client.is_closed(),
        };
        if over {
            download.ended().map_err(|_| fail("the answer was cut short"))?;
        }
    }
    match download.status() {
        Some(200) => Ok(None),
        Some(301 | 302 | 303 | 307 | 308) => {
            let location = std::str::from_utf8(download.location()).map_err(|_| fail("sends us nowhere"))?;
            url.moved(location).map(Some)
        }
        status => Err(fail(&format!("answered with status {}", status.unwrap_or(0)))),
    }
}

pub fn get(url: &str, accept: &str, most: usize, sink: &mut dyn FnMut(Option<usize>, &[u8]) -> Result<(), String>) -> Result<(), String> {
    let mut url = Url::parse(url)?;
    for _ in 0..MOST_MOVES {
        match attempt(&url, accept, most, sink)? {
            Some(next) => url = next,
            None => return Ok(()),
        }
    }
    Err(format!("{}: sends us in circles", url.host))
}
