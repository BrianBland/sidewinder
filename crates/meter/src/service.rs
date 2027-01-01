use http::Chunk;
use http::Desk;
use http::Policy;
use http::Scope;
use http::Submitted;
use http::Server;
use http::Transport;
use sys::Errno;

const PATH: &[u8] = b"/metrics";
const CONTENT_TYPE: &[u8] = b"text/plain; version=0.0.4; charset=utf-8";
const LIMITS: http::Limits = http::Limits { max_head_bytes: 8_192, max_headers: http::MAX_HEADERS, max_body_bytes: 65_536 };
const MOST_CONNECTIONS: usize = 32;
const MOST_MEMORY: usize = 16_777_216;
const PATIENCE_MILLIS: u64 = 10_000;

pub trait Source {
    fn page(&mut self) -> Vec<u8>;
}

struct Reader<'a, S> {
    source: &'a mut S,
}

impl<'a, S: Source> Desk for Reader<'a, S> {
    fn submit(&mut self, _client: u64, _scope: Scope, _transport: Transport, _body: &[u8]) -> Submitted {
        let mut chunks: Vec<Chunk> = Vec::with_capacity(1);
        chunks.push(Chunk::Owned(self.source.page()));
        Submitted::Now(chunks)
    }
}

pub struct Service {
    server: Server,
    port: u16,
}

impl Service {
    pub fn open(ip: [u8; 4], port: u16) -> Result<Service, Errno> {
        let mut server = Server::new(MOST_CONNECTIONS, MOST_MEMORY);
        let service = http::Service::Page { path: PATH, content_type: CONTENT_TYPE };
        let port = server.listen(ip, port, Policy { service, max_response_bytes: usize::MAX, patience_millis: PATIENCE_MILLIS, ..Policy::public(LIMITS) })?;
        Ok(Service { server, port })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn poll<S: Source>(&mut self, source: &mut S, timeout_millis: i32) -> Result<usize, Errno> {
        self.server.poll(&mut Reader { source }, timeout_millis)
    }

    pub fn close(&mut self) {
        self.server.shutdown();
    }
}
