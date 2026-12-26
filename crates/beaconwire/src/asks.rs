use clnet::swarm::Now;
use clnet::swarm::Swarm;

use crate::wire::Chunk;
use crate::wire::Reading;
use crate::wire::WireFault;

pub struct Ask<P> {
    pub conn: u64,
    pub stream: u32,
    pub purpose: P,
    pub reading: Reading,
    pub started_ms: u64,
    pub answers: u64,
}

pub struct Asks<P> {
    pub list: Vec<Ask<P>>,
}

impl<P: Clone> Asks<P> {
    pub fn new() -> Asks<P> {
        Asks { list: Vec::new() }
    }

    pub fn open(
        &mut self,
        swarm: &mut Swarm,
        conn: u64,
        purpose: P,
        protocols: &[&'static [u8]],
        bodies: Vec<Vec<u8>>,
        reading: Reading,
        now: Now,
    ) -> bool {
        let stream = match swarm.connection(conn) {
            Some(connection) => connection.ask(protocols, bodies),
            None => None,
        };
        match stream {
            Some(stream) => {
                self.list.push(Ask { conn: conn, stream: stream, purpose: purpose, reading: reading, started_ms: now.mono_ms, answers: 0 });
                true
            }
            None => false,
        }
    }

    pub fn index(&self, conn: u64, stream: u32) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.list.len() {
            if self.list[index].conn == conn && self.list[index].stream == stream {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn feed(&mut self, conn: u64, stream: u32, bytes: &[u8], out: &mut Vec<Chunk>) -> Option<(P, Result<(), WireFault>)> {
        let index = self.index(conn, stream)?;
        let before = out.len();
        let read = self.list[index].reading.feed(bytes, out);
        self.list[index].answers += (out.len() - before) as u64;
        Some((self.list[index].purpose.clone(), read))
    }

    pub fn close(&mut self, conn: u64, stream: u32) -> Option<Ask<P>> {
        let index = self.index(conn, stream)?;
        Some(self.list.swap_remove(index))
    }

    pub fn lose(&mut self, conn: u64) -> Vec<Ask<P>> {
        let mut lost: Vec<Ask<P>> = Vec::new();
        let mut index: usize = 0;
        while index < self.list.len() {
            if self.list[index].conn == conn {
                lost.push(self.list.swap_remove(index));
            } else {
                index += 1;
            }
        }
        lost
    }
}
