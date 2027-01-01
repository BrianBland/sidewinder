use crate::connection::{Connection, Desk, Policy, Push, Stage};
use sys::net::Setting;
use sys::numbers::{EAGAIN, EINTR, MSG_DONTWAIT, MSG_NOSIGNAL, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM};
use sys::Errno;

pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

const POLLIN: u16 = 0x001;
const POLLOUT: u16 = 0x004;
const POLLERR: u16 = 0x008;
const POLLHUP: u16 = 0x010;
const POLLNVAL: u16 = 0x020;

const READ_CHUNK_BYTES: usize = 64 * 1024;
const READS_PER_WAKE: usize = 16;
const SLOWEST_BYTES_PER_SECOND: u64 = 64 * 1024;
const SETTLED_NANOS: u64 = 200_000_000;
const UNREAD_ANSWER_NANOS: u64 = 30_000_000_000;
const UNFINISHED_SPARE_BYTES: usize = 16 * 1024 * 1024;
const ACCEPT_REST_NANOS: u64 = 100_000_000;
const MAX_PUSHES_PER_TURN: usize = 64;
const PUSH_BUDGET_NANOS: u64 = 2_000_000;

fn poll_entry(fd: i32, events: u16) -> [u8; 8] {
    let ([a, b, c, d], [e, f]) = (fd.to_le_bytes(), events.to_le_bytes());
    [a, b, c, d, e, f, 0, 0]
}

fn returned_events(entry: &[u8; 8]) -> u16 {
    u16::from_le_bytes([entry[6], entry[7]])
}

struct Endpoint {
    fd: i32,
    policy: Policy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Socket {
    Open,
    ReadToTheEnd,
    Failed,
}

struct Slot {
    fd: i32,
    endpoint: usize,
    connection: Connection,
    socket: Socket,
    stage: Stage,
    progress: u64,
    is_pinged: bool,
    since_nanos: u64,
    moved: u64,
}

impl Slot {
    fn slowness(&self, now: u64) -> u64 {
        let earned = self.moved.saturating_mul(1_000_000_000 / SLOWEST_BYTES_PER_SECOND);
        now.saturating_sub(self.since_nanos).saturating_sub(earned)
    }

    fn gives_way(&self, now: u64) -> bool {
        let stage = self.connection.stage();
        let grace = if stage == Stage::Sending { UNREAD_ANSWER_NANOS } else { SETTLED_NANOS };
        stage == self.stage && stage != Stage::Working && self.slowness(now) >= grace
    }

    fn is_overdue(&mut self, now: u64, patience: u64) -> bool {
        let (stage, progress) = (self.connection.stage(), self.connection.progress());
        if stage != self.stage || progress != self.progress {
            (self.stage, self.progress) = (stage, progress);
            (self.is_pinged, self.since_nanos, self.moved) = (false, now, 0);
            return false;
        }
        patience > 0 && stage != Stage::Working && self.slowness(now) >= patience
    }

    fn wants_ping(&self, now: u64, patience: u64) -> bool {
        patience > 0 && !self.is_pinged && self.stage == Stage::Idle && self.slowness(now) >= patience / 2
    }

    fn write_ready(&mut self) {
        while !self.connection.pending().is_empty() {
            match sys::net::send(self.fd, self.connection.pending(), MSG_NOSIGNAL | MSG_DONTWAIT) {
                Ok(count) => {
                    self.moved = self.moved.saturating_add(count as u64);
                    self.connection.advance(count);
                }
                Err(errno) => {
                    if !would_block(errno) {
                        self.socket = Socket::Failed;
                    }
                    return;
                }
            }
        }
    }

    fn flush<D: Desk>(&mut self, desk: &mut D, policy: &Policy, now_seconds: u64) {
        loop {
            self.write_ready();
            if self.socket == Socket::Failed || !self.connection.resume(desk, policy, now_seconds) {
                return;
            }
        }
    }
}

pub struct Server {
    endpoints: Vec<Endpoint>,
    slots: Vec<Slot>,
    max_connections: usize,
    memory_limit: usize,
    scratch: Vec<u8>,
    admitted: u64,
    deaf_until: u64,
}

fn would_block(errno: Errno) -> bool {
    errno.0 == EAGAIN || errno.0 == EINTR
}

fn now_seconds() -> u64 {
    sys::time::realtime_nanos() / 1_000_000_000
}

fn now_mono() -> u64 {
    sys::time::monotonic_nanos()
}

fn open_port(fd: i32, ip: [u8; 4], port: u16) -> Result<u16, Errno> {
    sys::net::set(fd, Setting::ReuseAddress)?;
    sys::net::bind(fd, sys::net::Endpoint { ip, port })?;
    sys::net::listen(fd, 128)?;
    Ok(sys::net::getsockname(fd)?.port)
}

fn sum_and_largest(slots: &[Slot], size: impl Fn(&Slot) -> usize) -> (usize, Option<usize>) {
    let (mut sum, mut largest, mut found): (usize, usize, Option<usize>) = (0, 0, None);
    for (index, slot) in slots.iter().enumerate().filter(|(_, slot)| slot.socket != Socket::Failed) {
        let bytes = size(slot);
        sum = sum.saturating_add(bytes);
        if bytes > largest {
            (largest, found) = (bytes, Some(index));
        }
    }
    (sum, found)
}

impl Server {
    pub fn new(max_connections: usize, memory_limit: usize) -> Server {
        Server { endpoints: Vec::new(), slots: Vec::new(), max_connections, memory_limit, scratch: vec![0u8; READ_CHUNK_BYTES], admitted: 0, deaf_until: 0 }
    }

    pub fn listen(&mut self, ip: [u8; 4], port: u16, policy: Policy) -> Result<u16, Errno> {
        let fd = sys::net::socket(SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK)?;
        let bound = open_port(fd, ip, port);
        if bound.is_ok() {
            self.endpoints.push(Endpoint { fd, policy });
        } else {
            let _ = sys::file::close(fd);
        }
        bound
    }

    pub fn connection_count(&self) -> usize {
        self.slots.len()
    }

    fn fail(&mut self, index: usize) {
        if let Some(slot) = self.slots.get_mut(index) {
            slot.socket = Socket::Failed;
        }
    }

    fn make_room(&mut self, endpoint: usize) -> bool {
        let now = now_mono();
        let share = self.max_connections.checked_div(self.endpoints.len()).unwrap_or(1).max(1);
        let ours = |slot: &Slot| slot.endpoint == endpoint;
        let (held, _) = sum_and_largest(self.slots.as_slice(), |slot| ours(slot) as usize);
        if held < share {
            return true;
        }
        let (_, slowest) = sum_and_largest(self.slots.as_slice(), |slot| if ours(slot) && slot.gives_way(now) { slot.slowness(now) as usize } else { 0 });
        slowest.map(|index| self.fail(index)).is_some()
    }

    fn accept_ready(&mut self, endpoint: usize) {
        let Some(listener) = self.endpoints.get(endpoint).map(|listener| listener.fd) else { return };
        loop {
            let fd = match sys::net::accept4(listener, SOCK_CLOEXEC | SOCK_NONBLOCK) {
                Ok((fd, _)) => fd,
                Err(errno) if errno.0 == EINTR => continue,
                Err(errno) => {
                    if errno.0 != EAGAIN {
                        self.deaf_until = now_mono().saturating_add(ACCEPT_REST_NANOS);
                    }
                    return;
                }
            };
            if !self.make_room(endpoint) {
                let _ = sys::file::close(fd);
                continue;
            }
            let _ = sys::net::set(fd, Setting::NoDelay);
            self.admitted = self.admitted.wrapping_add(1);
            let connection = Connection::new(self.admitted);
            self.slots.push(Slot { fd, endpoint, connection, socket: Socket::Open, stage: Stage::Idle, progress: 0, is_pinged: false, since_nanos: now_mono(), moved: 0 });
        }
    }

    fn drop_largest_unfinished(&mut self, endpoint: usize, limits: crate::Limits) {
        let room = limits.max_head_bytes.saturating_add(limits.max_body_bytes).saturating_add(UNFINISHED_SPARE_BYTES);
        let (held, largest) = sum_and_largest(self.slots.as_slice(), |slot| if slot.endpoint == endpoint { slot.connection.buffered() } else { 0 });
        if let Some(index) = largest.filter(|_| held > room) {
            self.fail(index);
        }
    }

    fn read_ready<D: Desk>(&mut self, desk: &mut D, index: usize, now: u64) {
        for _ in 0..READS_PER_WAKE {
            let Some(slot) = self.slots.get_mut(index) else { return };
            let count = match sys::file::read(slot.fd, self.scratch.as_mut_slice()) {
                Ok(0) => {
                    slot.socket = Socket::ReadToTheEnd;
                    return;
                }
                Ok(count) => count,
                Err(errno) => {
                    if !would_block(errno) {
                        slot.socket = Socket::Failed;
                    }
                    return;
                }
            };
            slot.moved = slot.moved.saturating_add(count as u64);
            let endpoint = slot.endpoint;
            let (Some(Endpoint { policy, .. }), Some(data)) = (self.endpoints.get(endpoint), self.scratch.get(..count)) else { return };
            slot.connection.receive(desk, policy, now, data);
            let (limits, reads_on) = (policy.limits, count == self.scratch.len() && slot.connection.reads());
            self.drop_largest_unfinished(endpoint, limits);
            if !reads_on || self.slots.get(index).is_none_or(|slot| slot.socket == Socket::Failed) {
                return;
            }
        }
    }

    fn evict<D: Desk>(&mut self, desk: &D) {
        let now = now_mono();
        for slot in self.slots.iter_mut() {
            let patience = self.endpoints.get(slot.endpoint).map_or(0, |endpoint| endpoint.policy.patience_millis).saturating_mul(1_000_000);
            if slot.is_overdue(now, patience) {
                slot.socket = Socket::Failed;
            } else if slot.wants_ping(now, patience) && desk.has_subscriptions(slot.connection.client()) {
                slot.connection.ping();
                slot.write_ready();
                (slot.is_pinged, slot.progress) = (true, slot.connection.progress());
            }
        }
        loop {
            let (held, largest) = sum_and_largest(self.slots.as_slice(), |slot| slot.connection.held_bytes());
            match largest {
                Some(index) if held > self.memory_limit => self.fail(index),
                _ => return,
            }
        }
    }

    fn reap<D: Desk>(&mut self, desk: &mut D) {
        self.slots.retain(|slot| {
            let is_over = match slot.socket {
                Socket::Open => slot.connection.finished(),
                Socket::ReadToTheEnd => matches!(slot.connection.stage(), Stage::Idle | Stage::Receiving),
                Socket::Failed => true,
            };
            if is_over {
                let _ = sys::file::close(slot.fd);
                desk.closed(slot.connection.client());
            }
            !is_over
        });
    }

    fn live<'a>(slots: &'a mut [Slot], endpoints: &'a [Endpoint], client: u64) -> Option<(&'a mut Slot, &'a Policy)> {
        let slot = slots.iter_mut().find(|slot| slot.connection.client() == client && slot.socket != Socket::Failed)?;
        let policy = &endpoints.get(slot.endpoint)?.policy;
        Some((slot, policy))
    }

    fn settle<D: Desk>(&mut self, desk: &mut D) -> bool {
        let now = now_seconds();
        while let Some((client, body)) = desk.settle() {
            if let Some((slot, policy)) = Server::live(&mut self.slots, &self.endpoints, client) {
                slot.connection.fulfil(desk, policy, now, body);
                slot.flush(desk, policy, now);
            }
        }
        let started = now_mono();
        for _ in 0..MAX_PUSHES_PER_TURN {
            if now_mono().saturating_sub(started) >= PUSH_BUDGET_NANOS {
                break;
            }
            let Some((client, push)) = desk.push() else { return false };
            let Some((slot, policy)) = Server::live(&mut self.slots, &self.endpoints, client) else { continue };
            slot.flush(desk, policy, now);
            let is_sent = match push {
                Push::Text(body) => slot.connection.push(policy, body),
                Push::Drop => false,
            };
            if is_sent {
                slot.flush(desk, policy, now);
            } else if slot.socket != Socket::Failed {
                slot.socket = Socket::Failed;
                desk.slow_reader_dropped(client);
            }
        }
        true
    }

    fn sweep<D: Desk>(&mut self, desk: &mut D, listeners: &[[u8; 8]], sockets: &[[u8; 8]]) {
        let now = now_seconds();
        for (index, entry) in sockets.iter().enumerate() {
            let events = returned_events(entry);
            if events & POLLIN != 0 {
                self.read_ready(desk, index, now);
            }
            let Some(slot) = self.slots.get_mut(index) else { return };
            if events & (POLLERR | POLLNVAL) != 0 {
                slot.socket = Socket::Failed;
            } else if events & POLLHUP != 0 && events & POLLIN == 0 {
                slot.socket = Socket::ReadToTheEnd;
            }
            if let Some(endpoint) = self.endpoints.get(slot.endpoint).filter(|_| slot.socket != Socket::Failed) {
                slot.flush(desk, &endpoint.policy, now);
            }
        }
        for (index, entry) in listeners.iter().enumerate() {
            if returned_events(entry) & POLLIN != 0 {
                self.accept_ready(index);
            }
        }
    }

    pub fn poll<D: Desk>(&mut self, desk: &mut D, timeout_millis: i32) -> Result<usize, Errno> {
        let hears = if now_mono() < self.deaf_until { 0 } else { POLLIN };
        let mut entries: Vec<[u8; 8]> = self.endpoints.iter().map(|endpoint| poll_entry(endpoint.fd, hears)).collect();
        for slot in self.slots.iter() {
            let reads = if slot.socket == Socket::Open && slot.connection.reads() { POLLIN } else { 0 };
            let writes = if slot.connection.pending().is_empty() { 0 } else { POLLOUT };
            entries.push(poll_entry(slot.fd, reads | writes));
        }
        let sockets = entries.len();
        entries.extend(desk.bell().map(|fd| poll_entry(fd, POLLIN)));
        let wait = if desk.work() { 0 } else { timeout_millis };
        let ready = match sys::net::poll(entries.as_mut_slice(), wait) {
            Ok(ready) => ready,
            Err(errno) if errno.0 == EINTR => return Ok(0),
            Err(errno) => return Err(errno),
        };
        if let Some((listeners, sockets)) = entries.get(..sockets).and_then(|polled| polled.split_at_checked(self.endpoints.len())).filter(|_| ready > 0) {
            self.sweep(desk, listeners, sockets);
        }
        while desk.work() {
            if self.settle(desk) {
                break;
            }
        }
        self.evict(desk);
        self.reap(desk);
        Ok(ready)
    }

    pub fn shutdown(&mut self) {
        for fd in self.slots.drain(..).map(|slot| slot.fd).chain(self.endpoints.drain(..).map(|endpoint| endpoint.fd)) {
            let _ = sys::file::close(fd);
        }
    }
}
