use crate::os;
use rpcconnection::Connection;
use rpcconnection::Desk;
use rpcconnection::Policy;
use sys::numbers::AF_INET;
use sys::numbers::EAGAIN;
use sys::numbers::EINTR;
use sys::numbers::IPPROTO_TCP;
use sys::numbers::SOCKADDR_IN_SIZE;
use sys::numbers::SOCK_CLOEXEC;
use sys::numbers::SOCK_NONBLOCK;
use sys::numbers::SOCK_STREAM;
use sys::numbers::SOL_SOCKET;
use sys::numbers::SO_REUSEADDR;
use sys::numbers::TCP_NODELAY;
use sys::Errno;

pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

const READ_CHUNK_BYTES: usize = 64 * 1024;
const READS_PER_WAKE: usize = 16;
const SLOWEST_BYTES_PER_SECOND: u64 = 64 * 1024;
const SETTLED_NANOS: u64 = 200_000_000;
const UNREAD_ANSWER_NANOS: u64 = 30_000_000_000;
const UNFINISHED_SPARE_BYTES: usize = 16 * 1024 * 1024;
const ACCEPT_REST_NANOS: u64 = 100_000_000;
const MAX_PUSHES_PER_TURN: usize = 64;
const PUSH_BUDGET_NANOS: u64 = 2_000_000;

struct Endpoint {
    fd: i32,
    port: u16,
    policy: Policy,
    patience_nanos: u64,
}

struct Slot {
    fd: i32,
    endpoint: usize,
    connection: Connection,
    peer_closed: bool,
    failed: bool,
    stage: Stage,
    served: u64,
    drained: u64,
    client_frames: u64,
    ping_sent: bool,
    since_nanos: u64,
    moved: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Idle,
    Receiving,
    Working,
    Sending,
}

impl Slot {
    fn stage_now(&self) -> Stage {
        if self.connection.pending().len() > 0 {
            Stage::Sending
        } else if self.connection.awaiting() {
            Stage::Working
        } else if self.connection.buffered() > 0 {
            Stage::Receiving
        } else {
            Stage::Idle
        }
    }

    fn slowness(&self, now: u64) -> u64 {
        let earned = self.moved.saturating_mul(1_000_000_000 / SLOWEST_BYTES_PER_SECOND);
        now.saturating_sub(self.since_nanos).saturating_sub(earned)
    }

    fn gives_way(&self, now: u64) -> bool {
        let stage = self.stage_now();
        let grace = if stage == Stage::Sending { UNREAD_ANSWER_NANOS } else { SETTLED_NANOS };
        stage == self.stage && stage != Stage::Working && self.slowness(now) >= grace
    }

    fn overdue(&mut self, now: u64, allowance: u64) -> bool {
        let stage = self.stage_now();
        if !self.connection.is_websocket() {
            if stage != self.stage || self.connection.served() != self.served {
                self.stage = stage;
                self.served = self.connection.served();
                self.since_nanos = now;
                self.moved = 0;
                return false;
            }
            return allowance > 0 && stage != Stage::Working && self.slowness(now) >= allowance;
        }
        let frames = self.connection.client_frames();
        let drained = self.connection.drained();
        let served = self.connection.served();
        if frames != self.client_frames {
            self.client_frames = frames;
            self.served = served;
            self.drained = drained;
            self.stage = stage;
            self.since_nanos = now;
            self.moved = 0;
            self.ping_sent = false;
            return false;
        }
        if self.ping_sent {
            return allowance > 0 && stage != Stage::Working && self.slowness(now) >= allowance;
        }
        let progressed = if stage == Stage::Sending {
            stage != self.stage || drained != self.drained
        } else {
            stage != self.stage || drained != self.drained || served != self.served
        };
        if progressed {
            self.stage = stage;
            self.served = served;
            self.drained = drained;
            self.since_nanos = now;
            self.moved = 0;
            return false;
        }
        allowance > 0 && stage != Stage::Working && self.slowness(now) >= allowance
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

impl Server {
    pub fn new(max_connections: usize) -> Server {
        let mut scratch: Vec<u8> = Vec::with_capacity(READ_CHUNK_BYTES);
        let mut index: usize = 0;
        while index < READ_CHUNK_BYTES {
            scratch.push(0);
            index += 1;
        }
        Server {
            endpoints: Vec::new(),
            slots: Vec::new(),
            max_connections,
            memory_limit: 0,
            scratch,
            admitted: 0,
            deaf_until: 0,
        }
    }

    pub fn set_patience(&mut self, endpoint: usize, millis: u64) -> bool {
        match self.endpoints.get_mut(endpoint) {
            Some(endpoint) => {
                endpoint.patience_nanos = millis.saturating_mul(1_000_000);
                true
            }
            None => false,
        }
    }

    pub fn set_memory_limit(&mut self, bytes: usize) {
        self.memory_limit = bytes;
    }

    pub fn listen(&mut self, ip: [u8; 4], port: u16, policy: Policy) -> Result<usize, Errno> {
        let fd = sys::net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)?;
        let mut bound = [0u8; SOCKADDR_IN_SIZE];
        let mut outcome = sys::net::setsockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1);
        if outcome.is_ok() {
            outcome = sys::net::bind(fd, &sys::net::sockaddr_in(ip, port));
        }
        if outcome.is_ok() {
            outcome = sys::net::listen(fd, 128);
        }
        if outcome.is_ok() {
            outcome = match sys::net::getsockname(fd, &mut bound) {
                Ok(_) => Ok(()),
                Err(errno) => Err(errno),
            };
        }
        match outcome {
            Ok(()) => {}
            Err(errno) => {
                let _ = sys::file::close(fd);
                return Err(errno);
            }
        }
        let bound_port = match sys::net::sockaddr_port(&bound) {
            Some(bound_port) => bound_port,
            None => port,
        };
        let index = self.endpoints.len();
        self.endpoints.push(Endpoint { fd, port: bound_port, policy, patience_nanos: 0 });
        Ok(index)
    }

    pub fn port(&self, endpoint: usize) -> Option<u16> {
        match self.endpoints.get(endpoint) {
            Some(endpoint) => Some(endpoint.port),
            None => None,
        }
    }

    pub fn connection_count(&self) -> usize {
        self.slots.len()
    }

    fn share(&self) -> usize {
        match self.max_connections.checked_div(self.endpoints.len()) {
            Some(share) => {
                if share == 0 { 1 } else { share }
            }
            None => 1,
        }
    }

    fn make_room(&mut self, endpoint: usize) -> bool {
        let now = now_mono();
        let mut held: usize = 0;
        let mut slowest: u64 = 0;
        let mut found: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.slots.len() {
            let slot = &self.slots[index];
            if slot.endpoint == endpoint && !slot.failed {
                held += 1;
                if slot.gives_way(now) && slot.slowness(now) > slowest {
                    slowest = slot.slowness(now);
                    found = Some(index);
                }
            }
            index += 1;
        }
        if held < self.share() {
            return true;
        }
        match found {
            Some(index) => {
                match self.slots.get_mut(index) {
                    Some(slot) => slot.failed = true,
                    None => {}
                }
                true
            }
            None => false,
        }
    }

    fn accept_ready(&mut self, endpoint: usize) {
        let listener = match self.endpoints.get(endpoint) {
            Some(listener) => listener.fd,
            None => return,
        };
        loop {
            let mut peer = [0u8; SOCKADDR_IN_SIZE];
            let fd = match sys::net::accept4(listener, &mut peer, SOCK_CLOEXEC | SOCK_NONBLOCK) {
                Ok((fd, _)) => fd,
                Err(errno) => {
                    if errno.0 == EINTR {
                        continue;
                    }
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
            let _ = sys::net::setsockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1);
            self.admitted = self.admitted.wrapping_add(1);
            self.slots.push(Slot {
                fd,
                endpoint,
                connection: Connection::numbered(self.admitted),
                peer_closed: false,
                failed: false,
                stage: Stage::Idle,
                served: 0,
                drained: 0,
                client_frames: 0,
                ping_sent: false,
                since_nanos: now_mono(),
                moved: 0,
            });
        }
    }

    fn drop_largest_unfinished(&mut self, endpoint: usize) {
        let limits = match self.endpoints.get(endpoint) {
            Some(endpoint) => endpoint.policy.limits,
            None => return,
        };
        let room = limits.max_head_bytes.saturating_add(limits.max_body_bytes).saturating_add(UNFINISHED_SPARE_BYTES);
        let mut held: usize = 0;
        let mut largest: usize = 0;
        let mut found: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.slots.len() {
            let slot = &self.slots[index];
            if slot.endpoint == endpoint && !slot.failed {
                let size = slot.connection.buffered();
                held = held.wrapping_add(size);
                if size > largest {
                    largest = size;
                    found = Some(index);
                }
            }
            index += 1;
        }
        match found {
            Some(index) => {
                if held > room {
                    match self.slots.get_mut(index) {
                        Some(slot) => slot.failed = true,
                        None => {}
                    }
                }
            }
            None => {}
        }
    }

    fn read_ready<D: Desk>(&mut self, desk: &mut D, index: usize, now: u64) {
        let mut rounds: usize = 0;
        while rounds < READS_PER_WAKE {
            let slot = match self.slots.get_mut(index) {
                Some(slot) => slot,
                None => return,
            };
            let count = match sys::file::read(slot.fd, self.scratch.as_mut_slice()) {
                Ok(count) => count,
                Err(errno) => {
                    if !would_block(errno) {
                        slot.failed = true;
                    }
                    return;
                }
            };
            if count == 0 {
                slot.peer_closed = true;
                return;
            }
            slot.moved = slot.moved.wrapping_add(count as u64);
            let endpoint = slot.endpoint;
            let policy = match self.endpoints.get(endpoint) {
                Some(endpoint) => &endpoint.policy,
                None => return,
            };
            let data = match self.scratch.get(0..count) {
                Some(data) => data,
                None => return,
            };
            slot.connection.receive_for(desk, policy, now, data);
            self.drop_largest_unfinished(endpoint);
            let slot = match self.slots.get(index) {
                Some(slot) => slot,
                None => return,
            };
            if slot.failed {
                return;
            }
            if count < self.scratch.len() || !slot.connection.reads() {
                return;
            }
            rounds += 1;
        }
    }

    fn write_ready(slot: &mut Slot) {
        loop {
            let pending = slot.connection.pending().len();
            if pending == 0 {
                return;
            }
            match os::send(slot.fd, slot.connection.pending()) {
                Ok(count) => {
                    slot.moved = slot.moved.wrapping_add(count as u64);
                    slot.connection.advance(count);
                }
                Err(errno) => {
                    if !would_block(errno) {
                        slot.failed = true;
                    }
                    return;
                }
            }
        }
    }

    fn flush<D: Desk>(&mut self, desk: &mut D, index: usize, now: u64) {
        let slot = match self.slots.get_mut(index) {
            Some(slot) => slot,
            None => return,
        };
        let policy = match self.endpoints.get(slot.endpoint) {
            Some(endpoint) => &endpoint.policy,
            None => return,
        };
        loop {
            if slot.failed {
                return;
            }
            Server::write_ready(slot);
            if !slot.connection.resume(desk, policy, now) {
                return;
            }
        }
    }

    fn evict<D: Desk>(&mut self, desk: &D) {
        let now = now_mono();
        let mut held: usize = 0;
        let mut index: usize = 0;
        while index < self.slots.len() {
            let slot = match self.slots.get_mut(index) {
                Some(slot) => slot,
                None => break,
            };
            let patience = match self.endpoints.get(slot.endpoint) {
                Some(endpoint) => endpoint.patience_nanos,
                None => 0,
            };
            if slot.overdue(now, patience) {
                slot.failed = true;
            } else if patience > 0
                && !slot.failed
                && slot.connection.is_websocket()
                && !slot.ping_sent
                && slot.stage == Stage::Idle
                && slot.slowness(now) >= patience / 2
                && desk.has_subscriptions(slot.connection.client())
            {
                slot.connection.ping_ws();
                slot.ping_sent = true;
                Server::write_ready(slot);
            }
            if !slot.failed {
                held = held.wrapping_add(slot.connection.held_bytes());
            }
            index += 1;
        }
        while self.memory_limit > 0 && held > self.memory_limit {
            let mut largest: usize = 0;
            let mut found: Option<usize> = None;
            index = 0;
            while index < self.slots.len() {
                let slot = &self.slots[index];
                let bytes = slot.connection.held_bytes();
                if !slot.failed && bytes > largest {
                    largest = bytes;
                    found = Some(index);
                }
                index += 1;
            }
            match found {
                Some(index) => match self.slots.get_mut(index) {
                    Some(slot) => slot.failed = true,
                    None => return,
                },
                None => return,
            }
            held = held.saturating_sub(largest);
        }
    }

    fn reap<D: Desk>(&mut self, desk: &mut D) {
        let mut kept: Vec<Slot> = Vec::with_capacity(self.slots.len());
        loop {
            match self.slots.pop() {
                Some(slot) => {
                    let idle = slot.connection.pending().len() == 0 && !slot.connection.awaiting();
                    if slot.failed || slot.connection.finished() || (slot.peer_closed && idle) {
                        let client = slot.connection.client();
                        let _ = sys::file::close(slot.fd);
                        desk.closed(client);
                    } else {
                        kept.push(slot);
                    }
                }
                None => break,
            }
        }
        loop {
            match kept.pop() {
                Some(slot) => self.slots.push(slot),
                None => break,
            }
        }
    }

    fn find(&self, client: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.slots.len() {
            if self.slots[index].connection.client() == client {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn settle<D: Desk>(&mut self, desk: &mut D) -> bool {
        let now = now_seconds();
        loop {
            let (client, body) = match desk.settle() {
                Some(settled) => settled,
                None => break,
            };
            let index = match self.find(client) {
                Some(index) => index,
                None => continue,
            };
            let slot = match self.slots.get_mut(index) {
                Some(slot) => slot,
                None => continue,
            };
            if slot.failed {
                continue;
            }
            let policy = match self.endpoints.get(slot.endpoint) {
                Some(endpoint) => &endpoint.policy,
                None => continue,
            };
            slot.connection.fulfil(desk, policy, now, body);
            self.flush(desk, index, now);
        }
        loop {
            let client = match desk.drop_slow_client() {
                Some(client) => client,
                None => break,
            };
            let slot = match self.find(client) {
                Some(index) => self.slots.get_mut(index),
                None => None,
            };
            match slot {
                Some(slot) => {
                    if !slot.failed {
                        slot.failed = true;
                        desk.slow_reader_dropped(client);
                    }
                }
                None => {}
            }
        }
        let started = now_mono();
        let mut pushed: usize = 0;
        while pushed < MAX_PUSHES_PER_TURN && now_mono().saturating_sub(started) < PUSH_BUDGET_NANOS {
            let (client, body) = match desk.push() {
                Some(pushed) => pushed,
                None => return false,
            };
            pushed += 1;
            let index = match self.find(client) {
                Some(index) => index,
                None => continue,
            };
            let slot = match self.slots.get_mut(index) {
                Some(slot) => slot,
                None => continue,
            };
            if slot.failed {
                continue;
            }
            if slot.connection.pending().len() > 0 {
                Server::write_ready(slot);
                if slot.failed {
                    continue;
                }
            }
            let policy = match self.endpoints.get(slot.endpoint) {
                Some(endpoint) => &endpoint.policy,
                None => continue,
            };
            if !slot.connection.push_ws(policy, body) {
                slot.failed = true;
                desk.slow_reader_dropped(client);
            } else {
                Server::write_ready(slot);
            }
        }
        true
    }

    fn sweep<D: Desk>(&mut self, desk: &mut D, entries: &[u64], endpoint_count: usize, slot_count: usize) {
        let now = now_seconds();
        let mut index: usize = 0;
        while index < slot_count {
            let events = match entries.get(endpoint_count.wrapping_add(index)) {
                Some(entry) => os::returned_events(*entry),
                None => 0,
            };
            if (events & os::POLLIN) != 0 {
                self.read_ready(desk, index, now);
            }
            match self.slots.get_mut(index) {
                Some(slot) => {
                    if (events & (os::POLLERR | os::POLLNVAL)) != 0 {
                        slot.failed = true;
                    }
                    if (events & os::POLLHUP) != 0 && (events & os::POLLIN) == 0 {
                        slot.peer_closed = true;
                    }
                }
                None => {}
            }
            self.flush(desk, index, now);
            index += 1;
        }
        index = 0;
        while index < endpoint_count {
            let events = match entries.get(index) {
                Some(entry) => os::returned_events(*entry),
                None => 0,
            };
            if (events & os::POLLIN) != 0 {
                self.accept_ready(index);
            }
            index += 1;
        }
    }

    pub fn poll_desk<D: Desk>(&mut self, desk: &mut D, timeout_millis: i32) -> Result<usize, Errno> {
        let endpoint_count = self.endpoints.len();
        let slot_count = self.slots.len();
        let mut entries: Vec<u64> = Vec::with_capacity(endpoint_count + slot_count + 1);
        let deaf = now_mono() < self.deaf_until;
        let mut index: usize = 0;
        while index < self.endpoints.len() {
            entries.push(os::poll_entry(self.endpoints[index].fd, if deaf { 0 } else { os::POLLIN }));
            index += 1;
        }
        index = 0;
        while index < self.slots.len() {
            let slot = &self.slots[index];
            let reads = !slot.peer_closed && slot.connection.reads();
            let mut events = if reads { os::POLLIN } else { 0 };
            if slot.connection.pending().len() > 0 {
                events = events | os::POLLOUT;
            }
            entries.push(os::poll_entry(slot.fd, events));
            index += 1;
        }
        match desk.bell() {
            Some(fd) => entries.push(os::poll_entry(fd, os::POLLIN)),
            None => {}
        }
        let pending_work = desk.work();
        let wait = if pending_work { 0 } else { timeout_millis };
        let ready = match os::poll(entries.as_mut_slice(), wait) {
            Ok(ready) => ready,
            Err(errno) => {
                if errno.0 == EINTR {
                    return Ok(0);
                }
                return Err(errno);
            }
        };
        if ready > 0 {
            self.sweep(desk, entries.as_slice(), endpoint_count, slot_count);
        }
        let mut worked = false;
        while desk.work() {
            worked = true;
            if self.settle(desk) {
                break;
            }
        }
        self.evict(desk);
        self.reap(desk);
        if ready == 0 && !worked {
            return Ok(0);
        }
        Ok(ready)
    }

    pub fn shutdown(&mut self) {
        loop {
            match self.slots.pop() {
                Some(slot) => {
                    let _ = sys::file::close(slot.fd);
                }
                None => break,
            }
        }
        loop {
            match self.endpoints.pop() {
                Some(endpoint) => {
                    let _ = sys::file::close(endpoint.fd);
                }
                None => break,
            }
        }
    }
}
