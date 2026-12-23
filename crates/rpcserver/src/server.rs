use crate::os;
use rpc::Connection;
use rpc::Desk;
use rpc::Direct;
use rpc::Handler;
use rpc::Policy;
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

    pub fn set_patience(&mut self, endpoint: usize, millis: u64) {
        self.endpoints[endpoint].patience_nanos = millis.saturating_mul(1_000_000);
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
        self.endpoints.push(Endpoint { fd, port: bound_port, policy, patience_nanos: 0 });
        Ok(self.endpoints.len() - 1)
    }

    pub fn port(&self, endpoint: usize) -> Option<u16> {
        if endpoint >= self.endpoints.len() {
            return None;
        }
        Some(self.endpoints[endpoint].port)
    }

    pub fn connection_count(&self) -> usize {
        self.slots.len()
    }

    fn share(&self) -> usize {
        let share = self.max_connections / self.endpoints.len();
        if share == 0 { 1 } else { share }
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
                self.slots[index].failed = true;
                true
            }
            None => false,
        }
    }

    fn accept_ready(&mut self, endpoint: usize) {
        loop {
            let mut peer = [0u8; SOCKADDR_IN_SIZE];
            let fd = match sys::net::accept4(self.endpoints[endpoint].fd, &mut peer, SOCK_CLOEXEC | SOCK_NONBLOCK) {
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
            self.admitted += 1;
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
        let limits = self.endpoints[endpoint].policy.limits;
        let room = limits.max_head_bytes + limits.max_body_bytes + UNFINISHED_SPARE_BYTES;
        let mut held: usize = 0;
        let mut largest: usize = 0;
        let mut found: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.slots.len() {
            let slot = &self.slots[index];
            if slot.endpoint == endpoint && !slot.failed {
                let size = slot.connection.buffered();
                held += size;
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
                    self.slots[index].failed = true;
                }
            }
            None => {}
        }
    }

    fn read_ready<D: Desk>(&mut self, desk: &mut D, index: usize, now: u64) {
        let mut rounds: usize = 0;
        while rounds < READS_PER_WAKE {
            let count = match sys::file::read(self.slots[index].fd, self.scratch.as_mut_slice()) {
                Ok(count) => count,
                Err(errno) => {
                    if !would_block(errno) {
                        self.slots[index].failed = true;
                    }
                    return;
                }
            };
            if count == 0 {
                self.slots[index].peer_closed = true;
                return;
            }
            self.slots[index].moved += count as u64;
            let policy = self.endpoints[self.slots[index].endpoint].policy;
            self.slots[index].connection.receive_for(desk, &policy, now, &self.scratch[0..count]);
            self.drop_largest_unfinished(self.slots[index].endpoint);
            if self.slots[index].failed {
                return;
            }
            if count < self.scratch.len() || !self.slots[index].connection.reads() {
                return;
            }
            rounds += 1;
        }
    }

    fn write_ready(&mut self, index: usize) {
        loop {
            let pending = self.slots[index].connection.pending().len();
            if pending == 0 {
                return;
            }
            match os::send(self.slots[index].fd, self.slots[index].connection.pending()) {
                Ok(count) => {
                    self.slots[index].moved += count as u64;
                    self.slots[index].connection.advance(count);
                }
                Err(errno) => {
                    if !would_block(errno) {
                        self.slots[index].failed = true;
                    }
                    return;
                }
            }
        }
    }

    fn flush<D: Desk>(&mut self, desk: &mut D, index: usize, now: u64) {
        let policy = self.endpoints[self.slots[index].endpoint].policy;
        loop {
            if self.slots[index].failed {
                return;
            }
            self.write_ready(index);
            if !self.slots[index].connection.resume(desk, &policy, now) {
                return;
            }
        }
    }

    fn evict<D: Desk>(&mut self, desk: &D) {
        let now = now_mono();
        let mut held: usize = 0;
        let mut index: usize = 0;
        while index < self.slots.len() {
            let patience = self.endpoints[self.slots[index].endpoint].patience_nanos;
            if self.slots[index].overdue(now, patience) {
                self.slots[index].failed = true;
            } else if patience > 0
                && !self.slots[index].failed
                && self.slots[index].connection.is_websocket()
                && !self.slots[index].ping_sent
                && self.slots[index].stage == Stage::Idle
                && self.slots[index].slowness(now) >= patience / 2
                && desk.has_subscriptions(self.slots[index].connection.client())
            {
                self.slots[index].connection.ping_ws();
                self.slots[index].ping_sent = true;
                self.write_ready(index);
            }
            if !self.slots[index].failed {
                held += self.slots[index].connection.held_bytes();
            }
            index += 1;
        }
        while self.memory_limit > 0 && held > self.memory_limit {
            let mut largest: usize = 0;
            let mut found: Option<usize> = None;
            index = 0;
            while index < self.slots.len() {
                let bytes = self.slots[index].connection.held_bytes();
                if !self.slots[index].failed && bytes > largest {
                    largest = bytes;
                    found = Some(index);
                }
                index += 1;
            }
            match found {
                Some(index) => self.slots[index].failed = true,
                None => return,
            }
            held -= largest;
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

    pub fn poll_once<H: Handler>(&mut self, handler: &mut H, timeout_millis: i32) -> Result<usize, Errno> {
        self.poll_desk(&mut Direct { handler }, timeout_millis)
    }

    fn settle<D: Desk>(&mut self, desk: &mut D) -> bool {
        let now = now_seconds();
        loop {
            let (client, body) = match desk.settle() {
                Some(settled) => settled,
                None => break,
            };
            let mut index: usize = 0;
            while index < self.slots.len() && self.slots[index].connection.client() != client {
                index += 1;
            }
            if index == self.slots.len() || self.slots[index].failed {
                continue;
            }
            let policy = self.endpoints[self.slots[index].endpoint].policy;
            self.slots[index].connection.fulfil(desk, &policy, now, body);
            self.flush(desk, index, now);
        }
        loop {
            let client = match desk.drop_slow_client() {
                Some(client) => client,
                None => break,
            };
            let mut index: usize = 0;
            while index < self.slots.len() && self.slots[index].connection.client() != client {
                index += 1;
            }
            if index < self.slots.len() && !self.slots[index].failed {
                self.slots[index].failed = true;
                desk.slow_reader_dropped(client);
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
            let mut index: usize = 0;
            while index < self.slots.len() && self.slots[index].connection.client() != client {
                index += 1;
            }
            if index == self.slots.len() || self.slots[index].failed {
                continue;
            }
            if self.slots[index].connection.pending().len() > 0 {
                self.write_ready(index);
                if self.slots[index].failed {
                    continue;
                }
            }
            let policy = self.endpoints[self.slots[index].endpoint].policy;
            if !self.slots[index].connection.push_ws(&policy, body) {
                self.slots[index].failed = true;
                desk.slow_reader_dropped(client);
            } else {
                self.write_ready(index);
            }
        }
        true
    }

    fn sweep<D: Desk>(&mut self, desk: &mut D, entries: &[u64], endpoint_count: usize, slot_count: usize) {
        let now = now_seconds();
        let mut index: usize = 0;
        while index < slot_count {
            let events = os::returned_events(entries[endpoint_count + index]);
            if (events & os::POLLIN) != 0 {
                self.read_ready(desk, index, now);
            }
            if (events & (os::POLLERR | os::POLLNVAL)) != 0 {
                self.slots[index].failed = true;
            }
            if (events & os::POLLHUP) != 0 && (events & os::POLLIN) == 0 {
                self.slots[index].peer_closed = true;
            }
            self.flush(desk, index, now);
            index += 1;
        }
        index = 0;
        while index < endpoint_count {
            if (os::returned_events(entries[index]) & os::POLLIN) != 0 {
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
        while index < endpoint_count {
            entries.push(os::poll_entry(self.endpoints[index].fd, if deaf { 0 } else { os::POLLIN }));
            index += 1;
        }
        index = 0;
        while index < slot_count {
            let reads = !self.slots[index].peer_closed && self.slots[index].connection.reads();
            let mut events = if reads { os::POLLIN } else { 0 };
            if self.slots[index].connection.pending().len() > 0 {
                events = events | os::POLLOUT;
            }
            entries.push(os::poll_entry(self.slots[index].fd, events));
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

    pub fn serve<H: Handler>(&mut self, handler: &mut H, rounds: Option<usize>) -> Result<(), Errno> {
        let mut done: usize = 0;
        loop {
            match rounds {
                Some(limit) => {
                    if done >= limit {
                        return Ok(());
                    }
                }
                None => {}
            }
            self.poll_once(handler, 1000)?;
            done += 1;
        }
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
