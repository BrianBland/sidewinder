use crate::node::Event;
use crate::node::Node;
use crate::swarm::Action;
use crate::swarm::Machine;
use crate::swarm::Now;
use discv5::Endpoint;
use discv5::Ip;
use sys::net;
use sys::numbers::*;
use sys::Errno;

const READ_BYTES: usize = 65536;
const READS_PER_STEP: usize = 16;
const DATAGRAMS_PER_STEP: usize = 256;
const ACCEPTS_PER_STEP: usize = 16;
const NO_FD: i32 = -1;

struct Socket {
    conn: u64,
    fd: i32,
    connecting: bool,
    dead: bool,
    out: Vec<u8>,
    sent: usize,
}

pub struct Wires<M: Machine> {
    node: M,
    udp: i32,
    listener: i32,
    sockets: Vec<Socket>,
    scratch: Vec<u8>,
    waker: i32,
}

pub type Reactor = Wires<Node>;

fn would_block(errno: Errno) -> bool {
    errno.0 == EAGAIN || errno.0 == EINTR
}

fn address_ip(address: &[u8]) -> [u8; 4] {
    [
        address[SOCKADDR_IN_ADDRESS],
        address[SOCKADDR_IN_ADDRESS + 1],
        address[SOCKADDR_IN_ADDRESS + 2],
        address[SOCKADDR_IN_ADDRESS + 3],
    ]
}

pub fn clock() -> Now {
    Now { mono_ms: sys::time::monotonic_nanos() / 1_000_000, wall_ms: sys::time::realtime_nanos() / 1_000_000 }
}

impl Wires<Node> {
    pub fn take_events(&mut self) -> Vec<Event> {
        self.node.take_events()
    }
}

impl<M: Machine> Wires<M> {
    pub fn new(node: M, udp_bind: ([u8; 4], u16), tcp_listen: Option<([u8; 4], u16)>) -> Result<Wires<M>, Errno> {
        let udp = net::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
        match net::bind(udp, &net::sockaddr_in(udp_bind.0, udp_bind.1)) {
            Ok(()) => {}
            Err(errno) => {
                let _ = sys::file::close(udp);
                return Err(errno);
            }
        }
        let mut reactor = Wires { node: node, udp: udp, listener: NO_FD, sockets: Vec::new(), scratch: Vec::new(), waker: NO_FD };
        let mut filled: usize = 0;
        while filled < READ_BYTES {
            reactor.scratch.push(0);
            filled += 1;
        }
        match tcp_listen {
            Some((ip, port)) => {
                let listener = match net::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) {
                    Ok(listener) => listener,
                    Err(errno) => {
                        let _ = sys::file::close(udp);
                        return Err(errno);
                    }
                };
                reactor.listener = listener;
                let _ = net::setsockopt_i32(listener, SOL_SOCKET, SO_REUSEADDR, 1);
                let bound = match net::bind(listener, &net::sockaddr_in(ip, port)) {
                    Ok(()) => net::listen(listener, 64),
                    Err(errno) => Err(errno),
                };
                match bound {
                    Ok(()) => {}
                    Err(errno) => {
                        reactor.shutdown();
                        return Err(errno);
                    }
                }
            }
            None => {}
        }
        Ok(reactor)
    }

    pub fn node(&self) -> &M {
        &self.node
    }

    pub fn node_mut(&mut self) -> &mut M {
        &mut self.node
    }

    pub fn set_waker(&mut self, fd: i32) {
        self.waker = fd;
    }

    pub fn socket_count(&self) -> usize {
        self.sockets.len()
    }

    fn bound_port(fd: i32) -> Option<u16> {
        if fd == NO_FD {
            return None;
        }
        let mut address = [0u8; SOCKADDR_IN_SIZE];
        match net::getsockname(fd, &mut address) {
            Ok(_) => net::sockaddr_port(&address),
            Err(_) => None,
        }
    }

    pub fn udp_port(&self) -> Option<u16> {
        Wires::<M>::bound_port(self.udp)
    }

    pub fn tcp_port(&self) -> Option<u16> {
        Wires::<M>::bound_port(self.listener)
    }

    pub fn advertise(&mut self, ip: [u8; 4]) -> bool {
        match (self.udp_port(), self.tcp_port()) {
            (Some(udp), Some(tcp)) => self.node.swarm().set_advertised(ip, udp, tcp),
            _ => false,
        }
    }

    pub fn shutdown(&mut self) {
        let mut index: usize = 0;
        while index < self.sockets.len() {
            let _ = sys::file::close(self.sockets[index].fd);
            index += 1;
        }
        self.sockets.clear();
        if self.udp != NO_FD {
            let _ = sys::file::close(self.udp);
            self.udp = NO_FD;
        }
        if self.listener != NO_FD {
            let _ = sys::file::close(self.listener);
            self.listener = NO_FD;
        }
    }

    pub fn run_once(&mut self, timeout_ms: i32) {
        self.advance(clock(), timeout_ms, true);
    }

    pub fn step(&mut self, now: Now, timeout_ms: i32) {
        self.advance(now, timeout_ms, false);
    }

    fn advance(&mut self, started: Now, timeout_ms: i32, live: bool) {
        let mut now = started;
        self.node.step(now);
        self.pump(now);
        let mut entries: Vec<[u8; net::POLLFD_SIZE]> = Vec::with_capacity(self.sockets.len() + 2);
        entries.push(net::pollfd(self.udp, POLLIN));
        let has_listener = self.listener != NO_FD;
        if has_listener {
            entries.push(net::pollfd(self.listener, POLLIN));
        }
        let has_waker = self.waker != NO_FD;
        if has_waker {
            entries.push(net::pollfd(self.waker, POLLIN));
        }
        let first_socket = entries.len();
        let polled = self.sockets.len();
        let mut index: usize = 0;
        while index < polled {
            let socket = &self.sockets[index];
            let wanted = if socket.connecting {
                POLLOUT
            } else if socket.sent < socket.out.len() {
                POLLIN | POLLOUT
            } else {
                POLLIN
            };
            entries.push(net::pollfd(socket.fd, wanted));
            index += 1;
        }
        match net::poll(entries.as_mut_slice(), timeout_ms) {
            Ok(_) => {}
            Err(_) => return,
        }
        if live {
            now = clock();
        }
        if net::pollfd_revents(&entries[0]) & POLLIN != 0 {
            self.read_datagrams(now);
        }
        if has_listener && net::pollfd_revents(&entries[1]) & POLLIN != 0 {
            self.accept(now);
        }
        if has_waker && net::pollfd_revents(&entries[first_socket - 1]) & POLLIN != 0 {
            let mut count = [0u8; 8];
            let _ = sys::file::read(self.waker, count.as_mut_slice());
        }
        index = 0;
        while index < polled {
            let revents = net::pollfd_revents(&entries[first_socket + index]);
            if revents != 0 {
                self.on_socket(index, revents, now);
            }
            index += 1;
        }
        self.sweep();
        self.pump(now);
    }

    fn read_datagrams(&mut self, now: Now) {
        let mut count: usize = 0;
        while count < DATAGRAMS_PER_STEP {
            let mut address = [0u8; SOCKADDR_IN_SIZE];
            let received = match net::recvfrom(self.udp, self.scratch.as_mut_slice(), MSG_DONTWAIT, &mut address) {
                Ok((received, _)) => received,
                Err(_) => return,
            };
            let port = match net::sockaddr_port(&address) {
                Some(port) => port,
                None => return,
            };
            let from = Endpoint { ip: Ip::V4(address_ip(&address)), port: port };
            self.node.swarm().handle_datagram(from, &self.scratch[0..received], now);
            count += 1;
        }
    }

    fn accept(&mut self, now: Now) {
        let mut count: usize = 0;
        while count < ACCEPTS_PER_STEP {
            let mut address = [0u8; SOCKADDR_IN_SIZE];
            let fd = match net::accept4(self.listener, &mut address, SOCK_NONBLOCK | SOCK_CLOEXEC) {
                Ok((fd, _)) => fd,
                Err(_) => return,
            };
            let _ = net::setsockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1);
            let port = match net::sockaddr_port(&address) {
                Some(port) => port,
                None => 0,
            };
            match self.node.swarm().accept(address_ip(&address), port, now) {
                Some(conn) => {
                    self.sockets.push(Socket { conn: conn, fd: fd, connecting: false, dead: false, out: Vec::new(), sent: 0 });
                }
                None => {
                    let _ = sys::file::close(fd);
                }
            }
            count += 1;
        }
    }

    fn on_socket(&mut self, index: usize, revents: i64, now: Now) {
        let conn = self.sockets[index].conn;
        let fd = self.sockets[index].fd;
        if self.sockets[index].dead {
            return;
        }
        if self.sockets[index].connecting {
            let failed = match net::getsockopt_i32(fd, SOL_SOCKET, SO_ERROR) {
                Ok(code) => code != 0,
                Err(_) => true,
            };
            if failed || revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                self.sockets[index].dead = true;
                self.node.swarm().dial_failed(conn, now);
            } else if revents & POLLOUT != 0 {
                self.sockets[index].connecting = false;
                self.node.swarm().dial_succeeded(conn, now);
            }
            return;
        }
        if revents & POLLIN != 0 {
            let mut reads: usize = 0;
            while reads < READS_PER_STEP {
                match net::recv(fd, self.scratch.as_mut_slice(), MSG_DONTWAIT) {
                    Ok(received) => {
                        if received == 0 {
                            self.sockets[index].dead = true;
                            self.node.swarm().connection_closed(conn, now);
                            return;
                        }
                        self.node.on_stream(conn, &self.scratch[0..received], now);
                        if received < self.scratch.len() {
                            break;
                        }
                    }
                    Err(errno) => {
                        if !would_block(errno) {
                            self.sockets[index].dead = true;
                            self.node.swarm().connection_closed(conn, now);
                            return;
                        }
                        break;
                    }
                }
                reads += 1;
            }
        } else if revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
            self.sockets[index].dead = true;
            self.node.swarm().connection_closed(conn, now);
            return;
        }
        if revents & POLLOUT != 0 {
            self.flush(index, now);
        }
    }

    fn flush(&mut self, index: usize, now: Now) {
        let socket = &mut self.sockets[index];
        if socket.dead || socket.connecting {
            return;
        }
        while socket.sent < socket.out.len() {
            match net::send(socket.fd, &socket.out[socket.sent..], MSG_DONTWAIT | MSG_NOSIGNAL) {
                Ok(sent) => {
                    if sent == 0 {
                        break;
                    }
                    socket.sent += sent;
                }
                Err(errno) => {
                    if !would_block(errno) {
                        socket.dead = true;
                        let conn = socket.conn;
                        self.node.swarm().connection_closed(conn, now);
                        return;
                    }
                    break;
                }
            }
        }
        if socket.sent == socket.out.len() {
            socket.out.clear();
            socket.sent = 0;
        }
    }

    fn sweep(&mut self) {
        let mut index: usize = 0;
        while index < self.sockets.len() {
            if self.sockets[index].dead {
                let _ = sys::file::close(self.sockets[index].fd);
                self.sockets.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    fn socket_index(&self, conn: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.sockets.len() {
            if self.sockets[index].conn == conn {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn pump(&mut self, now: Now) {
        let mut rounds: usize = 0;
        loop {
            let actions = self.node.swarm().take_actions();
            if actions.is_empty() && rounds > 0 {
                break;
            }
            let mut index: usize = 0;
            while index < actions.len() {
                match actions[index] {
                    Action::Dial { conn, ip, port } => self.dial(conn, ip, port, now),
                    Action::Close { conn } => match self.socket_index(conn) {
                        Some(found) => {
                            self.flush(found, now);
                            self.sockets[found].dead = true;
                        }
                        None => {}
                    },
                }
                index += 1;
            }
            index = 0;
            while index < self.sockets.len() {
                if !self.sockets[index].dead && !self.sockets[index].connecting {
                    let conn = self.sockets[index].conn;
                    let mut output = self.node.swarm().take_stream_output(conn);
                    if !output.is_empty() {
                        self.sockets[index].out.append(&mut output);
                        self.flush(index, now);
                    }
                }
                index += 1;
            }
            self.sweep();
            rounds += 1;
            if rounds >= 4 {
                break;
            }
        }
        let datagrams = self.node.swarm().take_datagrams();
        let mut index: usize = 0;
        while index < datagrams.len() {
            match datagrams[index].to.ip {
                Ip::V4(ip) => {
                    let address = net::sockaddr_in(ip, datagrams[index].to.port);
                    let _ = net::sendto(self.udp, datagrams[index].bytes.as_slice(), MSG_DONTWAIT | MSG_NOSIGNAL, &address);
                }
                Ip::V6(_) => {}
            }
            index += 1;
        }
    }

    fn dial(&mut self, conn: u64, ip: [u8; 4], port: u16, now: Now) {
        let fd = match net::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) {
            Ok(fd) => fd,
            Err(_) => {
                self.node.swarm().dial_failed(conn, now);
                return;
            }
        };
        let _ = net::setsockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1);
        match net::connect(fd, &net::sockaddr_in(ip, port)) {
            Ok(()) => {
                self.sockets.push(Socket { conn: conn, fd: fd, connecting: false, dead: false, out: Vec::new(), sent: 0 });
                self.node.swarm().dial_succeeded(conn, now);
            }
            Err(errno) => {
                if errno.0 == EINPROGRESS || errno.0 == EINTR {
                    self.sockets.push(Socket { conn: conn, fd: fd, connecting: true, dead: false, out: Vec::new(), sent: 0 });
                } else {
                    let _ = sys::file::close(fd);
                    self.node.swarm().dial_failed(conn, now);
                }
            }
        }
    }
}
