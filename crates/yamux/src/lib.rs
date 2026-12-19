#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const HEADER_BYTES: usize = 12;
pub const DEFAULT_WINDOW: u32 = 256 * 1024;
pub const DEFAULT_MAX_STREAMS: usize = 256;
pub const DEFAULT_SEND_FRAME_BYTES: u32 = 16 * 1024;

pub const TYPE_DATA: u8 = 0;
pub const TYPE_WINDOW_UPDATE: u8 = 1;
pub const TYPE_PING: u8 = 2;
pub const TYPE_GO_AWAY: u8 = 3;

pub const FLAG_SYN: u16 = 1;
pub const FLAG_ACK: u16 = 2;
pub const FLAG_FIN: u16 = 4;
pub const FLAG_RST: u16 = 8;

pub const GO_AWAY_NORMAL: u32 = 0;
pub const GO_AWAY_PROTOCOL_ERROR: u32 = 1;
pub const GO_AWAY_INTERNAL_ERROR: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedVersion,
    UnknownFrameType,
    InvalidStreamId,
    StreamAlreadyOpen,
    ReceiveWindowExceeded,
    SendWindowOverflow,
    UnknownStream,
    StreamClosed,
    StreamIdsExhausted,
    TooManyStreams,
    GoingAway,
    SessionFailed,
    InvalidConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Opened { stream: u32 },
    Acknowledged { stream: u32 },
    Data { stream: u32, start: usize, end: usize },
    Writable { stream: u32 },
    RemoteClosed { stream: u32 },
    Reset { stream: u32 },
    Pong { opaque: u32 },
    GoAway { code: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub receive_window: u32,
    pub max_streams: usize,
    pub send_frame_bytes: u32,
}

impl Config {
    pub const DEFAULT: Config =
        Config { receive_window: DEFAULT_WINDOW, max_streams: DEFAULT_MAX_STREAMS, send_frame_bytes: DEFAULT_SEND_FRAME_BYTES };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub frame_type: u8,
    pub flags: u16,
    pub stream: u32,
    pub length: u32,
}

pub fn put_header(out: &mut Vec<u8>, header: Header) {
    out.push(0);
    out.push(header.frame_type);
    out.extend_from_slice(&header.flags.to_be_bytes());
    out.extend_from_slice(&header.stream.to_be_bytes());
    out.extend_from_slice(&header.length.to_be_bytes());
}

pub fn parse_header(bytes: &[u8; HEADER_BYTES]) -> Result<Header, Error> {
    if bytes[0] != 0 {
        return Err(Error::UnsupportedVersion);
    }
    if bytes[1] > TYPE_GO_AWAY {
        return Err(Error::UnknownFrameType);
    }
    Ok(Header {
        frame_type: bytes[1],
        flags: u16::from_be_bytes([bytes[2], bytes[3]]),
        stream: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        length: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
    })
}

#[derive(Clone, Copy)]
struct Stream {
    id: u32,
    send_window: u32,
    receive_window: u32,
    uncredited: u32,
    local_closed: bool,
    remote_closed: bool,
}

pub struct Session {
    config: Config,
    client: bool,
    next_stream: u32,
    streams: Vec<Stream>,
    header: [u8; HEADER_BYTES],
    header_filled: usize,
    body_remaining: u32,
    body_stream: u32,
    body_delivered: bool,
    body_fin: bool,
    remote_going_away: bool,
    local_going_away: bool,
    failed: bool,
}

impl Session {
    pub fn client(config: Config) -> Result<Session, Error> {
        Session::new(config, true)
    }

    pub fn server(config: Config) -> Result<Session, Error> {
        Session::new(config, false)
    }

    fn new(config: Config, client: bool) -> Result<Session, Error> {
        if config.receive_window < DEFAULT_WINDOW || config.send_frame_bytes == 0 {
            return Err(Error::InvalidConfig);
        }
        Ok(Session {
            config,
            client,
            next_stream: if client { 1 } else { 2 },
            streams: Vec::new(),
            header: [0u8; HEADER_BYTES],
            header_filled: 0,
            body_remaining: 0,
            body_stream: 0,
            body_delivered: false,
            body_fin: false,
            remote_going_away: false,
            local_going_away: false,
            failed: false,
        })
    }

    fn find(&self, stream: u32) -> Option<usize> {
        for index in 0..self.streams.len() {
            if self.streams[index].id == stream {
                return Some(index);
            }
        }
        None
    }

    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn send_window(&self, stream: u32) -> Option<u32> {
        match self.find(stream) {
            Some(index) => Some(self.streams[index].send_window),
            None => None,
        }
    }

    fn check_usable(&self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::SessionFailed);
        }
        Ok(())
    }

    pub fn open(&mut self, out: &mut Vec<u8>) -> Result<u32, Error> {
        self.check_usable()?;
        if self.remote_going_away || self.local_going_away {
            return Err(Error::GoingAway);
        }
        if self.streams.len() >= self.config.max_streams {
            return Err(Error::TooManyStreams);
        }
        if self.next_stream > 0xffff_fffd {
            return Err(Error::StreamIdsExhausted);
        }
        let id = self.next_stream;
        self.next_stream += 2;
        self.streams.push(Stream {
            id,
            send_window: DEFAULT_WINDOW,
            receive_window: self.config.receive_window,
            uncredited: 0,
            local_closed: false,
            remote_closed: false,
        });
        put_header(
            out,
            Header { frame_type: TYPE_WINDOW_UPDATE, flags: FLAG_SYN, stream: id, length: self.config.receive_window - DEFAULT_WINDOW },
        );
        Ok(id)
    }

    pub fn send(&mut self, stream: u32, data: &[u8], out: &mut Vec<u8>) -> Result<usize, Error> {
        self.check_usable()?;
        let index = match self.find(stream) {
            Some(index) => index,
            None => return Err(Error::UnknownStream),
        };
        if self.streams[index].local_closed {
            return Err(Error::StreamClosed);
        }
        let window = self.streams[index].send_window as usize;
        let total = if data.len() < window { data.len() } else { window };
        let frame_limit = self.config.send_frame_bytes as usize;
        let mut sent = 0;
        while sent < total {
            let size = if total - sent < frame_limit { total - sent } else { frame_limit };
            put_header(out, Header { frame_type: TYPE_DATA, flags: 0, stream, length: size as u32 });
            out.extend_from_slice(&data[sent..sent + size]);
            sent += size;
        }
        self.streams[index].send_window -= total as u32;
        Ok(total)
    }

    pub fn close(&mut self, stream: u32, out: &mut Vec<u8>) -> Result<(), Error> {
        self.check_usable()?;
        let index = match self.find(stream) {
            Some(index) => index,
            None => return Err(Error::UnknownStream),
        };
        if self.streams[index].local_closed {
            return Err(Error::StreamClosed);
        }
        put_header(out, Header { frame_type: TYPE_DATA, flags: FLAG_FIN, stream, length: 0 });
        self.streams[index].local_closed = true;
        if self.streams[index].remote_closed {
            self.streams.swap_remove(index);
        }
        Ok(())
    }

    pub fn reset(&mut self, stream: u32, out: &mut Vec<u8>) -> Result<(), Error> {
        self.check_usable()?;
        let index = match self.find(stream) {
            Some(index) => index,
            None => return Err(Error::UnknownStream),
        };
        put_header(out, Header { frame_type: TYPE_WINDOW_UPDATE, flags: FLAG_RST, stream, length: 0 });
        self.streams.swap_remove(index);
        Ok(())
    }

    pub fn ping(&mut self, opaque: u32, out: &mut Vec<u8>) -> Result<(), Error> {
        self.check_usable()?;
        put_header(out, Header { frame_type: TYPE_PING, flags: FLAG_SYN, stream: 0, length: opaque });
        Ok(())
    }

    pub fn go_away(&mut self, code: u32, out: &mut Vec<u8>) -> Result<(), Error> {
        self.check_usable()?;
        self.local_going_away = true;
        put_header(out, Header { frame_type: TYPE_GO_AWAY, flags: 0, stream: 0, length: code });
        Ok(())
    }

    fn fail(&mut self, error: Error, out: &mut Vec<u8>) -> Error {
        self.failed = true;
        put_header(out, Header { frame_type: TYPE_GO_AWAY, flags: 0, stream: 0, length: GO_AWAY_PROTOCOL_ERROR });
        error
    }

    fn finish_remote(&mut self, stream: u32, events: &mut Vec<Event>) {
        if let Some(index) = self.find(stream) {
            if !self.streams[index].remote_closed {
                self.streams[index].remote_closed = true;
                events.push(Event::RemoteClosed { stream });
            }
            if self.streams[index].local_closed {
                self.streams.swap_remove(index);
            }
        }
    }

    fn credit(&mut self, stream: u32, amount: u32, out: &mut Vec<u8>) {
        if let Some(index) = self.find(stream) {
            let entry = &mut self.streams[index];
            entry.uncredited += amount;
            if !entry.remote_closed && entry.uncredited >= self.config.receive_window / 2 {
                let delta = entry.uncredited;
                entry.receive_window += delta;
                entry.uncredited = 0;
                put_header(out, Header { frame_type: TYPE_WINDOW_UPDATE, flags: 0, stream, length: delta });
            }
        }
    }

    fn accept_remote_stream(&mut self, stream: u32, out: &mut Vec<u8>) -> Result<bool, Error> {
        let remote_parity = if self.client { 0 } else { 1 };
        if stream % 2 != remote_parity {
            return Err(Error::InvalidStreamId);
        }
        if self.find(stream).is_some() {
            return Err(Error::StreamAlreadyOpen);
        }
        if self.local_going_away || self.streams.len() >= self.config.max_streams {
            put_header(out, Header { frame_type: TYPE_WINDOW_UPDATE, flags: FLAG_RST, stream, length: 0 });
            return Ok(false);
        }
        self.streams.push(Stream {
            id: stream,
            send_window: DEFAULT_WINDOW,
            receive_window: self.config.receive_window,
            uncredited: 0,
            local_closed: false,
            remote_closed: false,
        });
        put_header(
            out,
            Header { frame_type: TYPE_WINDOW_UPDATE, flags: FLAG_ACK, stream, length: self.config.receive_window - DEFAULT_WINDOW },
        );
        Ok(true)
    }

    fn on_header(&mut self, header: Header, events: &mut Vec<Event>, out: &mut Vec<u8>) -> Result<(), Error> {
        if header.frame_type == TYPE_PING {
            if header.flags & FLAG_SYN != 0 {
                put_header(out, Header { frame_type: TYPE_PING, flags: FLAG_ACK, stream: 0, length: header.length });
            } else if header.flags & FLAG_ACK != 0 {
                events.push(Event::Pong { opaque: header.length });
            }
            return Ok(());
        }
        if header.frame_type == TYPE_GO_AWAY {
            self.remote_going_away = true;
            events.push(Event::GoAway { code: header.length });
            return Ok(());
        }
        let stream = header.stream;
        if stream == 0 {
            return Err(Error::InvalidStreamId);
        }
        if header.flags & FLAG_SYN != 0 {
            if self.accept_remote_stream(stream, out)? {
                events.push(Event::Opened { stream });
            }
        }
        if header.flags & FLAG_ACK != 0 && self.find(stream).is_some() {
            events.push(Event::Acknowledged { stream });
        }
        if header.flags & FLAG_RST != 0 {
            if let Some(index) = self.find(stream) {
                self.streams.swap_remove(index);
                events.push(Event::Reset { stream });
            }
        }
        let fin = header.flags & FLAG_FIN != 0;
        if header.frame_type == TYPE_WINDOW_UPDATE {
            if let Some(index) = self.find(stream) {
                let entry = &mut self.streams[index];
                entry.send_window = match entry.send_window.checked_add(header.length) {
                    Some(window) => window,
                    None => return Err(Error::SendWindowOverflow),
                };
                if header.length > 0 && !entry.local_closed {
                    events.push(Event::Writable { stream });
                }
            }
            if fin {
                self.finish_remote(stream, events);
            }
            return Ok(());
        }
        self.body_delivered = false;
        if let Some(index) = self.find(stream) {
            let entry = &mut self.streams[index];
            if header.length > entry.receive_window {
                return Err(Error::ReceiveWindowExceeded);
            }
            entry.receive_window -= header.length;
            self.body_delivered = !entry.remote_closed;
        }
        if header.length == 0 {
            if fin {
                self.finish_remote(stream, events);
            }
            return Ok(());
        }
        self.body_remaining = header.length;
        self.body_stream = stream;
        self.body_fin = fin;
        Ok(())
    }

    pub fn receive(&mut self, input: &[u8], events: &mut Vec<Event>, out: &mut Vec<u8>) -> Result<(), Error> {
        self.check_usable()?;
        let mut at = 0;
        while at < input.len() {
            if self.body_remaining > 0 {
                let available = input.len() - at;
                let take = if (self.body_remaining as usize) < available { self.body_remaining as usize } else { available };
                let stream = self.body_stream;
                if self.body_delivered && self.find(stream).is_some() {
                    events.push(Event::Data { stream, start: at, end: at + take });
                    self.credit(stream, take as u32, out);
                }
                at += take;
                self.body_remaining -= take as u32;
                if self.body_remaining == 0 && self.body_fin {
                    self.finish_remote(stream, events);
                }
                continue;
            }
            while self.header_filled < HEADER_BYTES && at < input.len() {
                self.header[self.header_filled] = input[at];
                self.header_filled += 1;
                at += 1;
            }
            if self.header_filled < HEADER_BYTES {
                break;
            }
            self.header_filled = 0;
            let header = match parse_header(&self.header) {
                Ok(header) => header,
                Err(error) => return Err(self.fail(error, out)),
            };
            if let Err(error) = self.on_header(header, events, out) {
                return Err(self.fail(error, out));
            }
        }
        Ok(())
    }
}
