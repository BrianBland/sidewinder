use crate::id::MessageId;
use crate::protobuf::{bytes_field_len, put_bytes_field, put_message_header, put_uint_field, put_varint, Body, Malformed, Reader};

const MAX_SUBSCRIPTIONS_PER_RPC: usize = 1024;
const MAX_MESSAGES_PER_RPC: usize = 1024;
const MAX_CONTROL_IDS_PER_RPC: usize = 5000;
const MAX_CONTROL_ENTRIES_PER_RPC: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subscription<'a> {
    Join(&'a [u8]),
    Leave(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub topic: Option<&'a [u8]>,
    pub data: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Rpc<'a> {
    pub subscriptions: Vec<Subscription<'a>>,
    pub messages: Vec<Message<'a>>,
    pub ihave: Vec<(&'a [u8], Vec<&'a [u8]>)>,
    pub iwant: Vec<&'a [u8]>,
    pub graft: Vec<&'a [u8]>,
    pub prune: Vec<(&'a [u8], Option<u64>)>,
    pub idontwant: Vec<&'a [u8]>,
}

fn keep<T>(list: &mut Vec<T>, item: T, most: usize) {
    if list.len() < most {
        list.push(item);
    }
}

fn read_ids<'a>(input: &'a [u8], ids: &mut Vec<&'a [u8]>, most: usize) -> Result<(), Malformed> {
    let mut reader = Reader::new(input);
    while let Some(field) = reader.next()? {
        if let (1, Body::Bytes(id)) = field {
            keep(ids, id, most);
        }
    }
    Ok(())
}

impl<'a> Rpc<'a> {
    pub fn decode(input: &'a [u8]) -> Result<Rpc<'a>, Malformed> {
        let mut rpc = Rpc {
            subscriptions: Vec::new(),
            messages: Vec::new(),
            ihave: Vec::new(),
            iwant: Vec::new(),
            graft: Vec::new(),
            prune: Vec::new(),
            idontwant: Vec::new(),
        };
        let mut ihave_room = MAX_CONTROL_IDS_PER_RPC;
        let mut reader = Reader::new(input);
        while let Some(field) = reader.next()? {
            match field {
                (1, Body::Bytes(body)) => rpc.read_subscription(body)?,
                (2, Body::Bytes(body)) => rpc.read_message(body)?,
                (3, Body::Bytes(body)) => rpc.read_control(body, &mut ihave_room)?,
                _ => {}
            }
        }
        Ok(rpc)
    }

    fn read_subscription(&mut self, input: &'a [u8]) -> Result<(), Malformed> {
        let mut reader = Reader::new(input);
        let (mut joins, mut topic) = (0, None);
        while let Some(field) = reader.next()? {
            match field {
                (1, Body::Varint(value)) => joins = value,
                (2, Body::Bytes(name)) => topic = Some(name),
                _ => {}
            }
        }
        if let Some(name) = topic {
            let subscription = if joins == 0 { Subscription::Leave(name) } else { Subscription::Join(name) };
            keep(&mut self.subscriptions, subscription, MAX_SUBSCRIPTIONS_PER_RPC);
        }
        Ok(())
    }

    fn read_message(&mut self, input: &'a [u8]) -> Result<(), Malformed> {
        let mut reader = Reader::new(input);
        let (mut topic, mut data, mut signed): (Option<&'a [u8]>, &'a [u8], bool) = (None, &[], false);
        while let Some(field) = reader.next()? {
            match field {
                (2, Body::Bytes(body)) => data = body,
                (4, Body::Bytes(name)) => topic = Some(name),
                (1 | 3 | 5 | 6, Body::Bytes(_)) => signed = true,
                _ => {}
            }
        }
        keep(&mut self.messages, Message { topic: topic.filter(|_| !signed), data }, MAX_MESSAGES_PER_RPC);
        Ok(())
    }

    fn read_ihave(&mut self, input: &'a [u8], room: &mut usize) -> Result<(), Malformed> {
        let mut reader = Reader::new(input);
        let (mut topic, mut ids) = (None, Vec::new());
        while let Some(field) = reader.next()? {
            match field {
                (1, Body::Bytes(name)) => topic = Some(name),
                (2, Body::Bytes(id)) => keep(&mut ids, id, *room),
                _ => {}
            }
        }
        if let Some(name) = topic {
            *room = room.saturating_sub(ids.len());
            keep(&mut self.ihave, (name, ids), MAX_CONTROL_ENTRIES_PER_RPC);
        }
        Ok(())
    }

    fn read_prune(&mut self, input: &'a [u8]) -> Result<(), Malformed> {
        let mut reader = Reader::new(input);
        let (mut topic, mut backoff_seconds) = (None, None);
        while let Some(field) = reader.next()? {
            match field {
                (1, Body::Bytes(name)) => topic = Some(name),
                (3, Body::Varint(seconds)) => backoff_seconds = Some(seconds),
                _ => {}
            }
        }
        if let Some(name) = topic {
            keep(&mut self.prune, (name, backoff_seconds), MAX_CONTROL_ENTRIES_PER_RPC);
        }
        Ok(())
    }

    fn read_control(&mut self, input: &'a [u8], room: &mut usize) -> Result<(), Malformed> {
        let mut reader = Reader::new(input);
        while let Some(field) = reader.next()? {
            match field {
                (1, Body::Bytes(body)) => self.read_ihave(body, room)?,
                (2, Body::Bytes(body)) => read_ids(body, &mut self.iwant, MAX_CONTROL_IDS_PER_RPC)?,
                (3, Body::Bytes(body)) => read_ids(body, &mut self.graft, MAX_CONTROL_ENTRIES_PER_RPC)?,
                (4, Body::Bytes(body)) => self.read_prune(body)?,
                (5, Body::Bytes(body)) => read_ids(body, &mut self.idontwant, MAX_CONTROL_IDS_PER_RPC)?,
                _ => {}
            }
        }
        Ok(())
    }
}

pub fn message_len(topic: &[u8], data: &[u8]) -> usize {
    bytes_field_len(2, inner_len(topic, data))
}

fn inner_len(topic: &[u8], data: &[u8]) -> usize {
    bytes_field_len(2, data.len()).saturating_add(bytes_field_len(4, topic.len()))
}

pub struct RpcBuilder {
    head: Vec<u8>,
    control: Vec<u8>,
}

impl RpcBuilder {
    pub fn new() -> RpcBuilder {
        RpcBuilder { head: Vec::new(), control: Vec::new() }
    }

    fn body_len(&self) -> usize {
        let control = if self.control.is_empty() { 0 } else { bytes_field_len(3, self.control.len()) };
        self.head.len().saturating_add(control)
    }

    pub fn has_room_for(&self, size: usize, most: usize) -> bool {
        let held = self.body_len();
        held == 0 || held.saturating_add(size) <= most
    }

    pub fn subscription(&mut self, subscription: Subscription<'_>) {
        let (joins, topic) = match subscription {
            Subscription::Join(topic) => (1, topic),
            Subscription::Leave(topic) => (0, topic),
        };
        let mut body = Vec::new();
        put_uint_field(&mut body, 1, joins);
        put_bytes_field(&mut body, 2, topic);
        put_bytes_field(&mut self.head, 1, &body);
    }

    pub fn message(&mut self, topic: &[u8], data: &[u8]) {
        put_message_header(&mut self.head, 2, inner_len(topic, data));
        put_bytes_field(&mut self.head, 2, data);
        put_bytes_field(&mut self.head, 4, topic);
    }

    pub fn ihave(&mut self, topic: &[u8], ids: &[MessageId]) {
        let mut body = Vec::new();
        put_bytes_field(&mut body, 1, topic);
        for id in ids {
            put_bytes_field(&mut body, 2, id.as_bytes());
        }
        put_bytes_field(&mut self.control, 1, &body);
    }

    fn ids(&mut self, number: u32, ids: &[MessageId]) {
        let mut body = Vec::new();
        for id in ids {
            put_bytes_field(&mut body, 1, id.as_bytes());
        }
        put_bytes_field(&mut self.control, number, &body);
    }

    pub fn iwant(&mut self, ids: &[MessageId]) {
        self.ids(2, ids);
    }

    pub fn idontwant(&mut self, ids: &[MessageId]) {
        self.ids(5, ids);
    }

    pub fn graft(&mut self, topic: &[u8]) {
        let mut body = Vec::new();
        put_bytes_field(&mut body, 1, topic);
        put_bytes_field(&mut self.control, 3, &body);
    }

    pub fn prune(&mut self, topic: &[u8], backoff_seconds: u64) {
        let mut body = Vec::new();
        put_bytes_field(&mut body, 1, topic);
        put_uint_field(&mut body, 3, backoff_seconds);
        put_bytes_field(&mut self.control, 4, &body);
    }

    pub fn take_frame(&mut self) -> Option<Vec<u8>> {
        let length = self.body_len();
        if length == 0 {
            return None;
        }
        let mut frame = Vec::with_capacity(length.saturating_add(10));
        put_varint(&mut frame, length as u64);
        frame.extend_from_slice(&self.head);
        if !self.control.is_empty() {
            put_bytes_field(&mut frame, 3, &self.control);
        }
        self.head.clear();
        self.control.clear();
        Some(frame)
    }
}
