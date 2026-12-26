use protobuf::{put_bool_field, put_bytes_field, put_message_header, put_uint_field, put_varint, Reader, Span, WIRE_BYTES, WIRE_VARINT};

pub const MAX_MESSAGE_ID_BYTES: usize = 32;
pub const MAX_SUBSCRIPTIONS_PER_RPC: usize = 1024;
pub const MAX_MESSAGES_PER_RPC: usize = 1024;
pub const MAX_CONTROL_IDS_PER_RPC: usize = 5000;
pub const MAX_CONTROL_ENTRIES_PER_RPC: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcError {
    Malformed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MessageId {
    length: u8,
    bytes: [u8; MAX_MESSAGE_ID_BYTES],
}

impl MessageId {
    pub fn new(bytes: &[u8]) -> Option<MessageId> {
        if bytes.is_empty() || bytes.len() > MAX_MESSAGE_ID_BYTES {
            return None;
        }
        let mut stored = [0u8; MAX_MESSAGE_ID_BYTES];
        for index in 0..bytes.len() {
            stored[index] = bytes[index];
        }
        Some(MessageId { length: bytes.len() as u8, bytes: stored })
    }

    pub fn truncated(bytes: &[u8]) -> MessageId {
        let length = if bytes.len() < MAX_MESSAGE_ID_BYTES { bytes.len() } else { MAX_MESSAGE_ID_BYTES };
        let mut stored = [0u8; MAX_MESSAGE_ID_BYTES];
        for index in 0..length {
            stored[index] = bytes[index];
        }
        MessageId { length: length as u8, bytes: stored }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[0..self.length as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionView {
    pub subscribe: bool,
    pub topic: Span,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageView {
    pub topic: Option<Span>,
    pub data: Span,
    pub has_author_fields: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IHaveView {
    pub topic: Span,
    pub first_id: usize,
    pub id_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruneView {
    pub topic: Span,
    pub backoff_seconds: Option<u64>,
    pub exchanged_peers: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcView {
    pub subscriptions: Vec<SubscriptionView>,
    pub messages: Vec<MessageView>,
    pub ihave: Vec<IHaveView>,
    pub ihave_ids: Vec<Span>,
    pub iwant_ids: Vec<Span>,
    pub graft: Vec<Span>,
    pub prune: Vec<PruneView>,
    pub idontwant_ids: usize,
    pub idontwant: Vec<Span>,
}

fn next_field(reader: &mut Reader<'_>) -> Result<Option<protobuf::Field>, RpcError> {
    match reader.next() {
        Ok(field) => Ok(field),
        Err(_) => Err(RpcError::Malformed),
    }
}

fn decode_subscription(input: &[u8], span: Span, view: &mut RpcView) -> Result<(), RpcError> {
    let mut reader = Reader::within(input, span);
    let mut subscribe = false;
    let mut topic: Option<Span> = None;
    while let Some(field) = next_field(&mut reader)? {
        if field.number == 1 && field.wire_type == WIRE_VARINT {
            subscribe = field.value != 0;
        } else if field.number == 2 && field.wire_type == WIRE_BYTES {
            topic = Some(field.span);
        }
    }
    if let Some(topic) = topic {
        if view.subscriptions.len() < MAX_SUBSCRIPTIONS_PER_RPC {
            view.subscriptions.push(SubscriptionView { subscribe, topic });
        }
    }
    Ok(())
}

fn decode_message(input: &[u8], span: Span, view: &mut RpcView) -> Result<(), RpcError> {
    let mut reader = Reader::within(input, span);
    let mut message = MessageView { topic: None, data: Span { start: span.start, end: span.start }, has_author_fields: false };
    while let Some(field) = next_field(&mut reader)? {
        if field.wire_type != WIRE_BYTES {
            continue;
        }
        if field.number == 2 {
            message.data = field.span;
        } else if field.number == 4 {
            message.topic = Some(field.span);
        } else if field.number == 1 || field.number == 3 || field.number == 5 || field.number == 6 {
            message.has_author_fields = true;
        }
    }
    if view.messages.len() < MAX_MESSAGES_PER_RPC {
        view.messages.push(message);
    }
    Ok(())
}

fn decode_ihave(input: &[u8], span: Span, view: &mut RpcView) -> Result<(), RpcError> {
    let mut reader = Reader::within(input, span);
    let first_id = view.ihave_ids.len();
    let mut topic: Option<Span> = None;
    while let Some(field) = next_field(&mut reader)? {
        if field.wire_type != WIRE_BYTES {
            continue;
        }
        if field.number == 1 {
            topic = Some(field.span);
        } else if field.number == 2 && view.ihave_ids.len() < MAX_CONTROL_IDS_PER_RPC {
            view.ihave_ids.push(field.span);
        }
    }
    let mut kept = false;
    if let Some(topic) = topic {
        if view.ihave.len() < MAX_CONTROL_ENTRIES_PER_RPC {
            view.ihave.push(IHaveView { topic, first_id, id_count: view.ihave_ids.len() - first_id });
            kept = true;
        }
    }
    if !kept {
        view.ihave_ids.truncate(first_id);
    }
    Ok(())
}

fn decode_id_list(input: &[u8], span: Span, ids: &mut Vec<Span>) -> Result<usize, RpcError> {
    let mut reader = Reader::within(input, span);
    let mut count = 0;
    while let Some(field) = next_field(&mut reader)? {
        if field.number == 1 && field.wire_type == WIRE_BYTES {
            count += 1;
            if ids.len() < MAX_CONTROL_IDS_PER_RPC {
                ids.push(field.span);
            }
        }
    }
    Ok(count)
}

fn decode_graft(input: &[u8], span: Span, view: &mut RpcView) -> Result<(), RpcError> {
    let mut reader = Reader::within(input, span);
    while let Some(field) = next_field(&mut reader)? {
        if field.number == 1 && field.wire_type == WIRE_BYTES && view.graft.len() < MAX_CONTROL_ENTRIES_PER_RPC {
            view.graft.push(field.span);
        }
    }
    Ok(())
}

fn decode_prune(input: &[u8], span: Span, view: &mut RpcView) -> Result<(), RpcError> {
    let mut reader = Reader::within(input, span);
    let mut topic: Option<Span> = None;
    let mut backoff_seconds: Option<u64> = None;
    let mut exchanged_peers = 0;
    while let Some(field) = next_field(&mut reader)? {
        if field.number == 1 && field.wire_type == WIRE_BYTES {
            topic = Some(field.span);
        } else if field.number == 2 && field.wire_type == WIRE_BYTES {
            exchanged_peers += 1;
        } else if field.number == 3 && field.wire_type == WIRE_VARINT {
            backoff_seconds = Some(field.value);
        }
    }
    if let Some(topic) = topic {
        if view.prune.len() < MAX_CONTROL_ENTRIES_PER_RPC {
            view.prune.push(PruneView { topic, backoff_seconds, exchanged_peers });
        }
    }
    Ok(())
}

fn decode_control(input: &[u8], span: Span, view: &mut RpcView) -> Result<(), RpcError> {
    let mut reader = Reader::within(input, span);
    while let Some(field) = next_field(&mut reader)? {
        if field.wire_type != WIRE_BYTES {
            continue;
        }
        if field.number == 1 {
            decode_ihave(input, field.span, view)?;
        } else if field.number == 2 {
            decode_id_list(input, field.span, &mut view.iwant_ids)?;
        } else if field.number == 3 {
            decode_graft(input, field.span, view)?;
        } else if field.number == 4 {
            decode_prune(input, field.span, view)?;
        } else if field.number == 5 {
            view.idontwant_ids += decode_id_list(input, field.span, &mut view.idontwant)?;
        }
    }
    Ok(())
}

pub fn decode_rpc(input: &[u8]) -> Result<RpcView, RpcError> {
    let mut view = RpcView {
        subscriptions: Vec::new(),
        messages: Vec::new(),
        ihave: Vec::new(),
        ihave_ids: Vec::new(),
        iwant_ids: Vec::new(),
        graft: Vec::new(),
        prune: Vec::new(),
        idontwant_ids: 0,
        idontwant: Vec::new(),
    };
    let mut reader = Reader::new(input);
    while let Some(field) = next_field(&mut reader)? {
        if field.wire_type != WIRE_BYTES {
            continue;
        }
        if field.number == 1 {
            decode_subscription(input, field.span, &mut view)?;
        } else if field.number == 2 {
            decode_message(input, field.span, &mut view)?;
        } else if field.number == 3 {
            decode_control(input, field.span, &mut view)?;
        }
    }
    Ok(view)
}

pub struct RpcBuilder {
    head: Vec<u8>,
    control: Vec<u8>,
}

impl RpcBuilder {
    pub fn new() -> RpcBuilder {
        RpcBuilder { head: Vec::new(), control: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.head.is_empty() && self.control.is_empty()
    }

    pub fn body_len(&self) -> usize {
        if self.control.is_empty() {
            self.head.len()
        } else {
            self.head.len() + protobuf::bytes_field_len(3, self.control.len())
        }
    }

    pub fn message_len(topic: &[u8], data: &[u8]) -> usize {
        let inner = protobuf::bytes_field_len(2, data.len()) + protobuf::bytes_field_len(4, topic.len());
        protobuf::bytes_field_len(2, inner)
    }

    pub fn add_subscription(&mut self, subscribe: bool, topic: &[u8]) {
        put_message_header(&mut self.head, 1, 2 + protobuf::bytes_field_len(2, topic.len()));
        put_bool_field(&mut self.head, 1, subscribe);
        put_bytes_field(&mut self.head, 2, topic);
    }

    pub fn add_message(&mut self, topic: &[u8], data: &[u8]) {
        let inner = protobuf::bytes_field_len(2, data.len()) + protobuf::bytes_field_len(4, topic.len());
        put_message_header(&mut self.head, 2, inner);
        put_bytes_field(&mut self.head, 2, data);
        put_bytes_field(&mut self.head, 4, topic);
    }

    pub fn add_ihave(&mut self, topic: &[u8], ids: &[MessageId]) {
        let mut inner = protobuf::bytes_field_len(1, topic.len());
        for index in 0..ids.len() {
            inner += protobuf::bytes_field_len(2, ids[index].as_bytes().len());
        }
        put_message_header(&mut self.control, 1, inner);
        put_bytes_field(&mut self.control, 1, topic);
        for index in 0..ids.len() {
            put_bytes_field(&mut self.control, 2, ids[index].as_bytes());
        }
    }

    pub fn add_iwant(&mut self, ids: &[MessageId]) {
        let mut inner = 0;
        for index in 0..ids.len() {
            inner += protobuf::bytes_field_len(1, ids[index].as_bytes().len());
        }
        put_message_header(&mut self.control, 2, inner);
        for index in 0..ids.len() {
            put_bytes_field(&mut self.control, 1, ids[index].as_bytes());
        }
    }

    pub fn add_idontwant(&mut self, ids: &[MessageId]) {
        let mut inner = 0;
        for index in 0..ids.len() {
            inner += protobuf::bytes_field_len(1, ids[index].as_bytes().len());
        }
        put_message_header(&mut self.control, 5, inner);
        for index in 0..ids.len() {
            put_bytes_field(&mut self.control, 1, ids[index].as_bytes());
        }
    }

    pub fn add_graft(&mut self, topic: &[u8]) {
        put_message_header(&mut self.control, 3, protobuf::bytes_field_len(1, topic.len()));
        put_bytes_field(&mut self.control, 1, topic);
    }

    pub fn add_prune(&mut self, topic: &[u8], backoff_seconds: u64) {
        let inner = protobuf::bytes_field_len(1, topic.len()) + 1 + protobuf::varint_len(backoff_seconds);
        put_message_header(&mut self.control, 4, inner);
        put_bytes_field(&mut self.control, 1, topic);
        put_uint_field(&mut self.control, 3, backoff_seconds);
    }

    pub fn finish_frame(&mut self, out: &mut Vec<u8>) {
        put_varint(out, self.body_len() as u64);
        out.extend_from_slice(&self.head);
        if !self.control.is_empty() {
            put_bytes_field(out, 3, &self.control);
        }
        self.head.clear();
        self.control.clear();
    }
}
