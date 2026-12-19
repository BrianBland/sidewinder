pub const DERIVATION_VERSION_0: u8 = 0;
pub const FRAME_ENCODED_OVERHEAD: usize = 16 + 2 + 4 + 1;
pub const FRAME_OVERHEAD: usize = 200;
pub const MAX_FRAME_LEN: usize = 1_000_000;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Frame {
    pub id: [u8; 16],
    pub number: u16,
    pub data: Vec<u8>,
    pub is_last: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameError {
    NoFrames,
    UnsupportedVersion,
    DataTooShort,
    DataTooLarge,
    InvalidIsLast,
}

impl Frame {
    pub fn size(&self) -> usize {
        self.data.len() + FRAME_OVERHEAD
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.id.as_slice());
        out.push((self.number >> 8) as u8);
        out.push(self.number as u8);
        let length = self.data.len() as u32;
        out.extend_from_slice(length.to_be_bytes().as_slice());
        out.extend_from_slice(self.data.as_slice());
        out.push(if self.is_last { 1 } else { 0 });
    }
}

pub fn decode_frame(encoded: &[u8], at: usize) -> Result<(Frame, usize), FrameError> {
    let available = encoded.len() - at;
    if available < FRAME_ENCODED_OVERHEAD {
        return Err(FrameError::DataTooShort);
    }
    let mut id = [0u8; 16];
    let mut index = 0;
    while index < 16 {
        id[index] = encoded[at + index];
        index += 1;
    }
    let number = ((encoded[at + 16] as u16) << 8) | (encoded[at + 17] as u16);
    let data_len = u32::from_be_bytes([encoded[at + 18], encoded[at + 19], encoded[at + 20], encoded[at + 21]]) as usize;
    if data_len > MAX_FRAME_LEN || data_len >= available - (FRAME_ENCODED_OVERHEAD - 1) {
        return Err(FrameError::DataTooLarge);
    }
    let data_start = at + 22;
    let data = crate::varint::copy_bytes(&encoded[data_start..data_start + data_len]);
    let is_last = match encoded[data_start + data_len] {
        0 => false,
        1 => true,
        _ => return Err(FrameError::InvalidIsLast),
    };
    Ok((Frame { id: id, number: number, data: data, is_last: is_last }, data_start + data_len + 1))
}

pub fn parse_frames(encoded: &[u8]) -> Result<Vec<Frame>, FrameError> {
    if encoded.is_empty() {
        return Err(FrameError::NoFrames);
    }
    if encoded[0] != DERIVATION_VERSION_0 {
        return Err(FrameError::UnsupportedVersion);
    }
    let mut frames = Vec::new();
    let mut at = 1usize;
    while at < encoded.len() {
        let (frame, next) = decode_frame(encoded, at)?;
        frames.push(frame);
        at = next;
    }
    if frames.is_empty() {
        return Err(FrameError::NoFrames);
    }
    Ok(frames)
}

pub fn prune_frame_queue(queue: &mut Vec<Frame>) {
    let mut index = 0usize;
    while index + 1 < queue.len() {
        let extends_channel = queue[index].id == queue[index + 1].id;
        let previous_number = queue[index].number;
        let previous_is_last = queue[index].is_last;
        let next_number = queue[index + 1].number;
        if extends_channel && (previous_number as u32) + 1 != next_number as u32 {
            queue.remove(index + 1);
            continue;
        }
        if extends_channel && previous_is_last {
            queue.remove(index + 1);
            continue;
        }
        if !extends_channel && next_number != 0 {
            queue.remove(index + 1);
            continue;
        }
        if !extends_channel && !previous_is_last && next_number == 0 {
            let channel = queue[index].id;
            let mut first = 0usize;
            while queue[first].id != channel {
                first += 1;
            }
            let drained = index + 1 - first;
            let mut removed = 0;
            while removed < drained {
                queue.remove(first);
                removed += 1;
            }
            if index >= drained {
                index -= drained;
            } else {
                index = 0;
            }
            continue;
        }
        index += 1;
    }
}
