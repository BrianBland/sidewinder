use crate::frame::Frame;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelError {
    FrameIdMismatch,
    ChannelClosed,
    FrameNumberExists,
    FrameBeyondEndFrame,
}

pub struct Channel {
    pub id: [u8; 16],
    pub open_block_number: u64,
    pub estimated_size: usize,
    pub closed: bool,
    pub highest_frame_number: u16,
    pub last_frame_number: u16,
    pub frames: Vec<Frame>,
    pub highest_l1_inclusion_block: u64,
}

impl Channel {
    pub fn new(id: [u8; 16], open_block_number: u64) -> Channel {
        Channel {
            id: id,
            open_block_number: open_block_number,
            estimated_size: 0,
            closed: false,
            highest_frame_number: 0,
            last_frame_number: 0,
            frames: Vec::new(),
            highest_l1_inclusion_block: 0,
        }
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn size(&self) -> usize {
        self.estimated_size
    }

    fn position_of(&self, number: u16) -> Option<usize> {
        let mut index = 0;
        while index < self.frames.len() {
            if self.frames[index].number == number {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn add_frame(&mut self, frame: Frame, l1_inclusion_block: u64) -> Result<(), ChannelError> {
        if frame.id != self.id {
            return Err(ChannelError::FrameIdMismatch);
        }
        if frame.is_last && self.closed {
            return Err(ChannelError::ChannelClosed);
        }
        if self.position_of(frame.number).is_some() {
            return Err(ChannelError::FrameNumberExists);
        }
        if self.closed && frame.number >= self.last_frame_number {
            return Err(ChannelError::FrameBeyondEndFrame);
        }
        if frame.is_last {
            self.last_frame_number = frame.number;
            self.closed = true;
            if self.last_frame_number < self.highest_frame_number {
                let mut index = 0;
                while index < self.frames.len() {
                    if self.frames[index].number < self.last_frame_number {
                        index += 1;
                    } else {
                        self.estimated_size -= self.frames[index].size();
                        self.frames.remove(index);
                    }
                }
                self.highest_frame_number = self.last_frame_number;
            }
        }
        if frame.number > self.highest_frame_number {
            self.highest_frame_number = frame.number;
        }
        if self.highest_l1_inclusion_block < l1_inclusion_block {
            self.highest_l1_inclusion_block = l1_inclusion_block;
        }
        self.estimated_size += frame.size();
        self.frames.push(frame);
        Ok(())
    }

    pub fn is_ready(&self) -> bool {
        if !self.closed {
            return false;
        }
        if self.frames.len() != (self.last_frame_number as usize) + 1 {
            return false;
        }
        let mut number = 0u32;
        while number <= self.last_frame_number as u32 {
            if self.position_of(number as u16).is_none() {
                return false;
            }
            number += 1;
        }
        true
    }

    pub fn frame_data(&self) -> Option<Vec<u8>> {
        if self.frames.is_empty() {
            return None;
        }
        let mut data = Vec::with_capacity(self.estimated_size);
        let mut number = 0u32;
        while number <= self.last_frame_number as u32 {
            match self.position_of(number as u16) {
                Some(position) => data.extend_from_slice(self.frames[position].data.as_slice()),
                None => return None,
            }
            number += 1;
        }
        Some(data)
    }
}
