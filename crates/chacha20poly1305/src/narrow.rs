pub(crate) use crate::chacha20::{fill_block as fill, BLOCK_BYTES as PAD_BYTES};

pub(crate) fn mix_whole(_state: &mut [u32; 16], _data: &mut [u8]) -> usize {
    0
}
