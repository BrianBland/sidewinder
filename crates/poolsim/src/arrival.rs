#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArrivalModel {
    pub seed: u64,
    pub slot_ms: u64,
    pub jitter_ms: u64,
    pub seal_offset_ms: u64,
    pub all_visible: bool,
}

fn mix(value: u64) -> u64 {
    let mut state = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    state ^ (state >> 31)
}

pub fn jitter_ms(model: &ArrivalModel, hash: &[u8; 32]) -> u64 {
    if model.jitter_ms == 0 {
        return 0;
    }
    let mut word: u64 = 0;
    let mut index: usize = 0;
    while index < 8 {
        word = (word << 8) | (hash[index] as u64);
        index += 1;
    }
    mix(word ^ mix(model.seed)) % (model.jitter_ms + 1)
}

pub fn arrival_ms(model: &ArrivalModel, inclusion_timestamp_ms: u64, hash: &[u8; 32]) -> u64 {
    inclusion_timestamp_ms.saturating_sub(model.slot_ms).saturating_sub(jitter_ms(model, hash))
}

pub fn visible_until_ms(model: &ArrivalModel, build_timestamp_ms: u64) -> u64 {
    if model.all_visible {
        return 0xffff_ffff_ffff_ffff;
    }
    build_timestamp_ms.saturating_sub(model.slot_ms).saturating_add(model.seal_offset_ms)
}
