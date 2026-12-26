pub fn u64_at(bytes: &[u8], at: usize) -> u64 {
    match bytes.get(at..at.saturating_add(8)) {
        Some(part) => u64::from_le_bytes([part[0], part[1], part[2], part[3], part[4], part[5], part[6], part[7]]),
        None => 0,
    }
}

pub fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    if let Some(part) = bytes.get_mut(at..at.saturating_add(8)) {
        part.copy_from_slice(&value.to_le_bytes());
    }
}

pub fn root_at(bytes: &[u8], at: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Some(part) = bytes.get(at..at.saturating_add(32)) {
        out.copy_from_slice(part);
    }
    out
}

pub fn key_at(bytes: &[u8], at: usize) -> [u8; 48] {
    let mut out = [0u8; 48];
    if let Some(part) = bytes.get(at..at.saturating_add(48)) {
        out.copy_from_slice(part);
    }
    out
}

pub fn signature_at(bytes: &[u8], at: usize) -> [u8; 96] {
    let mut out = [0u8; 96];
    if let Some(part) = bytes.get(at..at.saturating_add(96)) {
        out.copy_from_slice(part);
    }
    out
}

pub fn address_at(bytes: &[u8], at: usize) -> [u8; 20] {
    let mut out = [0u8; 20];
    if let Some(part) = bytes.get(at..at.saturating_add(20)) {
        out.copy_from_slice(part);
    }
    out
}

pub fn version_at(bytes: &[u8], at: usize) -> [u8; 4] {
    let mut out = [0u8; 4];
    if let Some(part) = bytes.get(at..at.saturating_add(4)) {
        out.copy_from_slice(part);
    }
    out
}

pub fn number_chunk(value: u64) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    chunk[..8].copy_from_slice(&value.to_le_bytes());
    chunk
}

pub fn depth_for(limit: u64) -> u32 {
    let mut depth: u32 = 0;
    while depth < 64 && (1u64 << depth) < limit {
        depth += 1;
    }
    depth
}
