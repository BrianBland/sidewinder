use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

pub struct Cast {
    purposes: Vec<u64>,
    ran: Vec<AtomicU64>,
}

pub fn purpose_of(raw: &[u8]) -> u64 {
    let Some((to, selector)) = types::purpose_of(raw) else { return 0 };
    let mut low = [0u8; 8];
    low.copy_from_slice(&to[12..20]);
    (u64::from_le_bytes(low) ^ ((u32::from_le_bytes(selector) as u64) << 24)) | 1
}

impl Cast {
    pub fn new(purposes: Vec<u64>) -> Cast {
        let ran = (0..purposes.len() / 64 + 1).map(|_| AtomicU64::new(0)).collect();
        Cast { purposes, ran }
    }

    pub fn purpose(&self, version: u32) -> u64 {
        version.checked_sub(1).and_then(|tx| self.purposes.get(tx as usize)).copied().unwrap_or(0)
    }

    pub fn awaited(&self, version: u32) -> Option<u64> {
        let purpose = self.purpose(version);
        let ran = self.ran.get(version as usize / 64).is_some_and(|word| (word.load(Ordering::Acquire) >> (version % 64)) & 1 != 0);
        if purpose == 0 || ran { None } else { Some(purpose) }
    }

    pub fn ran(&self, version: u32) {
        if let Some(word) = self.ran.get(version as usize / 64) {
            let _ = word.fetch_or(1 << (version % 64), Ordering::Release);
        }
    }
}
