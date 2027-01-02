pub use ::page::leaf::*;
pub use ::record::entries::{whole_key, word_at};
use ::page::word::{stored_length, unpack};
use u256::U256;

const WIDEST_SKIP: usize = 5;

#[derive(Clone, Copy)]
pub struct Entry<'a> {
    page: &'a [u8],
    size: usize,
    start: usize,
    end: usize,
}

impl<'a> Entry<'a> {
    #[inline(always)]
    pub fn stored(&self) -> Option<&'a [u8]> {
        self.page.get(self.start..self.end)
    }

    #[inline(always)]
    pub fn bytes(&self) -> Option<[u8; 32]> {
        let size = u8::try_from(self.size).ok()?;
        let Some(zeros) = 32u8.checked_sub(size) else { return unpack(size, self.stored()?) };
        let mut word = *self.page.get(self.end.checked_sub(32)?..)?.first_chunk::<32>()?;
        word.iter_mut().zip(0u8..).for_each(|(byte, at)| *byte = if at < zeros { 0 } else { *byte });
        Some(word)
    }

    #[inline(always)]
    pub fn word(&self) -> Option<U256> {
        self.bytes().map(|word| U256::from_be_bytes(&word))
    }
}

pub struct Entries<'a> {
    page: &'a [u8],
    shared: u64,
    own: u64,
    width: usize,
    key: usize,
    size: usize,
    last: usize,
    slots: bool,
    end: usize,
}

impl<'a> Entries<'a> {
    #[inline]
    pub fn of(page: &'a [u8], lower: u64) -> Entries<'a> {
        let (skipped, sizes) = (skip(page).min(WIDEST_SKIP), sizes_start(page));
        let key = if skip(page) > WIDEST_SKIP { page.len() } else { HEADER - skipped };
        let (own, width, slots) = (u64::MAX >> (8 * skipped), 32 - skipped, kind(page) == KIND_SLOT);
        let last = sizes + if slots { count(page) } else { 2 * count(page) };
        Entries { page, shared: lower & !own, own, width, key, size: sizes, last, slots, end: page.len() }
    }

    #[inline(always)]
    fn step(&mut self) -> Option<Entry<'a>> {
        let (size, length) = if self.slots {
            let size = *self.page.get(self.size)?;
            self.size += 1;
            (size as usize, stored_length(size) as usize)
        } else {
            let size = u16::from_le_bytes(*self.page.get(self.size..)?.first_chunk()?) as usize;
            self.size += 2;
            (size, size)
        };
        let end = self.end;
        self.end = end.checked_sub(length)?;
        self.key += self.width;
        Some(Entry { page: self.page, size, start: self.end, end })
    }

    pub fn skip_by(&mut self, entries: usize) -> Option<()> {
        (0..entries).try_for_each(|_| self.step().map(drop))
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = Option<([u8; 32], Entry<'a>)>;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.size >= self.last {
            return None;
        }
        let key = self.page.get(self.key..).and_then(|rest| rest.first_chunk::<32>()).map(|key| {
            let mut key = *key;
            if let Some(first) = key.first_chunk_mut::<8>() {
                *first = (self.shared | u64::from_be_bytes(*first) & self.own).to_be_bytes();
            }
            key
        });
        Some(key.zip(self.step()))
    }
}
