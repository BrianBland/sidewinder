const PIECE: usize = 1024;
const WORD: usize = 8;
const LOG: u32 = 21;

struct Counts {
    places: Vec<u32>,
}

fn home(word: &[u8]) -> usize {
    let word = word.first_chunk::<WORD>().map_or(0, |word| u64::from_le_bytes(*word));
    word.wrapping_mul(0xcf1b_bcdc_b7a5_6463).wrapping_shr(64u32.saturating_sub(LOG)) as usize
}

impl Counts {
    fn new() -> Counts {
        let mut places = Vec::new();
        places.resize(1usize << LOG, 0);
        Counts { places }
    }

    fn at(&self, home: usize) -> u32 {
        self.places.get(home).copied().unwrap_or(0)
    }

    fn set(&mut self, home: usize, count: u32) {
        if let Some(place) = self.places.get_mut(home) {
            *place = count;
        }
    }

    fn add(&mut self, home: usize) -> u32 {
        let count = self.at(home);
        self.set(home, count.saturating_add(1));
        count
    }

    fn take(&mut self, home: usize) -> u32 {
        let count = self.at(home).saturating_sub(1);
        self.set(home, count);
        count
    }
}

fn richest<'a>(part: &'a [u8], seen: &Counts, inside: &mut Counts) -> (u64, &'a [u8]) {
    let words = PIECE.saturating_sub(WORD).saturating_add(1);
    let (mut worth, mut best, mut start) = (0u64, 0u64, 0usize);
    for (at, word) in part.windows(WORD).enumerate() {
        let new = home(word);
        if inside.add(new) == 0 {
            worth = worth.saturating_add(seen.at(new) as u64);
        }
        if let Some(old) = at.checked_sub(words).and_then(|old| part.get(old..)).map(home).filter(|old| inside.take(*old) == 0) {
            worth = worth.saturating_sub(seen.at(old) as u64);
        }
        if worth > best {
            (best, start) = (worth, at.saturating_add(1).saturating_sub(words));
        }
    }
    for word in part.windows(WORD) {
        inside.set(home(word), 0);
    }
    let rest = part.get(start..).unwrap_or(&[]);
    (best, rest.get(..PIECE).unwrap_or(rest))
}

pub fn choose(samples: &[u8], size: usize) -> Vec<u8> {
    if samples.len() <= size {
        return samples.to_vec();
    }
    let (mut seen, mut inside) = (Counts::new(), Counts::new());
    for word in samples.windows(WORD) {
        seen.add(home(word));
    }
    let part = samples.len().checked_div(size / PIECE).unwrap_or(samples.len()).max(PIECE);
    let mut pieces: Vec<(u64, &[u8])> = Vec::new();
    for some in samples.chunks(part) {
        let (worth, piece) = richest(some, &seen, &mut inside);
        for word in piece.windows(WORD) {
            seen.set(home(word), 0);
        }
        pieces.push((worth, piece));
    }
    pieces.sort_by_key(|piece| piece.0);
    let mut chosen = Vec::with_capacity(size);
    for (_, piece) in pieces {
        chosen.extend_from_slice(piece);
    }
    let over = chosen.len().saturating_sub(size);
    chosen.drain(..over);
    chosen
}
