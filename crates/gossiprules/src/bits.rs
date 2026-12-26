pub fn covers(prior: &[u64], fresh: &[u64]) -> bool {
    if prior.len() != fresh.len() {
        return false;
    }
    let mut at: usize = 0;
    while at < fresh.len() {
        if fresh[at] & !prior[at] != 0 {
            return false;
        }
        at += 1;
    }
    true
}

pub fn flag(words: &[u64], at: u64) -> bool {
    let word = (at / 64) as usize;
    word < words.len() && (words[word] >> (at % 64)) & 1 == 1
}

pub fn raise(words: &mut Vec<u64>, at: u64) {
    let word = (at / 64) as usize;
    while words.len() <= word {
        words.push(0);
    }
    words[word] |= 1u64 << (at % 64);
}
