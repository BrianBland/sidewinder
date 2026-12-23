use crate::{memory_cost, vectors, word_count};

#[test]
fn memory_boundaries() {
    for &(words, gas) in vectors::MEMORY {
        assert_eq!(memory_cost(words), gas);
    }
}

#[test]
fn partial_words() {
    for &(bytes, words) in vectors::LENGTHS {
        assert_eq!(word_count(bytes), words);
    }
}
