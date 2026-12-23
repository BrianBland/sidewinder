use crate::{intrinsic_gas, memory_cost, vectors, word_count, Spec};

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

#[test]
fn intrinsic_overflow_boundaries() {
    for &(addresses, slots, authorizations, gas) in vectors::INTRINSIC {
        let price = intrinsic_gas(&Spec::prague(), &[], false, addresses, slots, authorizations);
        assert_eq!(price.standard, gas);
    }
}
