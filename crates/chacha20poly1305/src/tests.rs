use crate::vectors::{MAC, SEALED, STREAM};
use crate::{chacha20_block, chacha20_xor, open, open_in_place, poly1305, seal, seal_in_place, Poly1305};

fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for index in 0..left.len() {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

fn copy_of(data: &[u8]) -> Vec<u8> {
    let mut copy = Vec::new();
    for index in 0..data.len() {
        copy.push(data[index]);
    }
    copy
}

#[test]
fn stream_matches_openssl() {
    for case in STREAM {
        let mut data = copy_of(case.3);
        chacha20_xor(&case.0, case.1, &case.2, &mut data);
        assert!(same(&data, case.4));
    }
}

#[test]
fn single_block_matches_stream_vectors() {
    for case in STREAM {
        if case.3.len() >= 64 {
            let mut block = [0u8; 64];
            chacha20_block(&case.0, case.1, &case.2, &mut block);
            for index in 0..64 {
                assert!(block[index] ^ case.3[index] == case.4[index]);
            }
        }
    }
}

#[test]
fn mac_matches_openssl() {
    for case in MAC {
        let tag = poly1305(&case.0, case.1);
        assert!(same(&tag, &case.2));
    }
}

#[test]
fn mac_absorbs_uneven_pieces() {
    let steps = [1usize, 2, 3, 5, 15, 16, 17, 31, 33];
    for case in MAC {
        let mut mac = Poly1305::new(&case.0);
        let length = case.1.len();
        let mut at = 0;
        let mut turn = 0;
        while at < length {
            let mut step = steps[turn % steps.len()];
            if step > length - at {
                step = length - at;
            }
            mac.update(&case.1[at..at + step]);
            at += step;
            turn += 1;
        }
        let tag = mac.finish();
        assert!(same(&tag, &case.2));
    }
}

#[test]
fn seal_matches_vectors() {
    for case in SEALED {
        let mut sealed = Vec::new();
        sealed.push(0xa5u8);
        seal(&case.0, &case.1, case.2, case.3, &mut sealed);
        assert!(sealed[0] == 0xa5);
        assert!(same(&sealed[1..sealed.len()], case.4));
    }
}

#[test]
fn open_recovers_vector_plaintexts() {
    for case in SEALED {
        let mut opened = Vec::new();
        opened.push(0x5au8);
        assert!(open(&case.0, &case.1, case.2, case.4, &mut opened).is_ok());
        assert!(opened[0] == 0x5a);
        assert!(same(&opened[1..opened.len()], case.3));
    }
}

#[test]
fn in_place_forms_match_vectors() {
    for case in SEALED {
        let length = case.3.len();
        let mut data = copy_of(case.3);
        let tag = seal_in_place(&case.0, &case.1, case.2, &mut data);
        assert!(same(&data, &case.4[0..length]));
        assert!(same(&tag, &case.4[length..length + 16]));
        assert!(open_in_place(&case.0, &case.1, case.2, &mut data, &tag).is_ok());
        assert!(same(&data, case.3));
        let mut wrong = tag;
        wrong[15] ^= 0x80;
        let mut again = copy_of(&case.4[0..length]);
        assert!(open_in_place(&case.0, &case.1, case.2, &mut again, &wrong).is_err());
        assert!(same(&again, &case.4[0..length]));
    }
}

#[test]
fn open_rejects_every_single_bit_change() {
    for case in SEALED {
        if case.4.len() > 150 {
            continue;
        }
        for position in 0..case.4.len() {
            for bit in 0..8u32 {
                let mut forged = copy_of(case.4);
                forged[position] ^= 1u8 << bit;
                let mut opened = Vec::new();
                assert!(open(&case.0, &case.1, case.2, &forged, &mut opened).is_err());
                assert!(opened.len() == 0);
            }
        }
    }
}

#[test]
fn open_rejects_changed_context() {
    for case in SEALED {
        let mut opened = Vec::new();
        let mut key = case.0;
        key[31] ^= 1;
        assert!(open(&key, &case.1, case.2, case.4, &mut opened).is_err());
        let mut nonce = case.1;
        nonce[0] ^= 1;
        assert!(open(&case.0, &nonce, case.2, case.4, &mut opened).is_err());
        let mut aad = copy_of(case.2);
        aad.push(0);
        assert!(open(&case.0, &case.1, &aad, case.4, &mut opened).is_err());
        if case.2.len() > 0 {
            let mut flipped = copy_of(case.2);
            flipped[0] ^= 1;
            assert!(open(&case.0, &case.1, &flipped, case.4, &mut opened).is_err());
            assert!(open(&case.0, &case.1, &case.2[0..case.2.len() - 1], case.4, &mut opened).is_err());
        }
        assert!(opened.len() == 0);
    }
}

#[test]
fn open_rejects_truncation() {
    for case in SEALED {
        let mut opened = Vec::new();
        let mut length = 0;
        while length < case.4.len() && length < 40 {
            assert!(open(&case.0, &case.1, case.2, &case.4[0..length], &mut opened).is_err());
            length += 1;
        }
        assert!(open(&case.0, &case.1, case.2, &case.4[0..case.4.len() - 1], &mut opened).is_err());
        assert!(opened.len() == 0);
    }
}
