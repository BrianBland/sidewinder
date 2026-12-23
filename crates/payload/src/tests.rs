use crate::vectors::BLOCKS;
use crate::vectors::CHAIN_ID;
use crate::vectors::GOSSIP;
use crate::vectors::MUTANTS;
use crate::vectors::REFERENCE_ENVELOPES;
use crate::vectors::REFERENCE_SIGNING_HASH;
use crate::Envelope;
use crate::Error;
use crate::Limits;
use crate::Payload;
use crate::Version;

fn hex_digit(character: u8) -> u8 {
    if character >= 0x30 && character <= 0x39 {
        return character - 0x30;
    }
    character - 0x61 + 10
}

fn unhex(text: &str) -> Vec<u8> {
    unhex_ascii(text.as_bytes())
}

fn unhex_ascii(digits: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(digits.len() / 2);
    let mut i: usize = 0;
    while i + 1 < digits.len() {
        out.push((hex_digit(digits[i]) << 4) | hex_digit(digits[i + 1]));
        i += 2;
    }
    out
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    let bytes = unhex(text);
    assert_eq!(bytes.len(), N);
    let mut out = [0u8; N];
    let mut i: usize = 0;
    while i < N {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

fn optional_word(text: Option<&str>) -> Option<[u8; 32]> {
    match text {
        Some(text) => Some(array::<32>(text)),
        None => None,
    }
}

fn version_of(number: u8) -> Version {
    Version::from_topic_index(number - 1).unwrap()
}

fn error_name(error: Error) -> String {
    match error {
        Error::Ssz(inner) => format!("Ssz({:?})", inner),
        other => format!("{:?}", other),
    }
}

fn placeholder_beacon_root(version: Version) -> Option<[u8; 32]> {
    if version.has_parent_beacon_block_root() {
        Some([0u8; 32])
    } else {
        None
    }
}

fn payload_verdict(version: Version, raw: &[u8], da_footprint_active: bool) -> Result<(), Error> {
    let payload = Payload::decode(version, raw)?;
    payload.check_version_rules(da_footprint_active)?;
    payload.check_block_hash(placeholder_beacon_root(version))
}

fn gossip_verdict(version: Version, compressed: &[u8], chain_id: u64, signer: &[u8; 20]) -> Result<(), Error> {
    let mut plain: Vec<u8> = Vec::new();
    crate::decompress(compressed, &mut plain)?;
    let envelope = Envelope::decode(version, plain.as_slice())?;
    envelope.validate(chain_id, signer, true)
}

#[test]
fn constants_match_oracle_values() {
    assert_eq!(crate::EMPTY_OMMERS_HASH, array::<32>(crate::vectors::EMPTY_OMMERS_HASH));
    assert_eq!(crate::EMPTY_TRIE_ROOT, array::<32>(crate::vectors::EMPTY_TRIE_ROOT));
    assert_eq!(crate::EMPTY_REQUESTS_HASH, array::<32>(crate::vectors::EMPTY_REQUESTS_HASH));
    assert_eq!(crate::EMPTY_TRIE_ROOT, types::ordered_trie_root(&[]));
    assert_eq!(crate::EMPTY_REQUESTS_HASH, sha256::sha256(&[]));
}

#[test]
fn mainnet_payloads_reproduce_node_block_hash() {
    for case in BLOCKS {
        let version = version_of(case.version);
        let raw = unhex_ascii(case.ssz);
        let payload = Payload::decode(version, raw.as_slice()).unwrap();
        let beacon_root = optional_word(case.parent_beacon_block_root);
        assert_eq!(payload.block_number(), case.number);
        assert_eq!(payload.transaction_count(), case.transaction_count);
        let last = payload.transaction(case.transaction_count - 1).unwrap();
        assert_eq!(keccak::keccak256(last), array::<32>(case.last_transaction_hash));
        assert_eq!(payload.transactions_root(), array::<32>(case.transactions_root));
        let transactions: Vec<&[u8]> = (0..payload.transaction_count()).filter_map(|index| payload.transaction(index)).collect();
        assert_eq!(payload.transactions_root_over(types::ordered_leaves(transactions.as_slice()).as_slice()), array::<32>(case.transactions_root));
        let header = payload.to_header(beacon_root).unwrap();
        assert_eq!(header.withdrawals_root, optional_word(case.withdrawals_root));
        assert_eq!(header.requests_hash, optional_word(case.requests_hash));
        assert_eq!(header.hash(), array::<32>(case.block_hash));
        assert_eq!(payload.block_hash(), array::<32>(case.block_hash));
        assert_eq!(payload.check_block_hash(beacon_root), Ok(()));
    }
}

#[test]
fn beacon_root_presence_is_enforced_per_version() {
    for case in BLOCKS {
        let version = version_of(case.version);
        let raw = unhex_ascii(case.ssz);
        let payload = Payload::decode(version, raw.as_slice()).unwrap();
        match optional_word(case.parent_beacon_block_root) {
            Some(root) => {
                assert_eq!(payload.check_block_hash(None), Err(Error::MissingParentBeaconBlockRoot));
                let mut other = root;
                other[31] ^= 1;
                assert_eq!(payload.check_block_hash(Some(other)), Err(Error::BlockHashMismatch));
            }
            None => {
                assert_eq!(
                    payload.check_block_hash(Some([0u8; 32])),
                    Err(Error::UnexpectedParentBeaconBlockRoot)
                );
            }
        }
    }
}

#[test]
fn headers_reencode_to_generator_bytes() {
    for case in BLOCKS {
        let version = version_of(case.version);
        let raw = unhex_ascii(case.ssz);
        let payload = Payload::decode(version, raw.as_slice()).unwrap();
        let header = payload.to_header(optional_word(case.parent_beacon_block_root)).unwrap();
        let mut transactions: Vec<&[u8]> = Vec::new();
        payload.transactions().collect(&mut transactions);
        let mut again: Vec<u8> = Vec::new();
        crate::encode_payload(version, &header, &payload.block_hash(), transactions.as_slice(), &mut again).unwrap();
        assert_eq!(again, raw);
        let wrong = if case.version == 4 { Version::V3 } else { Version::V4 };
        let mut rejected: Vec<u8> = Vec::new();
        assert_eq!(
            crate::encode_payload(wrong, &header, &payload.block_hash(), transactions.as_slice(), &mut rejected),
            Err(Error::HeaderShapeMismatch)
        );
    }
}

#[test]
fn hash_tree_roots_match_reference_merkleizer() {
    for case in BLOCKS {
        let raw = unhex_ascii(case.ssz);
        let payload = Payload::decode(version_of(case.version), raw.as_slice()).unwrap();
        assert_eq!(crate::hash_tree_root(&payload), Some(array::<32>(case.hash_tree_root)));
    }
}

#[test]
fn ethereum_payload_matches_beacon_proven_root_and_execution_roots() {
    let raw = unhex(crate::vectors::L1_PAYLOAD_SSZ);
    assert_eq!(
        Payload::decode(Version::V3, raw.as_slice()).err(),
        Some(Error::Ssz(ssz::Error::TooManyItems))
    );
    let limits = Limits { max_extra_data_bytes: 32, max_transactions: 1 << 20, max_withdrawals: 16 };
    let payload = Payload::decode_with_limits(Version::V3, raw.as_slice(), &limits).unwrap();
    assert_eq!(
        crate::hash_tree_root(&payload),
        Some(array::<32>(crate::vectors::L1_PAYLOAD_HASH_TREE_ROOT))
    );
    assert_eq!(payload.transactions_root(), array::<32>(crate::vectors::L1_TRANSACTIONS_TRIE_ROOT));
    assert_eq!(
        payload.withdrawals_trie_root(),
        Some(array::<32>(crate::vectors::L1_WITHDRAWALS_TRIE_ROOT))
    );
    assert_eq!(payload.withdrawal_count(), crate::vectors::L1_WITHDRAWAL_COUNT);
    let first = payload.withdrawal(0).unwrap();
    let expected = crate::vectors::L1_FIRST_WITHDRAWAL;
    assert_eq!(first.index, expected.0);
    assert_eq!(first.validator_index, expected.1);
    assert_eq!(first.address, array::<20>(expected.2));
    assert_eq!(first.amount, expected.3);
    assert_eq!(payload.withdrawal(crate::vectors::L1_WITHDRAWAL_COUNT), None);
}

#[test]
fn signed_gossip_envelopes_validate_against_test_signer() {
    let signer = array::<20>(crate::vectors::TEST_SIGNER);
    for case in GOSSIP {
        let version = version_of(case.version);
        let compressed = unhex_ascii(case.compressed);
        let mut plain: Vec<u8> = Vec::new();
        crate::decompress(compressed.as_slice(), &mut plain).unwrap();
        let envelope = Envelope::decode(version, plain.as_slice()).unwrap();
        assert_eq!(envelope.signing_hash(CHAIN_ID), array::<32>(case.signing_hash));
        assert_eq!(envelope.signature.recovery_id, case.recovery_byte % 27);
        assert_eq!(envelope.recover_signer(CHAIN_ID), Some(signer));
        assert_eq!(envelope.payload.block_hash(), array::<32>(case.block_hash));
        assert_eq!(envelope.check_block_hash(), Ok(()));
        assert_eq!(envelope.validate(CHAIN_ID, &signer, false), Ok(()));
        assert_eq!(
            envelope.validate(CHAIN_ID, &crate::BASE_MAINNET_UNSAFE_BLOCK_SIGNER, false),
            Err(Error::WrongSigner)
        );
        assert_eq!(envelope.validate(CHAIN_ID + 1, &signer, false), Err(Error::WrongSigner));

        let mut signature = [0u8; 65];
        let mut index: usize = 0;
        while index < 65 {
            signature[index] = plain[index];
            index += 1;
        }
        let mut rebuilt: Vec<u8> = Vec::new();
        crate::encode_envelope(
            version,
            &signature,
            envelope.parent_beacon_block_root,
            envelope.payload.raw(),
            &mut rebuilt,
        )
        .unwrap();
        assert_eq!(rebuilt, plain);
        let mut recompressed: Vec<u8> = Vec::new();
        crate::compress_envelope(rebuilt.as_slice(), &mut recompressed).unwrap();
        assert_eq!(gossip_verdict(version, recompressed.as_slice(), CHAIN_ID, &signer), Ok(()));
    }
}

#[test]
fn every_sampled_bit_flip_in_a_signed_envelope_is_rejected() {
    let signer = array::<20>(crate::vectors::TEST_SIGNER);
    for case in GOSSIP {
        if case.version > 2 {
            continue;
        }
        let version = version_of(case.version);
        let compressed = unhex_ascii(case.compressed);
        let mut plain: Vec<u8> = Vec::new();
        crate::decompress(compressed.as_slice(), &mut plain).unwrap();
        let mut at: usize = 0;
        while at < plain.len() {
            let mut mutated = plain.clone();
            mutated[at] ^= 1 << (at % 8);
            let verdict = match Envelope::decode(version, mutated.as_slice()) {
                Ok(envelope) => envelope.validate(CHAIN_ID, &signer, true),
                Err(error) => Err(error),
            };
            assert!(verdict.is_err());
            at += if at < 70 { 1 } else { 13 };
        }
    }
}

#[test]
fn every_truncation_fails_decode_or_block_hash() {
    for case in BLOCKS {
        if case.version > 2 {
            continue;
        }
        let version = version_of(case.version);
        let raw = unhex_ascii(case.ssz);
        let mut len: usize = 0;
        while len < raw.len() {
            assert!(payload_verdict(version, &raw.as_slice()[0..len], true).is_err());
            len += 1;
        }
        assert_eq!(payload_verdict(version, raw.as_slice(), true), Ok(()));
    }
}

#[test]
fn reference_client_envelopes_decode_and_recover_the_same_signers() {
    for case in REFERENCE_ENVELOPES {
        let compressed = unhex_ascii(case.compressed);
        let mut plain: Vec<u8> = Vec::new();
        crate::decompress(compressed.as_slice(), &mut plain).unwrap();
        let envelope = Envelope::decode(version_of(case.version), plain.as_slice()).unwrap();
        assert_eq!(envelope.payload.timestamp(), case.timestamp);
        for expected in case.signers {
            assert_eq!(envelope.recover_signer(expected.0), Some(array::<20>(expected.1)));
        }
    }
}

#[test]
fn signing_hash_matches_reference_client_vector() {
    let case = REFERENCE_SIGNING_HASH;
    let payload_hash = keccak::keccak256(unhex(case.0).as_slice());
    assert_eq!(crate::signing_hash(case.1, &payload_hash), array::<32>(case.2));
}

#[test]
fn snappy_size_cap_applies_to_declared_length() {
    let mut plain: Vec<u8> = Vec::new();
    let oversized = unhex(crate::vectors::OVERSIZED_SNAPPY);
    assert_eq!(crate::decompress(oversized.as_slice(), &mut plain), Err(Error::DecompressedTooLarge));
    let largest = unhex(crate::vectors::LARGEST_DECLARED_SNAPPY);
    match crate::decompress(largest.as_slice(), &mut plain) {
        Err(Error::Snappy(_)) => {}
        other => panic!("{:?}", other),
    }
}

#[test]
fn short_envelopes_and_bad_recovery_bytes_are_rejected() {
    let case = &GOSSIP[0];
    let compressed = unhex_ascii(case.compressed);
    let mut plain: Vec<u8> = Vec::new();
    crate::decompress(compressed.as_slice(), &mut plain).unwrap();
    assert_eq!(Envelope::decode(Version::V1, &plain.as_slice()[0..65]).err(), Some(Error::EnvelopeTooShort));
    assert_eq!(Envelope::decode(Version::V3, &plain.as_slice()[0..97]).err(), Some(Error::EnvelopeTooShort));
    assert_eq!(
        Envelope::decode(Version::V1, &plain.as_slice()[0..66]).err(),
        Some(Error::Ssz(ssz::Error::Truncated))
    );
    for value in [2u8, 26, 29, 34] {
        let mut mutated = plain.clone();
        mutated[64] = value;
        assert_eq!(Envelope::decode(Version::V1, mutated.as_slice()).err(), Some(Error::InvalidSignatureV));
    }
    let signer = array::<20>(crate::vectors::TEST_SIGNER);
    for value in [case.recovery_byte + 27, case.recovery_byte + 35, case.recovery_byte + 37] {
        let mut mutated = plain.clone();
        mutated[64] = value;
        let envelope = Envelope::decode(Version::V1, mutated.as_slice()).unwrap();
        assert_eq!(envelope.recover_signer(CHAIN_ID), Some(signer));
    }
}

#[test]
fn mutated_payloads_get_expected_verdicts() {
    for case in MUTANTS {
        let raw = unhex_ascii(case.ssz);
        let verdict = match payload_verdict(version_of(case.version), raw.as_slice(), false) {
            Ok(()) => String::from("Ok"),
            Err(error) => error_name(error),
        };
        assert_eq!(verdict.as_str(), case.verdict);
    }
}

#[test]
fn topics_round_trip_and_reject_other_chains() {
    let mut name: Vec<u8> = Vec::new();
    crate::topic(Version::V4, crate::BASE_MAINNET_CHAIN_ID, &mut name);
    assert_eq!(name.as_slice(), "/optimism/8453/3/blocks".as_bytes());
    assert_eq!(crate::topic_version(name.as_slice(), 8453), Some(Version::V4));
    assert_eq!(crate::topic_version(name.as_slice(), 84532), None);
    assert_eq!(crate::topic_version("/optimism/8453/0/blocks".as_bytes(), 8453), Some(Version::V1));
    assert_eq!(crate::topic_version("/optimism/8453/4/blocks".as_bytes(), 8453), None);
    assert_eq!(crate::topic_version("/optimism/8453/3/blocks/".as_bytes(), 8453), None);
}
