#[path = "tests/rule_vectors.rs"]
mod rule_vectors;

use crate::header::parse_header;
use rule_vectors::HEADERS;
use crate::rules::header_fault;
use crate::rules::HeaderFault;
use crate::ExecHeader;

fn parent() -> ExecHeader {
    parse_header(HEADERS[0]).unwrap()
}

fn verdict(raw: &[u8]) -> Option<HeaderFault> {
    header_fault(&chainspec::BASE_MAINNET, &parent(), raw)
}

fn with_field(raw: &[u8], index: usize, encoded: &[u8]) -> Vec<u8> {
    let list = rlp::decode_exact(raw).unwrap();
    let mut fields = list.items().unwrap();
    let mut payload: Vec<u8> = Vec::new();
    let mut at: usize = 0;
    while let Some(field) = fields.next() {
        payload.extend_from_slice(if at == index { encoded } else { field.unwrap().raw() });
        at += 1;
    }
    assert!(index < at);
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut out, payload.len());
    out.extend_from_slice(&payload);
    out
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut out, bytes);
    out
}

fn number(value: u64) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut out, value);
    out
}

fn longer(raw: &[u8], more: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = rlp::decode_exact(raw).unwrap().payload().to_vec();
    more.iter().for_each(|field| payload.extend_from_slice(field));
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut out, payload.len());
    out.extend_from_slice(&payload);
    out
}

fn cut_to(raw: &[u8], count: usize) -> Vec<u8> {
    let list = rlp::decode_exact(raw).unwrap();
    let mut fields = list.items().unwrap();
    let mut payload: Vec<u8> = Vec::new();
    for _ in 0..count {
        payload.extend_from_slice(fields.next().unwrap().unwrap().raw());
    }
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut out, payload.len());
    out.extend_from_slice(&payload);
    out
}

#[test]
fn mainnet_headers_in_a_row_keep_every_rule() {
    assert!(HEADERS.len() > 8);
    let mut index: usize = 1;
    while index < HEADERS.len() {
        let above = parse_header(HEADERS[index - 1]).unwrap();
        assert!(header_fault(&chainspec::BASE_MAINNET, &above, HEADERS[index]).is_none());
        index += 1;
    }
}

#[test]
fn each_broken_rule_is_named() {
    let raw = HEADERS[1];
    let header = parse_header(raw).unwrap();
    assert!(verdict(&with_field(raw, 8, &number(header.number + 1))) == Some(HeaderFault::Number));
    assert!(verdict(&with_field(raw, 11, &number(parent().timestamp - 1))) == Some(HeaderFault::Timestamp));
    assert!(verdict(&with_field(raw, 11, &number(header.timestamp + 1))) == Some(HeaderFault::Timestamp));
    assert!(verdict(&with_field(raw, 10, &number(header.gas_limit + 1))) == Some(HeaderFault::GasUsed));
    assert!(verdict(&with_field(raw, 15, &number(header.base_fee.low_u64() + 1))) == Some(HeaderFault::BaseFee));
    assert!(verdict(&with_field(raw, 7, &number(1))) == Some(HeaderFault::ProofOfWork));
    assert!(verdict(&with_field(raw, 1, &string(&[7; 32]))) == Some(HeaderFault::ProofOfWork));
    assert!(verdict(&with_field(raw, 14, &string(&[0, 0, 0, 0, 0, 0, 0, 1]))) == Some(HeaderFault::ProofOfWork));
    assert!(verdict(&with_field(raw, 17, &number(header.gas_limit))).is_none());
    assert!(verdict(&with_field(raw, 17, &number(header.gas_limit + 1))) == Some(HeaderFault::BlobGas));
    assert!(verdict(&with_field(raw, 18, &number(1))) == Some(HeaderFault::BlobGas));
    assert!(verdict(&with_field(raw, 20, &string(&[7; 32]))) == Some(HeaderFault::Requests));
    assert!(verdict(&cut_to(raw, 20)) == Some(HeaderFault::Requests));
    assert!(verdict(&longer(raw, &[string(&[7; 32])])) == Some(HeaderFault::Amsterdam));
    assert!(verdict(&longer(raw, &[string(&[7; 32]), number(9)])) == Some(HeaderFault::Amsterdam));
    assert!(verdict(&longer(raw, &[string(&[7; 32]), number(9), number(9)])) == Some(HeaderFault::Undecodable));
    assert!(verdict(&cut_to(raw, 19)) == Some(HeaderFault::BeaconRoot));
    assert!(verdict(&cut_to(raw, 16)) == Some(HeaderFault::Withdrawals));
    assert!(verdict(&cut_to(raw, 14)) == Some(HeaderFault::Undecodable));
    assert!(verdict(&raw[0..raw.len() - 1]) == Some(HeaderFault::Undecodable));
    let mut above = parent();
    above.extra_data = Vec::new();
    assert!(header_fault(&chainspec::BASE_MAINNET, &above, raw) == Some(HeaderFault::BaseFee));
    above = parent();
    above.number = u64::MAX;
    assert!(header_fault(&chainspec::BASE_MAINNET, &above, raw) == Some(HeaderFault::Number));
}

#[test]
fn a_block_has_the_time_that_the_schedule_gives_its_number() {
    let mut second_later = chainspec::BASE_MAINNET.clone();
    second_later.denim_timestamp = second_later.denim_timestamp.map(|start| start + 10);
    assert!(header_fault(&second_later, &parent(), HEADERS[1]) == Some(HeaderFault::Timestamp));
}

#[test]
fn the_fields_a_header_has_follow_from_the_forks() {
    let raw = HEADERS[1];
    let mut before = chainspec::BASE_MAINNET.clone();
    before.isthmus_timestamp = u64::MAX;
    assert!(header_fault(&before, &parent(), raw) == Some(HeaderFault::Withdrawals));
    let empty_list = keccak::keccak256(&[0x80]);
    let old = with_field(&cut_to(raw, 20), 16, &string(&empty_list));
    assert!(header_fault(&before, &parent(), &old).is_none());
    assert!(header_fault(&before, &parent(), &with_field(raw, 16, &string(&empty_list))) == Some(HeaderFault::Requests));
}

#[test]
fn a_header_carries_the_parameters_its_child_is_priced_by() {
    let raw = HEADERS[1];
    let good = parse_header(raw).unwrap().extra_data;
    assert!(good.len() == 17 && verdict(&with_field(raw, 12, &string(&good))).is_none());
    let mut version = good.clone();
    version[0] = 0;
    let mut no_denominator = good.clone();
    no_denominator[1..5].fill(0);
    let mut no_elasticity = good.clone();
    no_elasticity[5..9].fill(0);
    let mut neither = good.clone();
    neither[1..9].fill(0);
    let mut longer = good.clone();
    longer.push(0);
    for wrong in [vec![0u8; 33], Vec::new(), good[0..9].to_vec(), version, no_denominator, no_elasticity, neither, longer] {
        assert!(verdict(&with_field(raw, 12, &string(&wrong))) == Some(HeaderFault::ExtraData), "{:?}", wrong);
    }
}

#[test]
fn only_the_one_encoding_of_a_field_is_a_header() {
    let raw = HEADERS[1];
    assert!(verdict(raw).is_none());
    for (index, wrong) in [(14, string(&[])), (14, string(&[0; 7])), (14, string(&[0; 9])), (7, vec![0u8]), (7, string(&[0, 0])), (4, string(&[])), (4, string(&[7; 31]))] {
        assert!(verdict(&with_field(raw, index, &wrong)).is_some(), "field {}", index);
    }
}

#[test]
fn a_gas_limit_fits_in_63_bits() {
    let raw = HEADERS[1];
    assert!(verdict(&with_field(raw, 9, &string(&(i64::MAX as u64).to_be_bytes()))).is_none());
    assert!(verdict(&with_field(raw, 9, &string(&(1u64 << 63).to_be_bytes()))).is_some());
}
