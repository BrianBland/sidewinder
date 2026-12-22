use crate::header::parse_header;
use crate::rule_vectors::HEADERS;
use crate::rules::header_fault;
use crate::rules::HeaderFault;
use crate::ExecHeader;

fn pair() -> (ExecHeader, ExecHeader, Vec<u8>) {
    (parse_header(HEADERS[0]).unwrap(), parse_header(HEADERS[1]).unwrap(), HEADERS[1].to_vec())
}

fn judge(parent: &ExecHeader, header: &ExecHeader, raw: &[u8]) -> Option<HeaderFault> {
    header_fault(&chainspec::BASE_MAINNET, parent, header, raw)
}

fn find_last(raw: &[u8], wanted: &[u8]) -> usize {
    let mut at: usize = raw.len() - wanted.len();
    while &raw[at..at + wanted.len()] != wanted {
        at -= 1;
    }
    at
}

#[test]
fn mainnet_headers_in_a_row_keep_every_rule() {
    assert!(HEADERS.len() > 8);
    let mut index: usize = 1;
    while index < HEADERS.len() {
        let parent = parse_header(HEADERS[index - 1]).unwrap();
        let header = parse_header(HEADERS[index]).unwrap();
        assert!(judge(&parent, &header, HEADERS[index]).is_none());
        index += 1;
    }
}

#[test]
fn each_broken_rule_is_named() {
    let (parent, header, raw) = pair();
    let mut wrong = header.clone();
    wrong.number += 1;
    assert!(judge(&parent, &wrong, &raw) == Some(HeaderFault::Number));
    wrong = header.clone();
    wrong.timestamp = parent.timestamp - 1;
    assert!(judge(&parent, &wrong, &raw) == Some(HeaderFault::Timestamp));
    wrong.timestamp = 1;
    assert!(judge(&parent, &wrong, &raw) == Some(HeaderFault::Timestamp));
    wrong = header.clone();
    wrong.gas_used = wrong.gas_limit + 1;
    assert!(judge(&parent, &wrong, &raw) == Some(HeaderFault::GasUsed));
    wrong = header.clone();
    wrong.base_fee = u256::U256::from_u64(wrong.base_fee.low_u64() + 1);
    assert!(judge(&parent, &wrong, &raw) == Some(HeaderFault::BaseFee));
    wrong = header.clone();
    wrong.extra_data = vec![0u8; 33];
    assert!(judge(&parent, &wrong, &raw) == Some(HeaderFault::ExtraData));
    let mut above = parent.clone();
    above.extra_data = Vec::new();
    assert!(judge(&above, &header, &raw) == Some(HeaderFault::BaseFee));
    let mut above = parent.clone();
    above.number = u64::MAX;
    assert!(judge(&above, &header, &raw) == Some(HeaderFault::Number));
}

#[test]
fn fields_no_executor_reads_are_checked_in_the_encoding() {
    let (parent, header, raw) = pair();
    let mut wrong = raw.clone();
    let requests = wrong.len() - 1;
    wrong[requests] ^= 1;
    assert!(judge(&parent, &header, &wrong) == Some(HeaderFault::Requests));
    let mut wrong = raw.clone();
    wrong[3 + 33 + 1] ^= 1;
    assert!(judge(&parent, &header, &wrong) == Some(HeaderFault::ProofOfWork));
    let mut wrong = raw.clone();
    let nonce = find_last(&wrong, &[0x88, 0, 0, 0, 0, 0, 0, 0, 0]);
    wrong[nonce + 8] = 1;
    assert!(judge(&parent, &header, &wrong) == Some(HeaderFault::ProofOfWork));
    let mut wrong = raw.clone();
    let beacon = wrong.len() - 66;
    assert!(wrong[beacon] == 0xa0 && wrong[beacon - 1] == 0x80);
    wrong[beacon - 1] = 0x01;
    assert!(judge(&parent, &header, &wrong) == Some(HeaderFault::BlobGas));
    assert!(judge(&parent, &header, &raw[0..raw.len() - 1]) == Some(HeaderFault::Undecodable));
    let mut short: Vec<u8> = vec![0xf9, 0, 0];
    short.extend_from_slice(&raw[3..raw.len() - 33]);
    let length = short.len() - 3;
    short[1] = (length >> 8) as u8;
    short[2] = length as u8;
    assert!(judge(&parent, &header, &short) == Some(HeaderFault::MissingField));
    let mut before_isthmus = chainspec::BASE_MAINNET.clone();
    before_isthmus.isthmus_timestamp = u64::MAX;
    assert!(header_fault(&before_isthmus, &parent, &header, &raw) == Some(HeaderFault::MissingField));
    assert!(header_fault(&before_isthmus, &parent, &header, &short) == Some(HeaderFault::Withdrawals));
    let root = find_last(&short, &header.withdrawals_root.unwrap());
    let nothing = keccak::keccak256(&[0x80]);
    short[root..root + 32].copy_from_slice(&nothing);
    assert!(header_fault(&before_isthmus, &parent, &header, &short).is_none());
}
