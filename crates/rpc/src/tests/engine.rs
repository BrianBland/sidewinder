use super::engine_vectors::{
    ALLOY_V3_PAYLOADS, ATTRIBUTES, BASE_ENVELOPES, BLOCKS, FORKCHOICE_PARAMS, FORKCHOICE_RESULTS, FORKCHOICE_STATE,
    NEW_PAYLOAD_MUTANTS, OP_GETH_PARITY_CASES, PAYLOAD_STATUSES, SMALL_NEW_PAYLOAD_PARAMS,
};
use super::{asked_with, text};
use crate::answer::render;
use crate::engine::{
    check_attributes, decode_execution_payload, decode_forkchoice_updated, decode_new_payload, payload_id, write_base_envelope, write_status,
    AttributeForks, EnvelopeVersion, PayloadAttributes, PayloadStatus, Status,
};
use crate::params::{fixed, quantity_word, Wrong};
use http::Scope;
use crate::{Answer, Request};
use json::{Document, Value, Writer};
use payload::Version;

fn payload_version(number: u8) -> Version {
    if number == 3 {
        return Version::V3;
    }
    Version::V4
}

fn envelope_version(number: u8) -> EnvelopeVersion {
    if number == 3 {
        return EnvelopeVersion::V3;
    }
    if number == 4 {
        return EnvelopeVersion::V4;
    }
    EnvelopeVersion::V5
}

fn find(text: &[u8], needle: &[u8]) -> Option<usize> {
    let mut start: usize = 0;
    while start + needle.len() <= text.len() {
        if &text[start..start + needle.len()] == needle {
            return Some(start);
        }
        start += 1;
    }
    None
}

fn flip_last_digit_of(text: &[u8], key: &[u8], list: bool) -> Option<Vec<u8>> {
    let mut needle: Vec<u8> = Vec::new();
    needle.push(b'"');
    needle.extend_from_slice(key);
    needle.extend_from_slice(if list { b"\":[\"0x".as_slice() } else { b"\":\"0x".as_slice() });
    let at = find(text, needle.as_slice())?;
    let mut end = at + needle.len();
    while text[end] != b'"' {
        end += 1;
    }
    if end == at + needle.len() {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(text);
    out[end - 1] = if text[end - 1] == b'0' { b'1' } else { b'0' };
    Some(out)
}

#[test]
fn mainnet_blocks_decode_reproduce_block_hash_and_reencode_exactly() {
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        let (version, params, block_hash, parent_beacon_block_root, transactions_root, transaction_count) = BLOCKS[index];
        let document = Document::parse(params).unwrap();
        let request = decode_new_payload(Some(document.root()), payload_version(version)).unwrap();
        assert!(request.parent_beacon_block_root == parent_beacon_block_root);
        assert!(request.check_block_hash() == Ok(()));
        let view = request.payload().unwrap();
        assert!(view.block_hash() == block_hash);
        assert!(view.transaction_count() == transaction_count);
        let header = view.to_header(Some(parent_beacon_block_root)).unwrap();
        assert!(header.transactions_root == transactions_root);
        assert!(header.hash() == block_hash);
        let written = payload_of(request.ssz.as_slice(), envelope_version(version));
        assert!(document.root().index(0).unwrap().raw() == written);
        index += 1;
    }
}

#[test]
fn any_changed_header_field_or_transaction_breaks_the_block_hash() {
    let keys: [&[u8]; 16] = [
        b"parentHash",
        b"feeRecipient",
        b"stateRoot",
        b"receiptsRoot",
        b"logsBloom",
        b"prevRandao",
        b"blockNumber",
        b"gasLimit",
        b"gasUsed",
        b"timestamp",
        b"extraData",
        b"baseFeePerGas",
        b"blobGasUsed",
        b"excessBlobGas",
        b"withdrawalsRoot",
        b"transactions",
    ];
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        let (version, params, _, parent_beacon_block_root, _, _) = BLOCKS[index];
        let mut tested: usize = 0;
        let mut key: usize = 0;
        while key < keys.len() {
            match flip_last_digit_of(params, keys[key], key == 15) {
                Some(mutated) => {
                    let document = Document::parse(mutated.as_slice()).unwrap();
                    let request = decode_new_payload(Some(document.root()), payload_version(version)).unwrap();
                    assert!(request.check_block_hash() == Err(payload::Error::BlockHashMismatch));
                    tested += 1;
                }
                None => {}
            }
            key += 1;
        }
        assert!(tested >= 13);
        let document = Document::parse(params).unwrap();
        let mut request = decode_new_payload(Some(document.root()), payload_version(version)).unwrap();
        request.parent_beacon_block_root[31] = parent_beacon_block_root[31] ^ 1;
        assert!(request.check_block_hash() == Err(payload::Error::BlockHashMismatch));
        index += 1;
    }
}

fn rewritten(envelope: Value, version: EnvelopeVersion) -> Vec<u8> {
    let member = |name: &[u8]| envelope.get(name);
    let ssz = decode_execution_payload(member(b"executionPayload"), version.payload_version()).unwrap();
    let root = member(b"parentBeaconBlockRoot").map_or([0; 32], |root| fixed(Some(root)).unwrap());
    let mut writer = Writer::new();
    write_base_envelope(&mut writer, version, ssz.as_slice(), quantity_word(member(b"blockValue")).unwrap(), root).unwrap();
    writer.into_bytes()
}

#[test]
fn base_reference_envelopes_reserialize_byte_for_byte() {
    for (version, text) in BASE_ENVELOPES.iter().copied() {
        let document = Document::parse(text).unwrap();
        let expected = std::str::from_utf8(text).unwrap().replace("[\"0xdeadbeef\"]", "[]");
        assert!(rewritten(document.root(), envelope_version(version)) == expected.into_bytes());
    }
}

fn payload_of(ssz: &[u8], version: EnvelopeVersion) -> Vec<u8> {
    let mut writer = Writer::new();
    write_base_envelope(&mut writer, version, ssz, [0; 32], [0; 32]).unwrap();
    let envelope = writer.into_bytes();
    let document = Document::parse(&envelope).unwrap();
    document.root().get(b"executionPayload").unwrap().raw().to_vec()
}

#[test]
fn alloy_v3_payload_fixtures_reserialize_byte_for_byte() {
    for (text, verdict) in ALLOY_V3_PAYLOADS.iter().copied() {
        let document = Document::parse(text).unwrap();
        match decode_execution_payload(Some(document.root()), Version::V3) {
            Ok(ssz) => assert!(verdict == 0 && payload_of(&ssz, EnvelopeVersion::V3) == text),
            Err(wrong) => assert!(verdict != 0 && wrong == Wrong::Params),
        }
    }
}

#[test]
fn malformed_new_payload_params_are_rejected() {
    let document = Document::parse(SMALL_NEW_PAYLOAD_PARAMS).unwrap();
    assert!(decode_new_payload(Some(document.root()), Version::V4).is_ok());
    assert!(decode_new_payload(Some(document.root()), Version::V3).is_err());
    assert!(decode_new_payload(Some(document.root()), Version::V2).is_err());
    for text in NEW_PAYLOAD_MUTANTS.iter().copied() {
        let mutated = Document::parse(text).unwrap();
        assert!(decode_new_payload(Some(mutated.root()), Version::V4).is_err());
    }
}

fn status_in(value: Value) -> PayloadStatus {
    let status = match value.get(b"status").unwrap().as_str_raw().unwrap() {
        b"VALID" => Status::Valid,
        b"INVALID" => Status::Invalid,
        b"SYNCING" => Status::Syncing,
        b"ACCEPTED" => Status::Accepted,
        _ => panic!("status"),
    };
    let present = |key: &[u8]| value.get(key).filter(|value| !value.is_null());
    let latest_valid_hash = present(b"latestValidHash").map(|hash| fixed(Some(hash)).unwrap());
    let validation_error = present(b"validationError").map(|error| {
        let mut message: Vec<u8> = Vec::new();
        assert!(error.unescape_into(&mut message));
        String::from_utf8(message).unwrap()
    });
    PayloadStatus { status, latest_valid_hash, validation_error }
}

#[test]
fn payload_status_matches_alloy_canonical_form() {
    for (text, canonical) in PAYLOAD_STATUSES.iter().copied() {
        let document = Document::parse(text).unwrap();
        let mut writer = Writer::new();
        write_status(&mut writer, &status_in(document.root()));
        assert!(writer.as_slice() == canonical);
    }
}

#[test]
fn forkchoice_results_are_written_as_the_reference_does() {
    for result in FORKCHOICE_RESULTS.iter().copied() {
        let document = Document::parse(result).unwrap();
        let status = status_in(document.root().get(b"payloadStatus").unwrap());
        let id = document.root().get(b"payloadId").filter(|id| !id.is_null()).map(|id| fixed(Some(id)).unwrap());
        let written = text(render(b"1", Answer::Forkchoice(status, id)));
        let answer = Document::parse(&written).unwrap();
        assert!(answer.root().get(b"result").unwrap().raw() == result);
    }
}

fn attributes_in(value: Value) -> PayloadAttributes {
    crate::engine::attributes::payload_attributes(Some(value)).unwrap()
}

#[test]
fn payload_attributes_hash_to_reference_payload_ids() {
    let mut index: usize = 0;
    while index < ATTRIBUTES.len() {
        let (text, parent, version, expected) = ATTRIBUTES[index];
        let document = Document::parse(text).unwrap();
        let attributes = attributes_in(document.root());
        assert!(payload_id(&parent, &attributes, version) == expected);
        index += 1;
    }
    assert!(OP_GETH_PARITY_CASES == 2);
}

#[test]
fn min_base_fee_accepts_number_and_quantity() {
    let number = Document::parse(
        b"{\"timestamp\":\"0x1\",\"prevRandao\":\"0x0000000000000000000000000000000000000000000000000000000000000000\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"minBaseFee\":255}",
    )
    .unwrap();
    let quantity = Document::parse(
        b"{\"timestamp\":\"0x1\",\"prevRandao\":\"0x0000000000000000000000000000000000000000000000000000000000000000\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"minBaseFee\":\"0xff\"}",
    )
    .unwrap();
    let from_number = attributes_in(number.root());
    let from_quantity = attributes_in(quantity.root());
    assert!(from_number.min_base_fee == Some(255));
    assert!(from_quantity.min_base_fee == Some(255));
}

#[test]
fn forkchoice_params_are_read() {
    let mut index: usize = 0;
    while index < FORKCHOICE_PARAMS.len() {
        let (text, has_attributes) = FORKCHOICE_PARAMS[index];
        let document = Document::parse(text).unwrap();
        let request = decode_forkchoice_updated(Some(document.root())).unwrap();
        assert!(request.state.head_block_hash == FORKCHOICE_STATE.0);
        assert!(request.state.safe_block_hash == FORKCHOICE_STATE.1);
        assert!(request.state.finalized_block_hash == FORKCHOICE_STATE.2);
        assert!(request.attributes.is_some() == has_attributes);
        index += 1;
    }
    let (text, _) = FORKCHOICE_PARAMS[0];
    let state_only = &text[0..text.len() - 6];
    let mut shorter: Vec<u8> = Vec::new();
    shorter.extend_from_slice(state_only);
    shorter.push(b']');
    let document = Document::parse(shorter.as_slice()).unwrap();
    assert!(decode_forkchoice_updated(Some(document.root())).unwrap().attributes.is_none());
    for wrong in [b"[]".as_slice(), b"[null,null]"] {
        assert!(decode_forkchoice_updated(Some(Document::parse(wrong).unwrap().root())).is_err());
    }
}

#[test]
fn a_payload_is_asked_for_by_its_eight_byte_id() {
    let asked = asked_with(Scope::Engine, "engine_getPayloadV4", "[\"0x03d2dae446d2a86a\"]");
    assert!(matches!(asked, Ok(Request::GetPayload { version: EnvelopeVersion::V4, id: [0x03, 0xd2, 0xda, 0xe4, 0x46, 0xd2, 0xa8, 0x6a] })));
    for wrong in ["[\"0x03d2dae446d2a8\"]", "[\"03d2dae446d2a86a\"]", "[1]", "[]"] {
        assert!(asked_with(Scope::Engine, "engine_getPayloadV4", wrong).err() == Some(crate::INVALID_PARAMS));
    }
}

#[test]
fn the_client_names_itself_only_to_a_client_that_does() {
    let ours = "[{\"code\":\"XX\",\"name\":\"x\",\"version\":\"1\",\"commit\":\"0x01020304\"}]";
    assert!(asked_with(Scope::Engine, "engine_getClientVersionV1", &ours.replace("0x01020304", "0x01")).err() == Some(crate::INVALID_PARAMS));
    let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getClientVersionV1\",\"params\":{ours}}}");
    let answer = text(crate::decode_body(Scope::EthereumEngine, body.as_bytes(), 0).answered(usize::MAX, |_| Answer::Null));
    assert!(answer.starts_with(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[{\"code\":\"SW\""));
    assert!(asked_with(Scope::Engine, "engine_exchangeCapabilities", "[[\"a\",1]]").err() == Some(crate::INVALID_PARAMS));
}

#[test]
fn payload_attributes_are_checked_against_the_active_forks() {
    let jovian = AttributeForks { canyon: true, ecotone: true, holocene: true, jovian: true };
    let holocene = AttributeForks { canyon: true, ecotone: true, holocene: true, jovian: false };
    let granite = AttributeForks { canyon: true, ecotone: true, holocene: false, jovian: false };
    let document = Document::parse(ATTRIBUTES[1].0).unwrap();
    let base = attributes_in(document.root());
    let mut full = base.clone();
    full.eip1559_params = Some([0, 0, 0, 0xfa, 0, 0, 0, 6]);
    assert!(check_attributes(&full, jovian) == Ok(()));
    let mut zeroed = full.clone();
    zeroed.eip1559_params = Some([0u8; 8]);
    assert!(check_attributes(&zeroed, jovian) == Ok(()));
    let mut cases: Vec<(PayloadAttributes, AttributeForks, &str)> = Vec::new();
    let mut case = full.clone();
    case.gas_limit = None;
    cases.push((case, jovian, "gasLimit parameter is required"));
    case = full.clone();
    case.eip1559_params = Some([0, 0, 0, 0, 0, 0, 0, 6]);
    cases.push((case, jovian, "eip1559Params cannot have a zero denominator unless elasticity is also zero"));
    case = full.clone();
    case.eip1559_params = None;
    cases.push((case, jovian, "eip1559Params required after holocene"));
    case = full.clone();
    case.min_base_fee = None;
    cases.push((case, jovian, "minBaseFee required after jovian"));
    cases.push((full.clone(), holocene, "minBaseFee not supported prior to jovian"));
    cases.push((full.clone(), granite, "eip1559Params not supported prior to holocene"));
    case = full.clone();
    case.withdrawals = None;
    cases.push((case, jovian, "invalid withdrawals: missing withdrawals after canyon"));
    case = full.clone();
    case.parent_beacon_block_root = None;
    cases.push((case, jovian, "invalid parent beacon block root: missing after ecotone"));
    case = full.clone();
    case.min_base_fee = None;
    case.eip1559_params = None;
    cases.push((case.clone(), AttributeForks { canyon: true, ecotone: false, holocene: false, jovian: false }, "invalid parent beacon block root: present before ecotone"));
    case.parent_beacon_block_root = None;
    cases.push((case, AttributeForks { canyon: false, ecotone: false, holocene: false, jovian: false }, "invalid withdrawals: withdrawals before canyon"));
    let mut index = 0usize;
    while index < cases.len() {
        let (attributes, forks, expected) = &cases[index];
        assert!(check_attributes(attributes, *forks) == Err(*expected), "case {}", index);
        index += 1;
    }
}
