use crate::vectors::{
    ALLOY_V3_PAYLOADS, ATTRIBUTES, BASE_ENVELOPES, BLOCKS, FORKCHOICE_PARAMS, FORKCHOICE_RESULTS, FORKCHOICE_STATE,
    NEW_PAYLOAD_MUTANTS, OP_GETH_PARITY_CASES, PAYLOAD_STATUSES, SMALL_NEW_PAYLOAD_PARAMS,
};
use crate::{
    check_attributes, AttributeForks, decode_client_version, decode_envelope, decode_exchange_capabilities, decode_execution_payload,
    decode_forkchoice_updated, decode_forkchoice_updated_result, decode_get_payload, decode_new_payload,
    decode_payload_attributes, decode_payload_status, payload_id, write_capabilities, write_client_versions,
    write_envelope, write_execution_payload, write_forkchoice_updated_params, write_forkchoice_updated_result,
    write_get_payload_params, write_new_payload_params, write_payload_attributes, write_payload_status, ClientVersion,
    Envelope, EnvelopeVersion, Error, PayloadAttributes, PayloadStatus, CAPABILITIES,
};
use json::{Document, Writer};
use payload::{Payload, Version};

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
        let request = decode_new_payload(document.root(), payload_version(version)).unwrap();
        assert!(request.parent_beacon_block_root == parent_beacon_block_root);
        assert!(request.check_block_hash() == Ok(()));
        let view = request.payload().unwrap();
        assert!(view.block_hash() == block_hash);
        assert!(view.transaction_count() == transaction_count);
        let header = view.to_header(Some(parent_beacon_block_root)).unwrap();
        assert!(header.transactions_root == transactions_root);
        assert!(header.hash() == block_hash);
        let mut writer = Writer::new();
        write_new_payload_params(&mut writer, &view, &parent_beacon_block_root);
        assert!(writer.as_slice() == params);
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
                    let request = decode_new_payload(document.root(), payload_version(version)).unwrap();
                    assert!(request.check_block_hash() == Err(Error::Payload(payload::Error::BlockHashMismatch)));
                    tested += 1;
                }
                None => {}
            }
            key += 1;
        }
        assert!(tested >= 13);
        let document = Document::parse(params).unwrap();
        let mut request = decode_new_payload(document.root(), payload_version(version)).unwrap();
        request.parent_beacon_block_root[31] = parent_beacon_block_root[31] ^ 1;
        assert!(request.check_block_hash() == Err(Error::Payload(payload::Error::BlockHashMismatch)));
        index += 1;
    }
}

#[test]
fn envelopes_round_trip_for_mainnet_blocks_in_every_version() {
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        let (version, params, _, parent_beacon_block_root, _, _) = BLOCKS[index];
        let document = Document::parse(params).unwrap();
        let request = decode_new_payload(document.root(), payload_version(version)).unwrap();
        let view = request.payload().unwrap();
        let versions: [EnvelopeVersion; 2] =
            if version == 3 { [EnvelopeVersion::V3, EnvelopeVersion::V3] } else { [EnvelopeVersion::V4, EnvelopeVersion::V5] };
        let mut choice: usize = 0;
        while choice < 2 {
            let mut block_value = [0u8; 32];
            block_value[31 - choice * 9] = 0x1f;
            let envelope = Envelope {
                version: versions[choice],
                payload: view,
                block_value,
                should_override_builder: choice == 1,
                parent_beacon_block_root,
                execution_requests: &[],
            };
            let mut writer = Writer::new();
            write_envelope(&mut writer, &envelope);
            let written = Document::parse(writer.as_slice()).unwrap();
            let decoded = decode_envelope(written.root(), versions[choice]).unwrap();
            assert!(decoded.ssz.as_slice() == request.ssz.as_slice());
            assert!(decoded.block_value == block_value);
            assert!(decoded.should_override_builder == (choice == 1));
            assert!(decoded.execution_requests.len() == 0);
            if versions[choice] == EnvelopeVersion::V5 {
                assert!(decoded.parent_beacon_block_root.is_none());
                assert!(written.root().get(b"parentBeaconBlockRoot").is_none());
            } else {
                assert!(decoded.parent_beacon_block_root == Some(parent_beacon_block_root));
            }
            choice += 1;
        }
        index += 1;
    }
}

#[test]
fn base_reference_envelopes_reserialize_byte_for_byte() {
    let mut index: usize = 0;
    while index < BASE_ENVELOPES.len() {
        let (version, text) = BASE_ENVELOPES[index];
        let document = Document::parse(text).unwrap();
        let decoded = decode_envelope(document.root(), envelope_version(version)).unwrap();
        let root = match decoded.parent_beacon_block_root {
            Some(root) => root,
            None => [0u8; 32],
        };
        let mut requests: Vec<&[u8]> = Vec::new();
        decoded.execution_requests.collect(&mut requests);
        let envelope = Envelope {
            version: decoded.version,
            payload: decoded.payload().unwrap(),
            block_value: decoded.block_value,
            should_override_builder: decoded.should_override_builder,
            parent_beacon_block_root: root,
            execution_requests: requests.as_slice(),
        };
        let mut writer = Writer::new();
        write_envelope(&mut writer, &envelope);
        assert!(writer.as_slice() == text);
        index += 1;
    }
}

#[test]
fn envelope_versions_are_not_interchangeable() {
    let mut index: usize = 0;
    while index < BASE_ENVELOPES.len() {
        let (version, text) = BASE_ENVELOPES[index];
        let document = Document::parse(text).unwrap();
        if version == 3 {
            assert!(decode_envelope(document.root(), EnvelopeVersion::V4).err() == Some(Error::MissingField));
            assert!(decode_envelope(document.root(), EnvelopeVersion::V5).err() == Some(Error::MissingField));
        }
        if version == 5 {
            assert!(decode_envelope(document.root(), EnvelopeVersion::V4).err() == Some(Error::MissingField));
        }
        index += 1;
    }
}

#[test]
fn alloy_v3_payload_fixtures_reserialize_byte_for_byte() {
    let mut index: usize = 0;
    while index < ALLOY_V3_PAYLOADS.len() {
        let (text, verdict) = ALLOY_V3_PAYLOADS[index];
        let document = Document::parse(text).unwrap();
        let mut ssz: Vec<u8> = Vec::new();
        let result = decode_execution_payload(document.root(), Version::V3, &mut ssz);
        if verdict == 0 {
            assert!(result == Ok(()));
            let view = Payload::decode(Version::V3, ssz.as_slice()).unwrap();
            let mut writer = Writer::new();
            write_execution_payload(&mut writer, &view);
            assert!(writer.as_slice() == text);
        } else if verdict == 1 {
            assert!(result == Err(Error::WithdrawalsNotEmpty));
        } else {
            assert!(result == Err(Error::Payload(payload::Error::ExtraDataTooLong)));
        }
        index += 1;
    }
}

#[test]
fn malformed_new_payload_params_are_rejected_with_the_expected_error() {
    let document = Document::parse(SMALL_NEW_PAYLOAD_PARAMS).unwrap();
    assert!(decode_new_payload(document.root(), Version::V4).is_ok());
    assert!(decode_new_payload(document.root(), Version::V3).err() == Some(Error::WrongParamCount));
    assert!(decode_new_payload(document.root(), Version::V2).err() == Some(Error::WrongParamCount));
    let mut index: usize = 0;
    while index < NEW_PAYLOAD_MUTANTS.len() {
        let (text, expected) = NEW_PAYLOAD_MUTANTS[index];
        let mutated = Document::parse(text).unwrap();
        assert!(decode_new_payload(mutated.root(), Version::V4).err() == Some(expected));
        index += 1;
    }
}

#[test]
fn payload_status_matches_alloy_canonical_form() {
    let mut index: usize = 0;
    while index < PAYLOAD_STATUSES.len() {
        let (text, canonical) = PAYLOAD_STATUSES[index];
        let document = Document::parse(text).unwrap();
        let decoded = decode_payload_status(document.root()).unwrap();
        let mut message: Vec<u8> = Vec::new();
        let has_message = match decoded.validation_error {
            Some(value) => value.unescape_into(&mut message),
            None => false,
        };
        let status = PayloadStatus {
            status: decoded.status,
            latest_valid_hash: decoded.latest_valid_hash,
            validation_error: if has_message { Some(message.as_slice()) } else { None },
        };
        let mut writer = Writer::new();
        write_payload_status(&mut writer, &status);
        assert!(writer.as_slice() == canonical);
        index += 1;
    }
    let unknown = Document::parse(b"{\"status\":\"valid\",\"latestValidHash\":null}").unwrap();
    assert!(decode_payload_status(unknown.root()).err() == Some(Error::UnknownStatus));
}

#[test]
fn forkchoice_results_round_trip() {
    let mut index: usize = 0;
    while index < FORKCHOICE_RESULTS.len() {
        let text = FORKCHOICE_RESULTS[index];
        let document = Document::parse(text).unwrap();
        let (decoded, id) = decode_forkchoice_updated_result(document.root()).unwrap();
        let mut message: Vec<u8> = Vec::new();
        let has_message = match decoded.validation_error {
            Some(value) => value.unescape_into(&mut message),
            None => false,
        };
        let status = PayloadStatus {
            status: decoded.status,
            latest_valid_hash: decoded.latest_valid_hash,
            validation_error: if has_message { Some(message.as_slice()) } else { None },
        };
        let mut writer = Writer::new();
        write_forkchoice_updated_result(&mut writer, &status, id);
        assert!(writer.as_slice() == text);
        index += 1;
    }
}

#[test]
fn payload_attributes_reserialize_and_hash_to_reference_payload_ids() {
    let mut index: usize = 0;
    while index < ATTRIBUTES.len() {
        let (text, parent, version, expected) = ATTRIBUTES[index];
        let document = Document::parse(text).unwrap();
        let attributes = decode_payload_attributes(document.root()).unwrap();
        assert!(payload_id(&parent, &attributes, version) == expected);
        let mut writer = Writer::new();
        write_payload_attributes(&mut writer, &attributes);
        assert!(writer.as_slice() == text);
        index += 1;
    }
    assert!(OP_GETH_PARITY_CASES == 2);
}

#[test]
fn min_base_fee_accepts_number_and_quantity_but_writes_number() {
    let number = Document::parse(
        b"{\"timestamp\":\"0x1\",\"prevRandao\":\"0x0000000000000000000000000000000000000000000000000000000000000000\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"minBaseFee\":255}",
    )
    .unwrap();
    let quantity = Document::parse(
        b"{\"timestamp\":\"0x1\",\"prevRandao\":\"0x0000000000000000000000000000000000000000000000000000000000000000\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"minBaseFee\":\"0xff\"}",
    )
    .unwrap();
    let from_number = decode_payload_attributes(number.root()).unwrap();
    let from_quantity = decode_payload_attributes(quantity.root()).unwrap();
    assert!(from_number.min_base_fee == from_quantity.min_base_fee);
    let mut first = Writer::new();
    write_payload_attributes(&mut first, &from_number);
    let mut second = Writer::new();
    write_payload_attributes(&mut second, &from_quantity);
    assert!(first.as_slice() == number.input());
    assert!(second.as_slice() == number.input());
}

#[test]
fn forkchoice_params_round_trip() {
    let mut index: usize = 0;
    while index < FORKCHOICE_PARAMS.len() {
        let (text, has_attributes) = FORKCHOICE_PARAMS[index];
        let document = Document::parse(text).unwrap();
        let request = decode_forkchoice_updated(document.root()).unwrap();
        assert!(request.state.head_block_hash == FORKCHOICE_STATE.0);
        assert!(request.state.safe_block_hash == FORKCHOICE_STATE.1);
        assert!(request.state.finalized_block_hash == FORKCHOICE_STATE.2);
        assert!(request.attributes.is_some() == has_attributes);
        let mut writer = Writer::new();
        match &request.attributes {
            Some(attributes) => write_forkchoice_updated_params(&mut writer, &request.state, Some(attributes)),
            None => write_forkchoice_updated_params(&mut writer, &request.state, None),
        }
        assert!(writer.as_slice() == text);
        index += 1;
    }
    let (text, _) = FORKCHOICE_PARAMS[0];
    let state_only = &text[0..text.len() - 6];
    let mut shorter: Vec<u8> = Vec::new();
    shorter.extend_from_slice(state_only);
    shorter.push(b']');
    let document = Document::parse(shorter.as_slice()).unwrap();
    assert!(decode_forkchoice_updated(document.root()).unwrap().attributes.is_none());
    let empty = Document::parse(b"[]").unwrap();
    assert!(decode_forkchoice_updated(empty.root()).err() == Some(Error::WrongParamCount));
    let swapped = Document::parse(b"[null,null]").unwrap();
    assert!(decode_forkchoice_updated(swapped.root()).err() == Some(Error::ExpectedObject));
}

#[test]
fn get_payload_params_round_trip_and_reject_wrong_widths() {
    let id: [u8; 8] = [0x03, 0xd2, 0xda, 0xe4, 0x46, 0xd2, 0xa8, 0x6a];
    let mut writer = Writer::new();
    write_get_payload_params(&mut writer, &id);
    let document = Document::parse(writer.as_slice()).unwrap();
    assert!(decode_get_payload(document.root()) == Ok(id));
    let short = Document::parse(b"[\"0x03d2dae446d2a8\"]").unwrap();
    assert!(decode_get_payload(short.root()) == Err(Error::BadDataLength));
    let bare = Document::parse(b"[\"03d2dae446d2a86a\"]").unwrap();
    assert!(decode_get_payload(bare.root()) == Err(Error::BadData));
    let number = Document::parse(b"[1]").unwrap();
    assert!(decode_get_payload(number.root()) == Err(Error::ExpectedString));
    let none = Document::parse(b"[]").unwrap();
    assert!(decode_get_payload(none.root()) == Err(Error::WrongParamCount));
}

#[test]
fn capabilities_and_client_version_round_trip() {
    let mut writer = Writer::new();
    writer.begin_array();
    write_capabilities(&mut writer);
    writer.end_array();
    let document = Document::parse(writer.as_slice()).unwrap();
    assert!(decode_exchange_capabilities(document.root()) == Ok(CAPABILITIES.len()));
    let listed = document.root().index(0).unwrap();
    let mut index: usize = 0;
    while index < CAPABILITIES.len() {
        assert!(listed.index(index).unwrap().str_equals(CAPABILITIES[index]));
        assert!(CAPABILITIES[index] != b"engine_exchangeCapabilities".as_slice());
        index += 1;
    }
    let mixed = Document::parse(b"[[\"a\",1]]").unwrap();
    assert!(decode_exchange_capabilities(mixed.root()) == Err(Error::ExpectedString));
    let version = ClientVersion { code: b"SW", name: b"sidewinder", version: b"0.0.0", commit: [0xde, 0xad, 0xbe, 0xef] };
    let mut versions = Writer::new();
    write_client_versions(&mut versions, &version);
    let parsed = Document::parse(versions.as_slice()).unwrap();
    assert!(decode_client_version(parsed.root()) == Ok(version));
}

#[test]
fn payload_attributes_are_checked_against_the_active_forks() {
    let jovian = AttributeForks { canyon: true, ecotone: true, holocene: true, jovian: true };
    let holocene = AttributeForks { canyon: true, ecotone: true, holocene: true, jovian: false };
    let granite = AttributeForks { canyon: true, ecotone: true, holocene: false, jovian: false };
    let document = Document::parse(ATTRIBUTES[1].0).unwrap();
    let base = decode_payload_attributes(document.root()).unwrap();
    let mut full = base.clone();
    full.eip1559_params = Some([0, 0, 0, 0xfa, 0, 0, 0, 6]);
    assert!(check_attributes(&full, jovian) == Ok(()));
    let mut zeroed = full.clone();
    zeroed.eip1559_params = Some([0u8; 8]);
    assert!(check_attributes(&zeroed, jovian) == Ok(()));
    let mut cases: Vec<(PayloadAttributes, AttributeForks, &[u8])> = Vec::new();
    let mut case = full.clone();
    case.gas_limit = None;
    cases.push((case, jovian, b"gasLimit parameter is required"));
    case = full.clone();
    case.eip1559_params = Some([0, 0, 0, 0, 0, 0, 0, 6]);
    cases.push((case, jovian, b"eip1559Params cannot have a zero denominator unless elasticity is also zero"));
    case = full.clone();
    case.eip1559_params = None;
    cases.push((case, jovian, b"eip1559Params required after holocene"));
    case = full.clone();
    case.min_base_fee = None;
    cases.push((case, jovian, b"minBaseFee required after jovian"));
    cases.push((full.clone(), holocene, b"minBaseFee not supported prior to jovian"));
    cases.push((full.clone(), granite, b"eip1559Params not supported prior to holocene"));
    case = full.clone();
    case.withdrawals = None;
    cases.push((case, jovian, b"invalid withdrawals: missing withdrawals after canyon"));
    case = full.clone();
    case.parent_beacon_block_root = None;
    cases.push((case, jovian, b"invalid parent beacon block root: missing after ecotone"));
    case = full.clone();
    case.min_base_fee = None;
    case.eip1559_params = None;
    cases.push((case.clone(), AttributeForks { canyon: true, ecotone: false, holocene: false, jovian: false }, b"invalid parent beacon block root: present before ecotone"));
    case.parent_beacon_block_root = None;
    cases.push((case, AttributeForks { canyon: false, ecotone: false, holocene: false, jovian: false }, b"invalid withdrawals: withdrawals before canyon"));
    let mut index = 0usize;
    while index < cases.len() {
        let (attributes, forks, expected) = &cases[index];
        assert!(check_attributes(attributes, *forks) == Err(*expected), "case {}", index);
        index += 1;
    }
}
