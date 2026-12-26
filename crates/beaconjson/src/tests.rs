use beacon::Fork;
use beacon::config::MAINNET_PRESET;
use beacon::config::MINIMAL_PRESET;
use beacon::schema::TypeId;
use beacon::types::Types;
use json::Document;

use crate::Fault;
use crate::Plan;
use crate::Shape;
use crate::names;
use crate::plan::NONE;
use crate::queries::QUERIES;
use crate::query;
use crate::read;
use crate::text;
use crate::vectors::CASES;
use crate::vectors::WIDE;
use crate::write;

struct Chance(u64);

impl Chance {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn unhex(text: &[u8]) -> Vec<u8> {
    let mut prefixed = b"0x".to_vec();
    prefixed.extend_from_slice(text);
    let mut out = Vec::new();
    assert!(text::hex_into(&prefixed, &mut out));
    out
}

fn forms_of(fork: Fork) -> &'static [names::Form] {
    if fork == Fork::Gloas { names::GLOAS } else { names::FULU }
}

fn planned(types: &Types) -> Plan {
    let forms = forms_of(types.fork);
    let mut plan = Plan::new();
    assert!(plan.cover(&types.schema, types.signed_block.unwrap(), "SignedBeaconBlock", forms));
    assert!(plan.cover(&types.schema, types.column_sidecar, "DataColumnSidecar", forms));
    assert!(plan.cover(&types.schema, types.finality_update, "LightClientFinalityUpdate", forms));
    assert!(plan.cover(&types.schema, types.update, "LightClientUpdate", forms));
    assert!(plan.cover(&types.schema, types.bootstrap, "LightClientBootstrap", forms));
    if let Some(envelope) = types.signed_envelope {
        assert!(plan.cover(&types.schema, envelope, "SignedExecutionPayloadEnvelope", forms));
    }
    plan
}

fn roots(types: &Types) -> Vec<TypeId> {
    let mut ids = vec![types.signed_block.unwrap(), types.column_sidecar, types.finality_update, types.update, types.bootstrap];
    ids.extend(types.signed_envelope);
    ids
}

fn back(plan: &Plan, id: TypeId, text: &[u8]) -> Result<Vec<u8>, Fault> {
    let document = Document::parse(text).map_err(|_| Fault::NotText)?;
    let mut out = Vec::new();
    read(plan, id, &document.root(), &mut out)?;
    Ok(out)
}

#[test]
fn numbers_are_written_as_python_writes_them() {
    for (bytes, decimal) in WIDE {
        let bytes = unhex(bytes);
        let mut out = Vec::new();
        assert!(text::put_wide(&mut out, &bytes));
        assert_eq!(out.as_slice(), *decimal);
        assert_eq!(text::wide(decimal, 32).map(|read| read.to_vec()), Some(bytes.clone()));
        if bytes[8..].iter().all(|byte| *byte == 0) {
            let small = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            let mut short = Vec::new();
            text::put_decimal(&mut short, small);
            assert_eq!(short.as_slice(), *decimal);
            assert_eq!(text::decimal(decimal), Some(small));
            assert_eq!(text::wide(decimal, 8).map(|read| read.to_vec()), Some(bytes.clone()));
        } else {
            assert_eq!(text::decimal(decimal), None);
            assert_eq!(text::wide(decimal, 8), None);
        }
    }
    assert_eq!(text::wide(b"115792089237316195423570985008687907853269984665640564039457584007913129639936", 32), None);
    for wrong in [&b""[..], b"-1", b"1 ", b" 1", b"0x10", b"1e3", b"18446744073709551616", b"+"] {
        assert_eq!(text::decimal(wrong), None, "{:?}", wrong);
    }
    assert_eq!(text::decimal(b"+007"), Some(7));
}

#[test]
fn hex_is_written_and_read_at_every_length() {
    let mut chance = Chance(0x9e37_79b9_7f4a_7c15);
    for length in 0..70usize {
        let bytes: Vec<u8> = (0..length).map(|_| chance.next() as u8).collect();
        let mut out = Vec::new();
        text::put_hex(&mut out, &bytes);
        let slow: String = bytes.iter().map(|byte| format!("{:02x}", byte)).collect();
        assert_eq!(String::from_utf8(out.clone()).unwrap(), format!("0x{}", slow));
        let mut read = Vec::new();
        assert!(text::hex_into(&out, &mut read));
        assert_eq!(read, bytes);
        let upper = format!("0x{}", slow.to_uppercase());
        read.clear();
        assert!(text::hex_into(upper.as_bytes(), &mut read));
        assert_eq!(read, bytes);
    }
    for wrong in [&b""[..], b"0", b"12", b"0x1", b"0X12", b"0x1g", b"0x 1", b"x012"] {
        let mut read = vec![7u8];
        assert!(!text::hex_into(wrong, &mut read), "{:?}", wrong);
        assert_eq!(read, vec![7u8]);
    }
}

#[test]
fn real_blocks_come_out_as_lighthouse_writes_them() {
    for case in CASES {
        let fork = if case.fork == "gloas" { Fork::Gloas } else { Fork::Fulu };
        let types = Types::new(MAINNET_PRESET, fork);
        let plan = planned(&types);
        let id = if case.form == "SignedBeaconBlock" { types.signed_block.unwrap() } else { types.signed_envelope.unwrap() };
        let ssz = unhex(&case.ssz.concat());
        let wanted = case.json.concat();
        let mut out = Vec::new();
        assert!(write(&plan, id, &ssz, &mut out), "{} {}", case.form, case.slot);
        assert!(out == wanted, "{} {}", case.form, case.slot);
        assert!(back(&plan, id, &wanted) == Ok(ssz.clone()), "{} {}", case.form, case.slot);
        assert!(types.schema.root(id, &ssz).is_some());
    }
}

#[test]
fn a_part_by_its_name_is_the_text_between_its_neighbours() {
    for case in CASES {
        let fork = if case.fork == "gloas" { Fork::Gloas } else { Fork::Fulu };
        let types = Types::new(MAINNET_PRESET, fork);
        let plan = planned(&types);
        let id = if case.form == "SignedBeaconBlock" { types.signed_block.unwrap() } else { types.signed_envelope.unwrap() };
        let ssz = unhex(&case.ssz.concat());
        let wanted = case.json.concat();
        let (form, message) = plan.part(id, &ssz, "message").unwrap();
        let (_, signature) = plan.part(id, &ssz, "signature").unwrap();
        let mut out = b"{\"message\":".to_vec();
        assert!(write(&plan, form, message, &mut out));
        out.extend_from_slice(b",\"signature\":");
        text::put_quoted_hex(&mut out, signature);
        out.push(b'}');
        assert!(out == wanted, "{} {}", case.form, case.slot);
        assert!(plan.part(id, &ssz, "body").is_none());
        assert!(plan.part(id, &ssz[..99], "signature").is_none());
        assert!(plan.part(form, &message[..message.len().min(40)], "slot").is_none() || case.form != "SignedBeaconBlock");
        if case.form == "SignedBeaconBlock" {
            let (body, held) = plan.part(form, message, "body").unwrap();
            let (_, graffiti) = plan.part(body, held, "graffiti").unwrap();
            assert_eq!(graffiti.len(), 32);
            let (_, slot) = plan.part(form, message, "slot").unwrap();
            assert_eq!(u64::from_le_bytes(slot.try_into().unwrap()), case.slot);
        }
    }
}

fn random(plan: &Plan, id: TypeId, chance: &mut Chance, out: &mut Vec<u8>) {
    match plan.shape(id) {
        Shape::Unknown => panic!("a form without a shape"),
        Shape::Number(width) | Shape::Wide(width) => {
            let full = chance.below(3) == 0;
            for _ in 0..*width {
                out.push(if full { chance.next() as u8 } else { 0 });
            }
            if !full {
                let at = out.len() - *width;
                out[at] = chance.next() as u8;
            }
        }
        Shape::Flag => out.push(chance.below(2) as u8),
        Shape::Bytes(length) => (0..*length).for_each(|_| out.push(chance.next() as u8)),
        Shape::ByteList(limit) => (0..chance.below((*limit).min(70) + 1)).for_each(|_| out.push(chance.next() as u8)),
        Shape::Bits(count) => {
            let start = out.len();
            (0..count.div_ceil(8)).for_each(|_| out.push(chance.next() as u8));
            if count % 8 != 0 {
                let last = out.len() - 1;
                out[last] &= (1u8 << (count % 8)) - 1;
            }
            assert!(out.len() - start == count.div_ceil(8));
        }
        Shape::BitList(limit) => {
            let bits = chance.below((*limit).min(300) + 1) as usize;
            let start = out.len();
            (0..bits / 8 + 1).for_each(|_| out.push(chance.next() as u8));
            let last = out.len() - 1;
            out[last] = (out[last] & ((1u8 << (bits % 8)) - 1)) | 1 << (bits % 8);
            assert!(out.len() - start == bits / 8 + 1);
        }
        Shape::Sequence { element, size, count, limit } => {
            let held = if *count == NONE { chance.below((*limit).min(5) + 1) as usize } else { *count };
            let base = out.len();
            if *size == 0 {
                out.resize(base + 4 * held, 0);
            }
            for index in 0..held {
                if *size == 0 {
                    let offset = (out.len() - base) as u32;
                    out[base + 4 * index..base + 4 * index + 4].copy_from_slice(&offset.to_le_bytes());
                }
                random(plan, *element, chance, out);
            }
        }
        Shape::Record { fields, .. } => {
            let base = out.len();
            for field in fields {
                if field.size == 0 {
                    out.extend_from_slice(&[0; 4]);
                } else {
                    random(plan, field.form, chance, out);
                }
            }
            for field in fields {
                if field.size == 0 {
                    let offset = (out.len() - base) as u32;
                    out[base + field.at..base + field.at + 4].copy_from_slice(&offset.to_le_bytes());
                    random(plan, field.form, chance, out);
                }
            }
        }
    }
}

#[test]
fn what_is_written_reads_back_as_the_same_bytes() {
    let mut chance = Chance(0x2545_f491_4f6c_dd1d);
    for preset in [MINIMAL_PRESET, MAINNET_PRESET] {
        for fork in [Fork::Fulu, Fork::Gloas] {
            let types = Types::new(preset, fork);
            let plan = planned(&types);
            for id in roots(&types) {
                for _ in 0..12 {
                    let mut ssz = Vec::new();
                    random(&plan, id, &mut chance, &mut ssz);
                    assert!(types.schema.root(id, &ssz).is_some(), "the schema of the beacon crate does not take what the test made");
                    let mut text = Vec::new();
                    assert!(write(&plan, id, &ssz, &mut text));
                    assert!(back(&plan, id, &text) == Ok(ssz.clone()));
                }
            }
        }
    }
}

#[test]
fn damaged_bytes_are_refused_or_written_but_never_trusted() {
    let mut chance = Chance(0x1234_5678_9abc_def1);
    let types = Types::new(MINIMAL_PRESET, Fork::Gloas);
    let plan = planned(&types);
    let mut refused = 0;
    for id in roots(&types) {
        for round in 0..400 {
            let mut ssz = Vec::new();
            random(&plan, id, &mut chance, &mut ssz);
            if round % 2 == 0 {
                let cut = chance.below(ssz.len() as u64) as usize;
                ssz.truncate(cut);
            } else {
                for _ in 0..1 + chance.below(3) {
                    let at = chance.below(ssz.len() as u64) as usize;
                    ssz[at] = chance.next() as u8;
                }
            }
            let mut text = Vec::new();
            if write(&plan, id, &ssz, &mut text) {
                assert!(back(&plan, id, &text) == Ok(ssz.clone()));
            } else {
                refused += 1;
            }
        }
    }
    assert!(refused > 400, "{}", refused);
}

#[test]
fn wrong_text_is_refused_with_its_reason() {
    let types = Types::new(MAINNET_PRESET, Fork::Fulu);
    let plan = planned(&types);
    let header = types.signed_header;
    let mut plan_with_header = planned(&types);
    assert!(plan_with_header.cover(&types.schema, header, "SignedBeaconBlockHeader", names::FULU));
    let zeros = "00".repeat(32);
    let good = format!(
        "{{\"message\":{{\"slot\":\"5\",\"proposer_index\":\"7\",\"parent_root\":\"0x{zeros}\",\"state_root\":\"0x{zeros}\",\"body_root\":\"0x{zeros}\"}},\"signature\":\"0x{}\"}}",
        "ab".repeat(96)
    );
    let ssz = back(&plan_with_header, header, good.as_bytes()).unwrap();
    assert_eq!(ssz.len(), 208);
    assert_eq!(&ssz[..16], &[5, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0]);
    let swapped = good.replace("\"slot\":\"5\",\"proposer_index\":\"7\"", "\"proposer_index\":\"7\",\"more\":[1,{}],\"slot\":\"\\u0035\"");
    assert_eq!(back(&plan_with_header, header, swapped.as_bytes()), Ok(ssz.clone()));
    let cases: [(&str, &str, Fault); 9] = [
        ("\"slot\":\"5\"", "\"slot\":5", Fault::NotText),
        ("\"slot\":\"5\"", "\"slot\":\"0x5\"", Fault::NotNumber),
        ("\"slot\":\"5\"", "\"slot\":\"18446744073709551616\"", Fault::NotNumber),
        ("\"slot\":\"5\",", "", Fault::Missing("slot")),
        ("\"signature\":\"0xab", "\"signature\":\"0xabab", Fault::Length),
        ("\"signature\":\"0xab", "\"signature\":\"0xzz", Fault::NotHex),
        ("\"signature\":\"0xab", "\"signature\":\"ab", Fault::NotHex),
        ("\"message\":{", "\"message\":[{", Fault::NotObject),
        ("\"parent_root\":\"0x", "\"parent_root\":\"", Fault::NotHex),
    ];
    for (from, to, fault) in cases {
        let wrong = good.replacen(from, to, 1);
        assert!(wrong != good);
        let read = match Document::parse(wrong.as_bytes()) {
            Ok(document) => read(&plan_with_header, header, &document.root(), &mut Vec::new()),
            Err(_) => Err(fault),
        };
        assert_eq!(read, Err(fault), "{}", to);
    }
    assert_eq!(back(&Plan::new(), header, good.as_bytes()), Err(Fault::Unknown));
    assert!(!write(&Plan::new(), header, &ssz, &mut Vec::new()));
    let block = types.signed_block.unwrap();
    let fields = match plan.shape(block) {
        Shape::Record { fields, .. } => fields,
        _ => panic!("a block is a record"),
    };
    assert_eq!(fields[0].name, "message");
    let mut other = Plan::new();
    assert!(!other.cover(&types.schema, block, "SignedBeaconBlockHeader", names::FULU));
    assert!(!other.cover(&types.schema, block, "SignedBeaconBlock", names::GLOAS));
}

#[test]
fn lists_and_bits_keep_their_limits() {
    let types = Types::new(MINIMAL_PRESET, Fork::Fulu);
    let plan = planned(&types);
    let body = types.body.unwrap();
    let (attestations, attestation) = match plan.shape(body) {
        Shape::Record { fields, .. } => match plan.shape(fields[5].form) {
            Shape::Sequence { element, limit, .. } => {
                assert_eq!((fields[5].name, *limit), ("attestations", 8));
                (fields[5].form, *element)
            }
            _ => panic!("attestations are a list"),
        },
        _ => panic!("a body is a record"),
    };
    let mut chance = Chance(77);
    let mut one = Vec::new();
    random(&plan, attestation, &mut chance, &mut one);
    let mut text = Vec::new();
    assert!(write(&plan, attestation, &one, &mut text));
    let one_text = String::from_utf8(text).unwrap();
    let many = |count: usize| format!("[{}]", vec![one_text.clone(); count].join(","));
    assert!(back(&plan, attestations, many(8).as_bytes()).is_ok());
    assert_eq!(back(&plan, attestations, many(9).as_bytes()), Err(Fault::Limit));
    let nine = back(&plan, attestations, many(8).as_bytes()).unwrap();
    let mut longer = Vec::new();
    longer.extend_from_slice(&36u32.to_le_bytes());
    for index in 0..8u32 {
        longer.extend_from_slice(&(36 + (index + 1) * one.len() as u32).to_le_bytes());
    }
    for _ in 0..9 {
        longer.extend_from_slice(&one);
    }
    assert!(write(&plan, attestations, &nine, &mut Vec::new()));
    assert!(!write(&plan, attestations, &longer, &mut Vec::new()));
    let end = one_text.find("\",").unwrap();
    let no_end = format!("{{\"aggregation_bits\":\"0x00{}", &one_text[end..]);
    assert_eq!(back(&plan, attestation, no_end.as_bytes()), Err(Fault::Bits));
    let at = one_text.find("\"committee_bits\":\"").unwrap();
    let narrow = format!("{}\"committee_bits\":\"0x0f\"}}", &one_text[..at]);
    assert!(back(&plan, attestation, narrow.as_bytes()).is_ok());
    let wide_bits = format!("{}\"committee_bits\":\"0x10\"}}", &one_text[..at]);
    assert_eq!(back(&plan, attestation, wide_bits.as_bytes()), Err(Fault::Bits));
}

#[test]
fn queries_split_as_python_splits_them() {
    assert!(QUERIES.len() > 100);
    for (text, wanted) in QUERIES {
        let got = query::pairs(text).unwrap();
        assert_eq!(got.len(), wanted.len(), "{:?}", String::from_utf8_lossy(text));
        for (at, (name, value)) in got.iter().enumerate() {
            assert_eq!((name.as_slice(), value.as_slice()), wanted[at], "{:?}", String::from_utf8_lossy(text));
        }
    }
}

#[test]
fn broken_escapes_and_endless_queries_are_refused() {
    for text in [&b"a=%"[..], b"a=%4", b"%zz=1", b"a=b&c=%g0", b"a=%0", b"%"] {
        assert!(query::pairs(text).is_none(), "{:?}", String::from_utf8_lossy(text));
    }
    let mut long = Vec::new();
    for _ in 0..query::MOST_PAIRS {
        long.extend_from_slice(b"a=1&");
    }
    assert_eq!(query::pairs(&long).unwrap().len(), query::MOST_PAIRS);
    long.extend_from_slice(b"a=1");
    assert!(query::pairs(&long).is_none());
}

#[test]
fn numbers_of_a_query_come_from_every_mention_and_stay_below_their_bound() {
    assert_eq!(query::numbers(b"slot=5", b"indices", 128), Some(None));
    assert_eq!(query::numbers(b"indices=0,127&x=1&indices=5", b"indices", 128), Some(Some(vec![0, 127, 5])));
    assert_eq!(query::numbers(b"indices=0%2C1", b"indices", 128), Some(Some(vec![0, 1])));
    for text in [&b"indices=128"[..], b"indices=", b"indices=1,", b"indices=,1", b"indices=1,,2", b"indices=-1", b"indices=0x10", b"indices=18446744073709551616", b"indices=1&indices=a"] {
        assert_eq!(query::numbers(text, b"indices", 128), None, "{:?}", String::from_utf8_lossy(text));
    }
    assert_eq!(query::numbers(b"indices=18446744073709551614", b"indices", u64::MAX), Some(Some(vec![u64::MAX - 1])));
}

#[test]
fn a_root_is_sixty_four_hex_digits_after_the_mark() {
    let mut text = b"0x".to_vec();
    for at in 0..32u8 {
        text.extend_from_slice(format!("{:02x}", at.wrapping_mul(37)).as_bytes());
    }
    let root = query::root_of(&text).unwrap();
    for at in 0..32u8 {
        assert_eq!(root[at as usize], at.wrapping_mul(37));
    }
    assert!(query::root_of(&text[..64]).is_none());
    assert!(query::root_of(&text[2..]).is_none());
    let mut marked = text.clone();
    marked[1] = b'y';
    assert!(query::root_of(&marked).is_none());
    let mut spoiled = text.clone();
    spoiled[40] = b'g';
    assert!(query::root_of(&spoiled).is_none());
    text.extend_from_slice(b"00");
    assert!(query::root_of(&text).is_none());
}

#[test]
fn bytes_are_wanted_only_when_the_header_ranks_them_first() {
    let cases: &[(&[u8], bool)] = &[
        (b"application/octet-stream", true),
        (b"Application/Octet-Stream", true),
        (b"application/json", false),
        (b"", false),
        (b"*/*", false),
        (b"text/html", false),
        (b"application/octet-stream;q=0", false),
        (b"application/octet-stream;q=0.001", true),
        (b"application/octet-stream;q=1.0,application/json;q=0.9", true),
        (b"application/octet-stream;q=0.9,application/json;q=1.0", false),
        (b"application/octet-stream;q=0.4, application/json;q=0.9", false),
        (b"application/json;q=0.5 , application/octet-stream ; q=0.51", true),
        (b"application/json,application/octet-stream", false),
        (b"application/octet-stream,*/*;q=0.8", true),
        (b"application/octet-stream;q=0.8,*/*", false),
        (b"application/octet-stream;q=0.5,application/*;q=0.6", false),
        (b"application/octet-stream;q=abc", false),
        (b"application/octet-stream;charset=x;q=0.2,application/json;q=0.1", true),
        (b"application/octet-streamx", false),
        (b"application/octet-stream;q=0.5,application/octet-stream;q=0.9,application/json;q=0.7", true),
    ];
    for (accept, wanted) in cases {
        assert_eq!(query::wants_bytes(accept), *wanted, "{:?}", String::from_utf8_lossy(accept));
    }
    for (text, wanted) in [(&b"1"[..], 1000u32), (b"1.000", 1000), (b"0", 0), (b"0.5", 500), (b"0.25", 250), (b"0.125", 125), (b".5", 500), (b"0.1234", 0), (b"7", 1000), (b"-1", 0), (b"", 0)] {
        assert_eq!(query::weight_of(text), wanted, "{:?}", String::from_utf8_lossy(text));
    }
}
