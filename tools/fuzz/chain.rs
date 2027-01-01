use fuzz_engine::Digest;
use u256::U256;

pub const LATEST: u64 = 1_797_000_000;

fn put_list(fields: &[Vec<u8>]) -> Vec<u8> {
    let body = fields.concat();
    let mut out = Vec::new();
    rlp::encode_list_header(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    rlp::encode_bytes(&mut out, bytes);
    out
}

fn number(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    rlp::encode_u64(&mut out, value);
    out
}

pub fn sample_transaction(kind: u8) -> Vec<u8> {
    let to = string(&[0xc0; 20]);
    let access = put_list(&[put_list(&[to.clone(), put_list(&[string(&[1; 32]), string(&[2; 32])])])]);
    let end = |parity: u64| [number(parity), string(&[0x11; 32]), string(&[0x12; 32])];
    let fees = [number(8453), number(7), number(1_000_000), number(2_000_000_000), number(100_000)];
    let fields: Vec<Vec<u8>> = match kind {
        0 => [vec![number(7), number(2_000_000_000), number(100_000), to, number(3), string(&[1, 2, 3])], end(8453 * 2 + 35).to_vec()].concat(),
        1 => [vec![number(8453), number(7), number(2_000_000_000), number(100_000), to, number(3), string(&[]), access], end(1).to_vec()].concat(),
        3 => [fees.to_vec(), vec![to, number(3), string(&[]), access, number(9), put_list(&[string(&[1; 32])])], end(0).to_vec()].concat(),
        4 => {
            let grant = put_list(&[[vec![number(8453), string(&[0xc1; 20]), number(1)], end(1).to_vec()].concat()].concat());
            [fees.to_vec(), vec![to, number(3), string(&[]), access, put_list(&[grant])], end(0).to_vec()].concat()
        }
        0x7e => vec![string(&[5; 32]), string(&[6; 20]), to, number(9), number(3), number(100_000), number(0), string(&[1, 2])],
        _ => [fees.to_vec(), vec![to, number(3), string(&[1, 2, 3, 4]), access], end(1).to_vec()].concat(),
    };
    if kind == 0 { put_list(&fields) } else { [vec![kind], put_list(&fields)].concat() }
}

pub fn sample_header() -> Vec<u8> {
    put_list(&[
        string(&[1; 32]),
        string(&payload::EMPTY_OMMERS_HASH),
        string(&[2; 20]),
        string(&[3; 32]),
        string(&payload::EMPTY_TRIE_ROOT),
        string(&payload::EMPTY_TRIE_ROOT),
        string(&[0; 256]),
        number(0),
        number(5),
        number(400_000_000),
        number(21_000),
        number(LATEST),
        string(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        string(&[4; 32]),
        string(&[0; 8]),
        number(1000),
        string(&payload::EMPTY_TRIE_ROOT),
        number(0),
        number(0),
        string(&[7; 32]),
        string(&payload::EMPTY_REQUESTS_HASH),
    ])
}

pub fn sample_envelope(kind: u8) -> Vec<u8> {
    let version = payload::Version::from_topic_index(kind).unwrap();
    let raw = sample_header();
    let mut header = types::decode_header(&raw).unwrap();
    header.withdrawals_root = version.has_withdrawals().then_some(payload::EMPTY_TRIE_ROOT);
    header.blob_gas_used = version.has_blob_gas().then_some(0);
    header.excess_blob_gas = version.has_blob_gas().then_some(0);
    header.parent_beacon_block_root = version.has_parent_beacon_block_root().then_some([7; 32]);
    header.requests_hash = version.has_requests_hash().then_some(payload::EMPTY_REQUESTS_HASH);
    let transactions = [sample_transaction(0x7e), sample_transaction(2)];
    let mut block = Vec::new();
    payload::encode_payload(version, &header, &[9; 32], &[&transactions[0], &transactions[1]], &mut block).unwrap();
    let hash = match payload::Payload::decode(version, &block).unwrap().compute_block_hash(header.parent_beacon_block_root) {
        Ok(hash) => hash,
        Err(_) => [9; 32],
    };
    block.clear();
    payload::encode_payload(version, &header, &hash, &[&transactions[0], &transactions[1]], &mut block).unwrap();
    let mut signature = [0x21; 65];
    signature[64] = 1;
    let mut out = Vec::new();
    payload::encode_envelope(version, &signature, header.parent_beacon_block_root, &block, &mut out).unwrap();
    out
}

pub fn transactions(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let raw = match input.split_first() {
        Some((0, rest)) => rest,
        _ => input,
    };
    let canonical = types::decode(raw).map(|_| ());
    digest.text(&canonical);
    if let Ok(transaction) = types::decode(raw) {
        digest.bytes(&transaction.hash());
        digest.text(&(transaction.signing_hash(), transaction.signature()));
        digest.text(&transaction.effective_gas_price(U256::from_u64(1000)).map(|price| price.0));
        let mut entries = transaction.access_list();
        while let Some(entry) = entries.next() {
            for index in 0..entry.storage_key_count() {
                digest.bytes(&entry.storage_key(index));
            }
        }
        let mut grants = transaction.authorizations();
        while let Some(grant) = grants.next() {
            digest.bytes(&transaction.authorization_signing_hash(&grant));
        }
        for index in 0..transaction.blob_versioned_hash_count {
            digest.text(&transaction.blob_versioned_hash(index));
        }
    }
    let mut writer = json::Writer::new();
    if rpc::write_transaction_named(&mut writer, raw, &types::tx_hash(raw), &[1; 20], None, None) {
        assert!(json::Document::parse(writer.as_slice()).is_ok());
        digest.bytes(writer.as_slice());
    }
    let law = txpool::Law { chain_id: 8453, spec: evm::Spec::osaka(), most_blobs: 0, gas_limit: 400_000_000, base_fee: 0, blob_fee: 0, rollup: true };
    match txpool::vet_rollup(raw.to_vec(), None, &law) {
        Ok(transaction) => {
            assert!(canonical.is_ok());
            digest.bytes(&transaction.sender);
        }
        Err(refusal) => digest.text(&refusal),
    }
    digest.word(fastlz::flz_compress_len(raw) as u64);
    digest.finish()
}

pub fn transaction_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = [1, 2, 3, 4, 0x7e].iter().map(|kind| sample_transaction(*kind)).collect();
    seeds.push([vec![0], sample_transaction(0)].concat());
    seeds
}

pub fn headers(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    if let Ok(header) = types::decode_header(input) {
        let mut again = Vec::new();
        header.encode(&mut again);
        digest.bytes(&header.hash());
        if again != input {
            digest.word(again.len() as u64);
            assert!(types::decode_header(&again).is_ok());
        }
        let mut writer = json::Writer::new();
        writer.begin_object();
        rpc::write_header_fields(&mut writer, &header, &[1; 32], None);
        writer.end_object();
        assert!(json::Document::parse(writer.as_slice()).is_ok());
        digest.bytes(writer.as_slice());
        digest.word(chainspec::decode_holocene_extra_data(header.extra_data).is_ok() as u64);
        digest.word(chainspec::decode_jovian_extra_data(header.extra_data).is_ok() as u64);
    }
    if let (Some(header), Some(known)) = (node::parse_header(input), node::parse_header(&sample_header())) {
        digest.text(&node::header_fault(&chainspec::BASE_MAINNET, &known, input));
        digest.text(&node::header_fault(&chainspec::BASE_SEPOLIA, &header, &sample_header()));
    }
    let light = elnet::chain::read_header(input);
    let running = node::parse_header(input);
    digest.word(light.is_ok() as u64 | (running.is_some() as u64) << 1);
    if let Ok(header) = types::decode_header(input) {
        if header.requests_hash.is_some() && header.block_access_list_hash.is_none() {
            let (light, running) = (light.unwrap(), running.unwrap());
            assert_eq!((light.hash, light.parent, light.number), (header.hash(), header.parent_hash, header.number));
            assert_eq!((running.parent_hash, running.state_root, running.receipts_root, running.number), (header.parent_hash, header.state_root, header.receipts_root, header.number));
            assert_eq!((running.coinbase, running.gas_limit, running.gas_used, running.timestamp), (header.beneficiary, header.gas_limit, header.gas_used, header.timestamp));
            assert_eq!((Some(running.base_fee), running.blob_gas_used, running.withdrawals_root), (header.base_fee, header.blob_gas_used, header.withdrawals_root));
            assert_eq!((running.prevrandao, running.extra_data.as_slice()), (header.mix_hash, header.extra_data));
        }
    }
    digest.finish()
}

pub fn header_seeds() -> Vec<Vec<u8>> {
    vec![sample_header()]
}

const HISTORY_SEED: u64 = 0x5eed;

pub fn state_files(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    for (tag, place) in annals::entries(input).unwrap_or_default() {
        assert!((place as usize) < input.len());
        digest.word(tag.fold() ^ place as u64);
    }
    let (names, plain) = input.split_at(input.len() / 3);
    digest.word(annals::walk(names, plain).unwrap_or(0));
    digest.finish()
}

pub fn state_file_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (skipped, tries) in [(0, 0u8), (0, 1), (3, 2), (7, 9)] {
        let mut step = annals::Step::new(100, skipped, [1; 32], [2; 32]);
        for trie in 0..tries {
            step.keep(&annals::ACCOUNTS, &[trie * 16; 32], &[trie; 40][..trie as usize * 4]);
            for slot in 0..trie {
                step.keep(&[trie * 16; 32], &[slot * 3; 32], &[slot; 32][..slot as usize]);
            }
        }
        assert!(annals::entries(step.payload()).is_some());
        seeds.push(step.payload().to_vec());
    }
    seeds
}

fn packs_back(block: &ledger::Block) {
    let ledger::pack::Packed { head, signatures, body } = ledger::pack::pack(block);
    let mut again = ledger::pack::unpack_head(block.number, &block.hash, &head).unwrap();
    ledger::pack::unpack_body(&mut again, block.receipts.len(), &signatures, &body).unwrap();
    again.tx_hashes.clone_from(&block.tx_hashes);
    assert!(again == *block);
}

pub fn history_records(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let (head, body) = input.split_at(input.len().min(80));
    if let Some(mut block) = ledger::pack::unpack_head(7, &[3; 32], head) {
        for count in [1, 3] {
            digest.word(ledger::pack::unpack_body(&mut block, count, head, body).is_some() as u64);
        }
    }
    let mut record = input.to_vec();
    digest.word(ledger::decode(&record, HISTORY_SEED, ledger::Depth::Whole).is_some() as u64);
    ledger::seal(&mut record, HISTORY_SEED);
    let header = ledger::decode(&record, HISTORY_SEED, ledger::Depth::Header);
    let logs = ledger::decode(&record, HISTORY_SEED, ledger::Depth::Logs);
    let Some(whole) = ledger::decode(&record, HISTORY_SEED, ledger::Depth::Whole) else { return digest.finish() };
    assert!(header.is_some_and(|header| (header.number, header.hash, header.header) == (whole.number, whole.hash, whole.header.clone())));
    assert!(logs.is_some_and(|logs| logs.tx_hashes == whole.tx_hashes && logs.receipts.len() == whole.receipts.len()));
    packs_back(&whole);
    let draft = ledger::Draft {
        number: whole.number,
        hash: &whole.hash,
        header: &whole.header,
        timestamp_millis: whole.timestamp_millis,
        transactions: whole.transactions.iter().map(|raw| raw.as_slice()).collect(),
        tx_hashes: &whole.tx_hashes,
        senders: &whole.senders,
        receipts: &whole.receipts,
        withdrawals: &whole.withdrawals,
        access_list: &[],
    };
    assert!(draft.fits());
    let mut again = Vec::new();
    let extent = ledger::append_block(&mut again, HISTORY_SEED, &draft);
    let names_a_list = ledger::list_of(&record, HISTORY_SEED).is_some_and(|(_, len)| len != 0);
    assert!(names_a_list || again[..extent.len as usize] == record[..extent.len as usize]);
    assert!(ledger::decode(&record, HISTORY_SEED + 1, ledger::Depth::Header).is_none());
    digest.bytes(&again);
    digest.finish()
}

pub fn history_seeds() -> Vec<Vec<u8>> {
    let kinds = [0x7e, 0, 2];
    let bodies: Vec<Vec<u8>> = kinds.iter().map(|kind| sample_transaction(*kind)).collect();
    let receipts: Vec<ledger::Receipt> = (0..kinds.len())
        .map(|at| ledger::Receipt {
            type_byte: kinds[at],
            success: at != 1,
            gas_used: 21_000,
            cumulative_gas_used: 21_000 * (at as u64 + 1),
            logs: (0..at * 2).map(|topics| evm::Log { address: evm::Address::from([7; 20]), topics: [[9; 32]; 4], topic_count: topics, data: vec![1; 5 * topics] }).collect(),
            deposit_nonce: if at == 0 { Some(5) } else { None },
            deposit_receipt_version: if at == 0 { Some(1) } else { None },
        })
        .collect();
    let header = sample_header();
    (0..=kinds.len())
        .map(|count| {
            let mut out = Vec::new();
            ledger::append_block(
                &mut out,
                HISTORY_SEED,
                &ledger::Draft {
                    number: 1000 + count as u64,
                    hash: &evm::B256::from([3; 32]),
                    header: &header,
                    timestamp_millis: if count == 1 { Some(1_797_000_000_200) } else { None },
                    transactions: bodies[..count].iter().map(|raw| raw.as_slice()).collect(),
                    tx_hashes: &vec![evm::B256::from([4; 32]); count],
                    senders: &vec![evm::Address::from([5; 20]); count],
                    receipts: &receipts[..count],
                    withdrawals: if count == 2 { &[0xc1, 0xc0] } else { &[] },
                    access_list: if count == 3 { &[0xc0] } else { &[] },
                },
            );
            out
        })
        .collect()
}

pub fn compression(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut out = Vec::new();
    let limit = 1 << 20;
    if kind & 4 != 0 {
        let (past, plain) = data.split_at(data.len() * (*kind as usize >> 3) / 31);
        let samples: Vec<Vec<u8>> = past.chunks(64).map(|sample| sample.to_vec()).collect();
        let past = zstd::Past::trained(past.to_vec(), &samples);
        let (dictionary, mut packed) = (zstd::Dictionary::parse(&past.dictionary()).unwrap(), Vec::new());
        zstd::Encoder::new().compress(plain, Some(&past), &mut packed);
        assert!(zstd::decompress(&packed, Some(&dictionary), plain.len(), &mut out).is_ok() && out == plain);
        return digest.finish();
    }
    match kind & 3 {
        0 => digest.text(&brotli::decompress(data, limit, &mut out)),
        1 => digest.text(&inflate::decompress_zlib(data, limit, &mut out)),
        2 => digest.text(&inflate::decompress_raw(data, limit, &mut out)),
        _ => digest.text(&zstd::decompress(data, None, limit, &mut out)),
    }
    assert!(out.len() <= limit);
    digest.bytes(&out);
    digest.finish()
}

pub fn compression_seeds() -> Vec<Vec<u8>> {
    let zlib = vec![1, 0x78, 0x9c, 0x4b, 0x4c, 0x4c, 0x4c, 0x4a, 0x4a, 0x4a, 0x4e, 0x4e, 0x4e, 0x01, 0x00, 0x0e, 0x18, 0x03, 0x98];
    let raw = [vec![2], zlib[3..zlib.len() - 4].to_vec()].concat();
    let brotli = vec![0, 0x0b, 0x02, 0x80, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x03];
    let stored = vec![2, 1, 3, 0, 0xfc, 0xff, 7, 8, 9];
    vec![zlib, raw, brotli, stored]
}

pub fn derive_frames(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    if kind & 1 != 0 {
        let mut blob = data.to_vec();
        blob.resize(derive::BYTES_PER_BLOB, 0);
        match derive::decode_blob(&blob) {
            Ok(bytes) => digest.bytes(&bytes),
            Err(error) => digest.text(&error),
        }
        return digest.finish();
    }
    if kind & 2 != 0 {
        if let Ok(mut reader) = derive::BatchReader::new(data) {
            while let Some(batch) = reader.next_batch() {
                digest.text(&batch);
            }
        }
        return digest.finish();
    }
    if let Ok(mut frames) = derive::parse_frames(data) {
        derive::prune_frame_queue(&mut frames);
        for frame in &frames {
            digest.bytes(&frame.data);
            digest.word(frame.number as u64);
        }
        if let Some(first) = frames.first() {
            let mut channel = derive::Channel::new(first.id, 5);
            for frame in &frames {
                digest.text(&channel.add_frame(frame));
            }
            digest.bytes(&channel.data);
        }
    }
    digest.finish()
}

fn sample_single() -> Vec<u8> {
    let batch = derive::SingleBatch { parent_hash: [1; 32], epoch_num: 5, epoch_hash: [2; 32], timestamp: LATEST, transactions: vec![sample_transaction(2), vec![2, 3]] };
    let mut out = Vec::new();
    derive::encode_single_batch(&batch, &mut out);
    out
}

pub fn derive_seeds() -> Vec<Vec<u8>> {
    let frame = derive::Frame { id: [3; 16], number: 0, data: vec![5; 40], is_last: true };
    let mut frames = vec![0, 0];
    frame.encode_into(&mut frames);
    let batch = string(&sample_single());
    let stored = [vec![0x78, 0x01, 1], (batch.len() as u16).to_le_bytes().to_vec(), (!(batch.len() as u16)).to_le_bytes().to_vec(), batch].concat();
    vec![frames, [vec![2], stored].concat(), vec![1, 0, 0, 0, 0, 20, 1, 2, 3, 4]]
}

pub fn derive_batch(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    match derive::decode_batch(input) {
        Ok(batch) => digest.text(&batch),
        Err(error) => digest.text(&error),
    }
    digest.finish()
}

pub fn batch_seeds() -> Vec<Vec<u8>> {
    vec![sample_single()]
}

const PRECOMPILES: [u16; 20] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 0x100, 5, 8];

pub fn precompile_calls(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, data)) = input.split_first() else { return 0 };
    let index = PRECOMPILES[*kind as usize % PRECOMPILES.len()];
    let fork = if kind & 0x80 != 0 { chainspec::Fork::Isthmus } else { chainspec::BASE_MAINNET.fork_at(LATEST) };
    let natives = precompiles::BasePrecompiles::new(fork);
    let result = natives.run_index(index, data, 30_000_000);
    digest.word(result.gas_used);
    digest.word(result.status as u64);
    digest.bytes(&result.output);
    if result.status == evm::PrecompileStatus::Success {
        assert!(result.gas_used <= 30_000_000);
        if result.gas_used > 0 {
            let short = natives.run_index(index, data, result.gas_used - 1);
            assert!(short.status != evm::PrecompileStatus::Success);
        }
    }
    digest.finish()
}

fn g1() -> Vec<u8> {
    let mut point = vec![0u8; 64];
    point[31] = 1;
    point[63] = 2;
    point
}

pub fn precompile_seeds() -> Vec<Vec<u8>> {
    let word = |value: u8| [vec![0u8; 31], vec![value]].concat();
    let digest = keccak::keccak256(b"fuzz");
    let mut secret = [9u8; 32];
    secret[0] = 1;
    let (signature, recovery) = secp256k1::sign_recoverable(&secret, &digest).unwrap();
    let mut seeds = vec![
        [vec![0], digest.to_vec(), word(27 + recovery), signature.to_vec()].concat(),
        [vec![1], vec![1; 70]].concat(),
        [vec![2], vec![1; 70]].concat(),
        [vec![3], vec![1; 70]].concat(),
        [vec![4], word(1), word(1), word(1), vec![3, 5, 7]].concat(),
        [vec![4], word(40), word(3), word(40), vec![3; 40], vec![1, 0, 1], vec![0xf1; 40]].concat(),
        [vec![5], g1(), g1()].concat(),
        [vec![6], g1(), word(9)].concat(),
        [vec![7], g1(), vec![0; 128]].concat(),
        [vec![8], vec![0, 0, 0, 12], vec![7; 192], vec![0; 16], vec![1]].concat(),
        [vec![9], vec![1; 192]].concat(),
        [vec![17], vec![1; 160]].concat(),
    ];
    for (index, size) in [(10u8, 256), (11, 160), (12, 512), (13, 288), (14, 384), (15, 64), (16, 128)] {
        seeds.push([vec![index], vec![0; size]].concat());
    }
    seeds
}
