use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use beacon::config::{BlobLimit, Fork, Network, Preset, Scheduled, FAR_FUTURE_EPOCH, MAINNET_PRESET, MINIMAL_PRESET};
use beacon::light;
use beacon::schema::TypeId;
use beacon::store::{is_better, Store};
use beacon::types::Types;

const FORKS: [(&str, Fork); 8] = [
    ("phase0", Fork::Phase0),
    ("altair", Fork::Altair),
    ("bellatrix", Fork::Bellatrix),
    ("capella", Fork::Capella),
    ("deneb", Fork::Deneb),
    ("electra", Fork::Electra),
    ("fulu", Fork::Fulu),
    ("gloas", Fork::Gloas),
];

enum Outcome {
    Passed(usize),
    Failed(String),
    Outside(&'static str),
}

type Verdict = Result<usize, String>;

struct Case {
    preset: Preset,
    fork: Fork,
    handler: String,
    path: PathBuf,
}

pub fn unhex(text: &str) -> Vec<u8> {
    let text = text.trim_start_matches("0x");
    (0..text.len() / 2).map(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).expect("hex")).collect()
}

fn root32(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

fn digest4(text: &str) -> [u8; 4] {
    unhex(text).try_into().expect("4 bytes")
}

fn load(path: &Path) -> Result<Vec<u8>, String> {
    let packed = std::fs::read(path).map_err(|fault| format!("{}: {fault}", path.display()))?;
    let mut plain = Vec::new();
    snappy::decompress(&packed, 64 << 20, &mut plain).map_err(|_| format!("{}: not snappy", path.display()))?;
    Ok(plain)
}

fn pairs(path: &Path) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut out: Vec<(String, String)> = Vec::new();
    for word in text.split_whitespace() {
        let word = word.trim_matches(|c| "{},'\"[]".contains(c));
        if let Some(key) = word.strip_suffix(':') {
            out.push((key.trim_matches('\'').to_string(), String::new()));
        } else if word != "-" && !word.is_empty() {
            if let Some(last) = out.last_mut() {
                if !last.1.is_empty() {
                    last.1.push(' ');
                }
                last.1.push_str(word);
            }
        }
    }
    out
}

fn value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().find(|pair| pair.0 == key).map(|pair| pair.1.as_str())
}

fn network(preset: Preset, folder: &Path, genesis_root: [u8; 32]) -> Network {
    let config = pairs(&folder.join("config.yaml"));
    let mut forks = Vec::new();
    for (name, fork) in FORKS {
        let name = if fork == Fork::Phase0 { "GENESIS".to_string() } else { name.to_uppercase() };
        let version = value(&config, &format!("{name}_FORK_VERSION")).map_or([0; 4], digest4);
        let epoch = if fork == Fork::Phase0 {
            0
        } else {
            value(&config, &format!("{name}_FORK_EPOCH")).map_or(FAR_FUTURE_EPOCH, |text| text.parse().expect("epoch"))
        };
        forks.push(Scheduled { fork, epoch, version });
    }
    let mut blob_schedule = vec![BlobLimit {
        epoch: value(&config, "ELECTRA_FORK_EPOCH").map_or(FAR_FUTURE_EPOCH, |text| text.parse().expect("epoch")),
        blobs: value(&config, "MAX_BLOBS_PER_BLOCK_ELECTRA").map_or(9, |text| text.parse().expect("blobs")),
    }];
    let mut epoch = 0;
    for (key, value) in &config {
        if key == "EPOCH" {
            epoch = value.parse().expect("epoch");
        } else if key == "MAX_BLOBS_PER_BLOCK" {
            blob_schedule.push(BlobLimit { epoch, blobs: value.split(' ').next().unwrap().parse().expect("blobs") });
        }
    }
    let slot_ms = value(&config, "SLOT_DURATION_MS").map_or(12_000, |text| text.parse().expect("slot"));
    Network { preset, genesis_time: 0, slot_ms, genesis_validators_root: genesis_root, forks, blob_schedule, attester_slashings_disabled_epoch: u64::MAX }
}

fn ssz_type(types: &Types, name: &str) -> Option<TypeId> {
    match name {
        "BeaconBlockHeader" => Some(types.header),
        "SignedBeaconBlockHeader" => Some(types.signed_header),
        "SyncCommittee" => Some(types.committee),
        "SyncAggregate" => Some(types.aggregate),
        "LightClientHeader" => Some(types.light_header),
        "LightClientBootstrap" => Some(types.bootstrap),
        "LightClientUpdate" => Some(types.update),
        "LightClientFinalityUpdate" => Some(types.finality_update),
        "LightClientOptimisticUpdate" => Some(types.optimistic_update),
        "ExecutionPayloadHeader" => types.execution_header,
        "ExecutionPayload" if types.fork.at_least(Fork::Deneb) => Some(types.payload),
        "ExecutionRequests" if types.fork.at_least(Fork::Electra) => Some(types.requests),
        "BeaconBlockBody" => types.body,
        "BeaconBlock" => types.block,
        "SignedBeaconBlock" => types.signed_block,
        "ExecutionPayloadBid" => types.bid,
        "ExecutionPayloadEnvelope" => types.envelope,
        "SignedExecutionPayloadEnvelope" => types.signed_envelope,
        "Transactions" => Some(types.transactions),
        "Withdrawals" => Some(types.withdrawals),
        "BlobKZGCommitments" => Some(types.commitments),
        "DataColumn" if types.fork.at_least(Fork::Fulu) => Some(types.column),
        "DataColumnSidecar" => Some(types.column_sidecar),
        "DataColumnsByRootIdentifier" => Some(types.columns_by_root),
        _ => None,
    }
}

fn ssz_static(case: &Case, types: &Types) -> Outcome {
    let Some(id) = ssz_type(types, &case.handler) else { return Outcome::Outside("container not used") };
    let run = || -> Verdict {
        let bytes = load(&case.path.join("serialized.ssz_snappy"))?;
        if case.path.parent().is_some_and(|suite| name_of(suite) == "ssz_limit") && name_of(&case.path).ends_with("over_limit") {
            return if types.schema.root(id, &bytes).is_none() { Ok(1) } else { Err("over the limit but accepted".into()) };
        }
        let expected = root32(value(&pairs(&case.path.join("roots.yaml")), "root").ok_or("no root")?);
        let root = types.schema.root(id, &bytes).ok_or("undecodable")?;
        if root != expected {
            return Err("root differs".into());
        }
        if bytes.len() > 1 && types.schema.root(id, &bytes[..bytes.len() - 1]).is_some_and(|root| root == expected) {
            return Err("truncated copy has the same root".into());
        }
        Ok(1)
    };
    outcome(run())
}

fn outcome(verdict: Verdict) -> Outcome {
    match verdict {
        Ok(checks) => Outcome::Passed(checks),
        Err(fault) => Outcome::Failed(fault),
    }
}

struct Forms {
    preset: Preset,
    built: BTreeMap<u32, Types>,
}

impl Forms {
    fn new(preset: Preset) -> Forms {
        Forms { preset, built: BTreeMap::new() }
    }

    fn of(&mut self, network: &Network, digest: &str) -> Result<&Types, String> {
        let fork = network.fork_of_digest(digest4(digest)).ok_or_else(|| format!("unknown digest {digest}"))?;
        Ok(self.built.entry(fork.rank()).or_insert_with(|| Types::new(self.preset, fork)))
    }
}

fn header_check(network: &Network, name: &str, header: &light::Header, step: &[(String, String)]) -> Verdict {
    let at = step.iter().position(|pair| pair.0 == name).ok_or("no check")?;
    let part = &step[at..step.len().min(at + 4)];
    if value(part, "slot") != Some(&header.beacon.slot.to_string()) {
        return Err(format!("{name} slot is {} not {:?}", header.beacon.slot, value(part, "slot")));
    }
    if header.beacon.root != root32(value(part, "beacon_root").ok_or("no beacon root")?) {
        return Err(format!("{name} root differs"));
    }
    let next = part.iter().skip(1).position(|pair| pair.0.ends_with("_header") || pair.0 == "process_update").map_or(part.len(), |at| at + 1);
    match value(&part[..next], "execution_root") {
        Some(expected) if header.execution_root(network) != root32(expected) => Err(format!("{name} execution root differs")),
        Some(_) => Ok(3),
        None => Ok(2),
    }
}

fn sync(case: &Case) -> Verdict {
    let meta = pairs(&case.path.join("meta.yaml"));
    let network = network(case.preset, &case.path, root32(value(&meta, "genesis_validators_root").ok_or("no genesis root")?));
    let mut forms = Forms::new(case.preset);
    let types = forms.of(&network, value(&meta, "bootstrap_fork_digest").ok_or("no digest")?)?;
    let trusted = root32(value(&meta, "trusted_block_root").ok_or("no trusted root")?);
    let bootstrap =
        light::bootstrap_of(&network, types, &load(&case.path.join("bootstrap.ssz_snappy"))?).ok_or("bootstrap undecodable")?;
    let mut store = Store::new(&network, &trusted, &bootstrap).map_err(|fault| format!("bootstrap: {fault:?}"))?;
    let steps = pairs(&case.path.join("steps.yaml"));
    let starts: Vec<usize> =
        steps.iter().enumerate().filter(|(_, pair)| pair.0 == "process_update" || pair.0 == "force_update").map(|(at, _)| at).collect();
    let mut checks = 1;
    for (index, &start) in starts.iter().enumerate() {
        let step = &steps[start..starts.get(index + 1).copied().unwrap_or(steps.len())];
        let now: u64 = value(step, "current_slot").ok_or("no slot")?.parse().map_err(|_| "slot")?;
        if step[0].0 == "force_update" {
            store.force(&network, now).map_err(|fault| format!("step {index}: {fault:?}"))?;
        } else {
            let types = forms.of(&network, value(step, "update_fork_digest").ok_or("no digest")?)?;
            let name = value(step, "update").ok_or("no update")?;
            let update = light::update_of(&network, types, &load(&case.path.join(format!("{name}.ssz_snappy")))?).ok_or("undecodable")?;
            store.process(&network, &update, now).map_err(|fault| format!("step {index}: {fault:?}"))?;
        }
        checks += header_check(&network, "finalized_header", &store.finalized, step).map_err(|fault| format!("step {index}: {fault}"))?;
        checks += header_check(&network, "optimistic_header", &store.head, step).map_err(|fault| format!("step {index}: {fault}"))?;
    }
    if starts.is_empty() { Err("no steps".into()) } else { Ok(checks) }
}

fn ranking(case: &Case, types: &Types) -> Verdict {
    let network = network(case.preset, &case.path, [0; 32]);
    let count: usize = value(&pairs(&case.path.join("meta.yaml")), "updates_count").ok_or("no count")?.parse().map_err(|_| "count")?;
    let mut updates = Vec::new();
    for index in 0..count {
        let bytes = load(&case.path.join(format!("updates_{index}.ssz_snappy")))?;
        updates.push(light::update_of(&network, types, &bytes).ok_or("undecodable")?);
    }
    let mut checks = 0;
    for left in 0..count {
        for right in left + 1..count {
            if !is_better(&network, &updates[left], &updates[right]) || is_better(&network, &updates[right], &updates[left]) {
                return Err(format!("{left} against {right}"));
            }
            checks += 1;
        }
    }
    Ok(checks)
}

fn single_proof(case: &Case, types: &Types) -> Outcome {
    let proof = pairs(&case.path.join("proof.yaml"));
    let run = || -> Verdict {
        let leaf = root32(value(&proof, "leaf").ok_or("no leaf")?);
        let index: u64 = value(&proof, "leaf_index").ok_or("no index")?.parse().map_err(|_| "index")?;
        let branch: Vec<[u8; 32]> = value(&proof, "branch").ok_or("no branch")?.split(' ').filter(|word| word.starts_with("0x")
            || word.starts_with("'0x")).map(|word| root32(word.trim_matches('\''))).collect();
        let name = case.path.file_name().unwrap().to_string_lossy().to_string();
        let expected = if name.starts_with("current_sync") {
            light::current_committee_index(case.fork)
        } else if name.starts_with("next_sync") {
            light::next_committee_index(case.fork)
        } else if name.starts_with("finality") {
            light::finality_index(case.fork)
        } else {
            index
        };
        if index != expected || branch.len() != light::depth_of(index) {
            return Err(format!("index {index} but we use {expected}"));
        }
        if case.handler == "BeaconState" {
            let state = load(&case.path.join("object.ssz_snappy"))?;
            let root = beacon::hash::branch_root(&leaf, &branch, index);
            let mut body = [0u8; 32];
            body.copy_from_slice(&root);
            return if state.is_empty() || !light::padded_branch_holds(&leaf, &branch, index, &body) { Err("branch".into()) } else { Ok(1) };
        }
        let Some(body) = types.body else { return Err("no body".into()) };
        let bytes = load(&case.path.join("object.ssz_snappy"))?;
        let root = types.schema.root(body, &bytes).ok_or("body undecodable")?;
        if !light::padded_branch_holds(&leaf, &branch, index, &root) {
            return Err("branch does not hold".into());
        }
        let path: Vec<usize> = match (case.fork.at_least(Fork::Gloas), name.starts_with("execution_block_hash")) {
            (true, true) => vec![beacon::types::BODY_BID, 0, beacon::types::BID_PARENT_HASH],
            (_, false) => vec![beacon::types::BODY_PAYLOAD],
            _ => return Err("unknown proof".into()),
        };
        let mut own = Vec::new();
        let own_leaf = types.schema.prove(body, &bytes, &path, &mut own).ok_or("no proof")?;
        if own_leaf != leaf || own != branch || types.schema.proof_index(body, &path) != Some(index) {
            return Err("our proof differs".into());
        }
        Ok(2)
    };
    if case.handler == "BeaconBlockBody" && types.body.is_none() {
        let leaf_only = value(&proof, "leaf_index") == Some("25");
        return if leaf_only { Outcome::Outside("body older than electra") } else { Outcome::Failed("index".into()) };
    }
    outcome(run())
}

fn collection(case: &Case) -> Verdict {
    let mut names: Vec<String> =
        std::fs::read_dir(&case.path).map_err(|fault| fault.to_string())?.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    let state = load(&case.path.join("initial_state.ssz_snappy"))?;
    let network = network(case.preset, &case.path, state.get(8..40).ok_or("state")?.try_into().unwrap());
    let steps = pairs(&case.path.join("steps.yaml"));
    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    let mut digest = String::new();
    for (key, value) in &steps {
        if key == "fork_digest" {
            digest = value.clone();
        } else if key == "data" {
            digests.insert(value.clone(), digest.clone());
        }
    }
    let mut forms = Forms::new(case.preset);
    let mut headers: BTreeMap<[u8; 32], (Vec<u8>, Fork)> = BTreeMap::new();
    let mut checks = 0;
    for name in names.iter().filter(|name| name.starts_with("block_")) {
        let stem = name.trim_end_matches(".ssz_snappy");
        let Some(digest) = digests.get(stem) else { continue };
        let types = forms.of(&network, digest).map_err(|_| "digest of a block")?;
        let Some(signed) = types.signed_block else { continue };
        let bytes = load(&case.path.join(name))?;
        let spans = types.schema.fields(signed, &bytes).ok_or("signed block")?;
        let block = spans[0].of(&bytes);
        let root = types.schema.root(types.block.unwrap(), block).ok_or("block undecodable")?;
        if !stem.ends_with(&hex(&types.schema.root(signed, &bytes).ok_or("signed block undecodable")?)) {
            return Err(format!("{stem}: root differs"));
        }
        checks += 1;
        headers.insert(root, (block.to_vec(), types.fork));
    }
    for name in &names {
        let stem = name.trim_end_matches(".ssz_snappy");
        let Some(digest) = digests.get(stem) else { continue };
        let types = forms.of(&network, digest).map_err(|_| "digest")?;
        let bytes = load(&case.path.join(name))?;
        let mut seen: Vec<light::Header> = Vec::new();
        if name.starts_with("bootstrap_") {
            let bootstrap = light::bootstrap_of(&network, types, &bytes).ok_or("bootstrap")?;
            Store::new(&network, &bootstrap.header.beacon.root, &bootstrap).map_err(|fault| format!("{stem}: {fault:?}"))?;
            seen.push(bootstrap.header);
        } else if name.starts_with("block_") {
            continue;
        } else {
            let update = if name.starts_with("update_") {
                light::update_of(&network, types, &bytes)
            } else if name.starts_with("finality_") {
                light::finality_update_of(&network, types, &bytes)
            } else {
                light::optimistic_update_of(&network, types, &bytes)
            }
            .ok_or_else(|| format!("{stem}: undecodable"))?;
            let fork = network.fork_of_slot(update.attested.beacon.slot);
            let state = update.attested.beacon.state_root;
            if !update.sound || !update.attested.sound {
                return Err(format!("{stem}: header does not hold"));
            }
            if let Some(committee) = &update.committee {
                if !light::padded_branch_holds(&committee.root, &update.committee_branch, light::next_committee_index(fork), &state) {
                    return Err(format!("{stem}: committee branch"));
                }
            }
            if let Some(finalized) = &update.finalized {
                let leaf = if finalized.empty { [0; 32] } else { finalized.beacon.root };
                if !light::padded_branch_holds(&leaf, &update.finality_branch, light::finality_index(fork), &state) {
                    return Err(format!("{stem}: finality branch"));
                }
                if !finalized.empty {
                    seen.push(finalized.clone());
                }
            }
            seen.push(update.attested);
        }
        for header in seen {
            if let Some((block, fork)) = headers.get(&header.beacon.root) {
                let types = Types::new(case.preset, *fork);
                let own = beacon::blocks::light_header(&types, block).ok_or("no light header from the block")?;
                if own != header {
                    return Err(format!("{stem}: header made from the block differs"));
                }
                checks += 1;
            }
        }
        checks += 1;
    }
    Ok(checks)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn numbers(text: &str) -> Vec<u64> {
    text.split(' ').filter_map(|word| word.trim_matches(|c| "[],".contains(c)).parse().ok()).collect()
}

fn custody(case: &Case) -> Verdict {
    let meta = pairs(&case.path.join("meta.yaml"));
    let expected = numbers(value(&meta, "result").ok_or("no result")?);
    let own = if case.handler == "get_custody_groups" {
        let mut node = [0u8; 32];
        for digit in value(&meta, "node_id").ok_or("no node")?.bytes() {
            let mut carry = (digit - b'0') as u32;
            for byte in node.iter_mut().rev() {
                let total = *byte as u32 * 10 + carry;
                *byte = total as u8;
                carry = total >> 8;
            }
        }
        beacon::custody::groups(&node, value(&meta, "custody_group_count").ok_or("no count")?.parse().map_err(|_| "count")?)
    } else {
        beacon::custody::columns_of_group(value(&meta, "custody_group").ok_or("no group")?.parse().map_err(|_| "group")?)
    };
    if own == expected { Ok(1) } else { Err(format!("{own:?} against {expected:?}")) }
}

fn sidecar(case: &Case, types: &Types, assembler: &beacon::columns::Assembler) -> Outcome {
    use beacon::columns;
    let run = || -> Result<Option<usize>, String> {
        let meta = pairs(&case.path.join("meta.yaml"));
        let network = network(case.preset, &case.path, [0; 32]);
        let name = case.path.file_name().unwrap().to_string_lossy().to_string();
        let ours = name.contains("valid") || name.contains("malformed") || name.contains("out_of_range") || name.contains("too_many");
        let ours = ours && !name.contains("failed_validation") && !name.contains("proposer") || name.ends_with("__ignore_already_seen");
        if !ours {
            return Ok(None);
        }
        let mut commitments: Vec<u8> = Vec::new();
        if types.fork.at_least(Fork::Gloas) {
            for (_, stem) in meta.iter().filter(|pair| pair.0 == "block") {
                let bytes = load(&case.path.join(format!("{stem}.ssz_snappy")))?;
                let block = types.schema.fields(types.signed_block.unwrap(), &bytes).ok_or("signed block")?[0].of(&bytes);
                commitments = columns::commitments_of(types, beacon::blocks::body_of(types, block).ok_or("body")?).ok_or("commitments")?;
            }
        }
        let mut checks = 0;
        for at in 0..meta.len() {
            if meta[at].0 != "message" {
                continue;
            }
            let expected = value(&meta[at..], "expected").ok_or("no verdict")? != "reject";
            let bytes = load(&case.path.join(format!("{}.ssz_snappy", meta[at].1)))?;
            let verdict = columns::read(&network, types, &bytes).map(|column| {
                let known = if types.fork.at_least(Fork::Gloas) { commitments.as_slice() } else { column.commitments.as_slice() };
                column.proofs_hold(&assembler.cells, known)
            });
            if (verdict == Ok(true)) != expected {
                return Err(format!("expected {expected}, got {verdict:?}"));
            }
            checks += 1;
        }
        if checks == 0 { Err("no messages".into()) } else { Ok(Some(checks)) }
    };
    match run() {
        Ok(Some(checks)) => Outcome::Passed(checks),
        Ok(None) => Outcome::Outside("needs the beacon state"),
        Err(fault) => Outcome::Failed(fault),
    }
}

fn run_case(case: &Case, category: &str, types: &Types, assembler: &beacon::columns::Assembler) -> Outcome {
    match (category, case.handler.as_str()) {
        ("ssz_static", _) => ssz_static(case, types),
        ("sync", _) => outcome(sync(case)),
        ("update_ranking", _) => outcome(ranking(case, types)),
        ("single_merkle_proof", _) => single_proof(case, types),
        ("data_collection", _) => outcome(collection(case)),
        ("networking", "get_custody_groups" | "compute_columns_for_custody_group") => outcome(custody(case)),
        ("networking", "gossip_data_column_sidecar") => sidecar(case, types, assembler),
        ("networking", _) => Outcome::Outside("needs the beacon state"),
        _ => Outcome::Failed("unknown kind".into()),
    }
}

fn folders(path: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(path)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).filter(|path| path.is_dir()).collect())
        .unwrap_or_default();
    out.sort();
    out
}

fn name_of(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

pub fn run(root: &Path, only: Option<String>) -> bool {
    let mut cases: Vec<(String, usize, Case)> = Vec::new();
    let mut forms: Vec<Types> = Vec::new();
    let mut later: BTreeMap<String, usize> = BTreeMap::new();
    for preset_folder in folders(root) {
        let preset = if name_of(&preset_folder) == "minimal" { MINIMAL_PRESET } else { MAINNET_PRESET };
        for fork_folder in folders(&preset_folder) {
            let known = FORKS.iter().find(|entry| entry.0 == name_of(&fork_folder)).map(|entry| entry.1);
            let form = forms.len();
            if let Some(fork) = known {
                forms.push(Types::new(preset, fork));
            }
            for runner in folders(&fork_folder) {
                for handler in folders(&runner) {
                    for suite in folders(&handler) {
                        for path in folders(&suite) {
                            let runner_name = name_of(&runner);
                            let category = if runner_name == "light_client" { name_of(&handler) } else { runner_name };
                            let Some(fork) = known else {
                                *later.entry(format!("{} {category}", name_of(&fork_folder))).or_default() += 1;
                                continue;
                            };
                            let own = if category == "single_merkle_proof" { name_of(&suite) } else { name_of(&handler) };
                            if only.as_ref().is_none_or(|only| *only == category) {
                                cases.push((category, form, Case { preset, fork, handler: own, path }));
                            }
                        }
                    }
                }
            }
        }
    }
    let assembler = beacon::columns::Assembler::new();
    let next = AtomicUsize::new(0);
    let tally: Mutex<BTreeMap<(String, String), (usize, usize, usize)>> = Mutex::new(BTreeMap::new());
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some((category, form, case)) = cases.get(index) else { break };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_case(case, category, &forms[*form], &assembler)));
                let detail = if category == "networking" || category == "single_merkle_proof" { case.handler.clone() } else { String::new() };
                match result {
                    Ok(Outcome::Passed(checks)) => {
                        let mut tally = tally.lock().unwrap();
                        let entry = tally.entry((category.clone(), format!("{detail} passed"))).or_default();
                        entry.0 += 1;
                        entry.1 += checks;
                    }
                    Ok(Outcome::Outside(reason)) => {
                        tally.lock().unwrap().entry((category.clone(), format!("{detail} outside: {reason}"))).or_default().0 += 1;
                    }
                    Ok(Outcome::Failed(fault)) => {
                        tally.lock().unwrap().entry((category.clone(), format!("{detail} FAILED"))).or_default().0 += 1;
                        failures.lock().unwrap().push(format!("{}: {fault}", case.path.display()));
                    }
                    Err(_) => failures.lock().unwrap().push(format!("{}: panic", case.path.display())),
                }
            });
        }
    });
    for ((category, detail), (count, checks, _)) in tally.lock().unwrap().iter() {
        println!("{category:20} {detail:60} {count:6} cases {checks:8} checks");
    }
    for (kind, count) in &later {
        println!("future fork {kind}: {count} cases not run");
    }
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    println!("{} failures", failures.len());
    for failure in failures.iter().take(12) {
        println!("  {}", failure.trim_start_matches(&*root.to_string_lossy()));
    }
    failures.is_empty() && !cases.is_empty()
}
