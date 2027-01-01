use std::collections::BTreeMap;

use beacon::config::Network;
use beacon::light::{self, Header};
use beacon::store::Store;
use beacon::types::Types;
use beacon::Fork;

use crate::cases::{config_of, network_of, Env, Verdict};
use crate::source::Case;
use crate::yaml::Node;

const EXECUTION_ROOT_INDEX: u64 = 44;
const EXECUTION_ROOT_BRANCH: std::ops::Range<usize> = 2..7;

struct Forms {
    network: Network,
    fulu: Types,
    gloas: Types,
}

impl Forms {
    fn new(case: &Case, env: &Env, genesis_root: [u8; 32]) -> Result<Forms, String> {
        let network = network_of(&config_of(&case.yaml("config.yaml")?, env)?, genesis_root);
        Ok(Forms { fulu: Types::new(network.preset, Fork::Fulu), gloas: Types::new(network.preset, Fork::Gloas), network })
    }

    fn of(&self, digest: &Node) -> Result<&Types, String> {
        let text = digest.text().and_then(|text| text.strip_prefix("0x")).ok_or("no digest")?;
        let digest = u32::from_str_radix(text, 16).map_err(|_| "digest")?.to_be_bytes();
        match self.network.fork_of_digest(digest).ok_or("unknown digest")? {
            Fork::Fulu => Ok(&self.fulu),
            Fork::Gloas => Ok(&self.gloas),
        }
    }
}

fn header_is(network: &Network, header: &Header, expected: &Node) -> Verdict {
    let execution_root = match network.fork_of_slot(header.beacon.slot) {
        Fork::Fulu => beacon::hash::branch_root(&header.execution_hash, &header.execution_branch[EXECUTION_ROOT_BRANCH], EXECUTION_ROOT_INDEX),
        Fork::Gloas => header.execution_hash,
    };
    if expected.get("slot").number() != Some(header.beacon.slot) || expected.get("beacon_root").root() != Some(header.beacon.root) {
        return Err(format!("another header at slot {}", header.beacon.slot));
    }
    if expected.get("execution_root").root() != Some(execution_root) {
        return Err(format!("another execution root at slot {}", header.beacon.slot));
    }
    Ok(())
}

pub fn sync(case: &Case, env: &Env) -> Verdict {
    let meta = case.yaml("meta.yaml")?;
    let forms = Forms::new(case, env, meta.get("genesis_validators_root").root().ok_or("no genesis root")?)?;
    let network = &forms.network;
    let trusted = meta.get("trusted_block_root").root().ok_or("no trusted root")?;
    let bytes = case.ssz("bootstrap").ok_or("no bootstrap")?;
    let bootstrap = light::bootstrap_of(network, forms.of(meta.get("bootstrap_fork_digest"))?, &bytes).ok_or("bootstrap undecodable")?;
    let mut store = Store::new(network, &trusted, &bootstrap).map_err(|fault| format!("bootstrap: {fault:?}"))?;
    let steps = case.yaml("steps.yaml")?;
    for (at, step) in steps.list().ok_or("no steps")?.iter().enumerate() {
        if at > 0 && step.find("force_update").is_some() {
            return Ok(());
        }
        if let Some(step) = step.find("process_update") {
            let now = step.get("current_slot").number().ok_or("no slot")?;
            let bytes = case.ssz(step.get("update").text().ok_or("no update")?).ok_or("an update is missing")?;
            let update = light::update_of(network, forms.of(step.get("update_fork_digest"))?, &bytes).ok_or("undecodable")?;
            store.process(network, &update, now).map_err(|fault| format!("step {at}: {fault:?}"))?;
        }
        let step = step.find("process_update").or(step.find("upgrade_store")).ok_or(format!("step {at}: unknown"))?;
        header_is(network, &store.finalized, step.get("checks").get("finalized_header")).map_err(|fault| format!("step {at}: {fault}"))?;
        header_is(network, &store.head, step.get("checks").get("optimistic_header")).map_err(|fault| format!("step {at}: {fault}"))?;
    }
    Ok(())
}

fn named<'a>(node: &'a Node, out: &mut BTreeMap<&'a str, &'a Node>) {
    if let (Some(name), Some(digest)) = (node.get("data").text(), node.find("fork_digest")) {
        out.insert(name, digest);
    }
    for (_, inner) in node.pairs() {
        named(inner, out);
    }
    for inner in node.list().unwrap_or(&[]) {
        named(inner, out);
    }
}

fn headers_in(forms: &Forms, types: &Types, name: &str, bytes: &[u8]) -> Result<Vec<Header>, String> {
    let network = &forms.network;
    if name.starts_with("bootstrap_") {
        let bootstrap = light::bootstrap_of(network, types, bytes).ok_or("undecodable")?;
        Store::new(network, &bootstrap.header.beacon.root, &bootstrap).map_err(|fault| format!("{fault:?}"))?;
        return Ok(vec![bootstrap.header]);
    }
    let read = if name.starts_with("update_") {
        light::update_of
    } else if name.starts_with("finality_update_") {
        light::finality_update_of
    } else {
        light::optimistic_update_of
    };
    let update = read(network, types, bytes).ok_or("undecodable")?;
    let fork = network.fork_of_slot(update.attested.beacon.slot);
    let state = update.attested.beacon.state_root;
    if !update.sound || !update.attested.sound {
        return Err("a header does not hold".into());
    }
    if let Some(committee) = &update.committee {
        if !light::padded_branch_holds(&committee.root, &update.committee_branch, light::next_committee_index(fork), &state) {
            return Err("the committee branch does not hold".into());
        }
    }
    let mut out = vec![update.attested];
    if let Some(finalized) = update.finalized {
        let leaf = if finalized.empty { [0; 32] } else { finalized.beacon.root };
        if !light::padded_branch_holds(&leaf, &update.finality_branch, light::finality_index(fork), &state) {
            return Err("the finality branch does not hold".into());
        }
        out.extend((!finalized.empty).then_some(finalized));
    }
    Ok(out)
}

pub fn collection(case: &Case, env: &Env) -> Verdict {
    let state = case.ssz("initial_state").ok_or("no initial state")?;
    let forms = Forms::new(case, env, *state.get(8..).and_then(|rest| rest.first_chunk()).ok_or("a short state")?)?;
    let steps = case.yaml("steps.yaml")?;
    let mut given: BTreeMap<&str, &Node> = BTreeMap::new();
    named(&steps, &mut given);
    let mut made: Vec<Header> = Vec::new();
    for (name, digest) in given.iter().filter(|(name, _)| name.starts_with("block_")) {
        let (types, bytes) = (forms.of(digest)?, case.ssz(name).ok_or("a block is missing")?);
        let signed = types.schema.fields(types.blocks.signed_block, &bytes).ok_or("a block does not decode")?;
        made.push(beacon::blocks::light_header(types, signed[0].of(&bytes)).ok_or("no light header from a block")?);
    }
    let mut compared = 0;
    for (name, digest) in given.iter().filter(|(name, _)| !name.starts_with("block_")) {
        let (types, bytes) = (forms.of(digest)?, case.ssz(name).ok_or("an object is missing")?);
        for header in headers_in(&forms, types, name, &bytes).map_err(|fault| format!("{name}: {fault}"))? {
            if let Some(own) = made.iter().find(|own| own.beacon.root == header.beacon.root) {
                compared += 1;
                if *own != header {
                    return Err(format!("{name}: the header made from the block differs"));
                }
            }
        }
    }
    if compared == 0 { Err("no header was compared".into()) } else { Ok(()) }
}
