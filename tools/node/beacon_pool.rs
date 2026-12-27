use std::time::{Duration, Instant};

use beacon::schema::TypeId;
use beaconnet::kinds::Kind;

use crate::beacon_chain::unix_ms;
use crate::beacon_door::{Ask, Body, Reply, JSON};
use crate::beacon_routes::{refusal, versioned, whole, Api};
use crate::beacon_view::{Picture, Said, Shapes};

const PATIENCE: Duration = Duration::from_secs(4);
const MOST_AT_ONCE: usize = 1_024;
const SUBNETS: u64 = 64;

pub fn form(shapes: &Shapes, name: &str) -> Option<TypeId> {
    shapes.forms.named.iter().find(|(held, _)| *held == name).map(|(_, id)| *id)
}

fn word(bytes: &[u8], at: usize) -> u64 {
    bytes.get(at..at + 8).and_then(|held| held.try_into().ok()).map_or(0, u64::from_le_bytes)
}

fn failed(what: &str, failures: &[(usize, String)]) -> Reply {
    let mut out = json::Writer::new();
    out.begin_object();
    out.key(b"code");
    out.number_u64(400);
    out.key(b"message");
    out.string(format!("BAD_REQUEST: error processing {what}").as_bytes());
    out.key(b"failures");
    out.begin_array();
    for (index, message) in failures {
        out.begin_object();
        out.key(b"index");
        out.number_u64(*index as u64);
        out.key(b"message");
        out.string(message.as_bytes());
        out.end_object();
    }
    out.end_array();
    out.end_object();
    Reply { status: 400, kind: JSON, headers: Vec::new(), body: Body::Whole(out.into_bytes()) }
}

impl Api {
    fn subnet(&self, picture: &Picture, bytes: &[u8]) -> Option<u8> {
        let per_epoch = self.hub.network.preset.slots_per_epoch;
        let (committee, slot) = (word(bytes, 0), word(bytes, 16));
        let held = picture.epochs.committees.iter().find(|held| held.epoch == slot / per_epoch)?;
        if committee >= held.per_slot() {
            return None;
        }
        Some(((held.per_slot() * (slot % per_epoch) + committee) % SUBNETS) as u8)
    }

    fn offer(&self, kind: Kind, gloas: bool, bytes: Vec<u8>) -> Result<(), String> {
        let saying = self.hub.submit(kind, gloas, bytes).ok_or("the node cannot take it now")?;
        let until = Instant::now() + PATIENCE;
        let mut held = saying.held.lock().map_err(|_| String::from("the node cannot take it now"))?;
        loop {
            match *held {
                Some(Said::Accepted) | Some(Said::Ignored) => return Ok(()),
                Some(Said::Rejected) => return Err(String::from("refused by the rules of the gossip topic")),
                None => {}
            }
            let left = until.checked_duration_since(Instant::now()).ok_or("not judged in time: what it refers to is not here yet")?;
            held = saying.ready.wait_timeout(held, left).map_err(|_| String::from("the node cannot take it now"))?.0;
        }
    }

    fn taken(&self, ask: &Ask, what: &[u8]) -> Result<Reply, Reply> {
        let picture = self.picture()?;
        let slot = self.hub.network.slot_at(unix_ms());
        let (shapes, gloas) = (self.hub.shapes_at(slot), self.hub.is_gloas(slot));
        let (name, listed, label) = match what {
            b"attestations" => ("SingleAttestation", true, "attestations"),
            b"voluntary_exits" => ("SignedVoluntaryExit", false, "the exit"),
            b"proposer_slashings" => ("ProposerSlashing", false, "the slashing"),
            b"attester_slashings" => ("AttesterSlashing", false, "the slashing"),
            b"bls_to_execution_changes" => ("SignedBLSToExecutionChange", true, "the changes"),
            b"payload_attestations" => ("PayloadAttestationMessage", true, "payload attestations"),
            b"sync_committees" => return Err(refusal(501, "this node does not carry the topics of sync committee messages")),
            _ => return Err(refusal(404, "no such route")),
        };
        if ask.kind.is_some_and(|kind| !kind.trim_ascii().to_ascii_lowercase().starts_with(JSON)) {
            return Err(refusal(415, "the body has to be application/json"));
        }
        let id = form(shapes, name).ok_or_else(|| refusal(400, &format!("{name} is not known in {}", shapes.name)))?;
        let document = json::Document::parse(ask.body).map_err(|_| refusal(400, "the body is not JSON"))?;
        let root = document.root();
        let mut items = Vec::new();
        if listed {
            if root.kind() != json::Kind::Array || root.len() > MOST_AT_ONCE {
                return Err(refusal(400, "the body has to be a list, of at most 1024"));
            }
            let mut cursor = root.iter_array();
            while let Some(item) = cursor.next() {
                items.push(item);
            }
        } else {
            items.push(root);
        }
        let mut failures = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let mut bytes = Vec::new();
            if let Err(fault) = beaconjson::read(&shapes.plan, id, item, &mut bytes) {
                failures.push((index, format!("not a {name}: {fault:?}")));
                continue;
            }
            let kind = match what {
                b"attestations" => match self.subnet(&picture, &bytes) {
                    Some(subnet) => Kind::Attestation(subnet),
                    None => {
                        failures.push((index, String::from("its slot or committee is not one this node knows the committees of")));
                        continue;
                    }
                },
                b"voluntary_exits" => Kind::Exit,
                b"proposer_slashings" => Kind::ProposerSlashing,
                b"attester_slashings" => Kind::AttesterSlashing,
                b"bls_to_execution_changes" => Kind::BlsChange,
                _ => Kind::PayloadAttestation,
            };
            if let Err(reason) = self.offer(kind, gloas, bytes) {
                failures.push((index, reason));
            }
        }
        match (failures.first(), listed) {
            (None, _) => Ok(Reply { status: 200, kind: b"", headers: Vec::new(), body: Body::Whole(Vec::new()) }),
            (Some(_), true) => Err(failed(label, &failures)),
            (Some((_, reason)), false) => Err(refusal(400, &format!("{label}: {reason}"))),
        }
    }

    pub fn pool(&self, ask: &Ask, version: &[u8], what: &[u8]) -> Result<Reply, Reply> {
        let second = matches!(what, b"attestations" | b"attester_slashings");
        if second != (version == b"v2") {
            return Err(refusal(404, "no such route"));
        }
        if ask.post {
            return self.taken(ask, what);
        }
        let name = self.hub.shapes_at(self.hub.network.slot_at(unix_ms())).name;
        match what {
            b"attestations" | b"attester_slashings" | b"payload_attestations" => Ok(versioned(whole(format!("{{\"version\":\"{name}\",\"data\":[]}}").into_bytes()), name)),
            b"proposer_slashings" | b"voluntary_exits" | b"bls_to_execution_changes" => Ok(whole(b"{\"data\":[]}".to_vec())),
            _ => Err(refusal(404, "no such route")),
        }
    }
}
