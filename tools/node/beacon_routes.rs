use std::sync::{Arc, Mutex};

use beaconchain::Root;
use beaconjson::text::{decimal, put_quoted_decimal, put_quoted_hex};
use beaconstore::Kind;

use crate::beacon_chain::unix_ms;
use crate::beacon_door::{wants_bytes, Ask, Body, Desk, Reply, BYTES, JSON};
use crate::beacon_spec;
use crate::beacon_view::{Guest, Held, Hub, NetFacts, Picture, Readers, Slot};

const SYNCED_WITHIN: u64 = 32;
pub const NAME: &str = "sidewinder";
pub const VERSION: &str = "0.0.0";

pub struct Api {
    pub hub: Arc<Hub>,
    readers: Mutex<Vec<Readers>>,
}

#[derive(Clone, Copy)]
pub struct Found {
    pub root: Root,
    pub slot: u64,
    pub canonical: bool,
    pub optimistic: bool,
    pub finalized: bool,
}

pub fn refusal(status: u16, message: &str) -> Reply {
    let label = match status {
        400 => "BAD_REQUEST",
        404 => "NOT_FOUND",
        405 => "METHOD_NOT_ALLOWED",
        406 => "NOT_ACCEPTABLE",
        408 => "REQUEST_TIMEOUT",
        413 => "PAYLOAD_TOO_LARGE",
        415 => "UNSUPPORTED_MEDIA_TYPE",
        431 => "REQUEST_HEADER_FIELDS_TOO_LARGE",
        501 => "NOT_IMPLEMENTED",
        503 => "SERVICE_UNAVAILABLE",
        _ => "INTERNAL_SERVER_ERROR",
    };
    let mut out = json::Writer::new();
    out.begin_object();
    out.key(b"code");
    out.number_u64(status as u64);
    out.key(b"message");
    out.string(format!("{label}: {message}").as_bytes());
    out.key(b"stacktraces");
    out.begin_array();
    out.end_array();
    out.end_object();
    Reply { status, kind: JSON, headers: Vec::new(), body: Body::Whole(out.into_bytes()) }
}

pub fn key(out: &mut Vec<u8>, name: &str) {
    if !matches!(out.last(), Some(b'{') | Some(b'[') | None) {
        out.push(b',');
    }
    out.push(b'"');
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"\":");
}

pub fn text(out: &mut Vec<u8>, name: &str, value: &str) {
    key(out, name);
    out.push(b'"');
    out.extend_from_slice(value.as_bytes());
    out.push(b'"');
}

pub fn number(out: &mut Vec<u8>, name: &str, value: u64) {
    key(out, name);
    put_quoted_decimal(out, value);
}

pub fn hex(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    key(out, name);
    put_quoted_hex(out, bytes);
}

pub fn flag(out: &mut Vec<u8>, name: &str, value: bool) {
    key(out, name);
    out.extend_from_slice(if value { b"true" } else { b"false" });
}

pub fn begin(out: &mut Vec<u8>, version: Option<&str>, optimistic: bool, finalized: bool) {
    out.push(b'{');
    if let Some(version) = version {
        text(out, "version", version);
    }
    flag(out, "execution_optimistic", optimistic);
    flag(out, "finalized", finalized);
    key(out, "data");
}

pub fn whole(out: Vec<u8>) -> Reply {
    Reply { status: 200, kind: JSON, headers: Vec::new(), body: Body::Whole(out) }
}

pub fn versioned(mut reply: Reply, version: &'static str) -> Reply {
    reply.headers.push((b"Eth-Consensus-Version", version.as_bytes().to_vec()));
    reply
}

pub fn data(fill: impl FnOnce(&mut Vec<u8>)) -> Reply {
    let mut out = b"{\"data\":".to_vec();
    fill(&mut out);
    out.push(b'}');
    whole(out)
}

pub fn pairs(query: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    beaconjson::query::pairs(query)
}

pub fn root_of(text: &[u8]) -> Option<Root> {
    beaconjson::query::root_of(text)
}

pub fn shown(root: &Root) -> String {
    let mut out = Vec::with_capacity(66);
    beaconjson::text::put_hex(&mut out, root);
    String::from_utf8(out).unwrap_or_default()
}

fn address(ip: [u8; 4], kind: &str, port: u16, id: &[u8]) -> String {
    format!("/ip4/{}.{}.{}.{}/{kind}/{port}/p2p/{}", ip[0], ip[1], ip[2], ip[3], String::from_utf8_lossy(id))
}

fn guest(out: &mut Vec<u8>, guest: &Guest) {
    out.push(b'{');
    text(out, "peer_id", &String::from_utf8_lossy(&guest.peer_id));
    match &guest.enr {
        Some(enr) => text(out, "enr", &String::from_utf8_lossy(enr)),
        None => {
            key(out, "enr");
            out.extend_from_slice(b"null");
        }
    }
    text(out, "last_seen_p2p_address", &address(guest.ip, "tcp", guest.port, &guest.peer_id));
    text(out, "state", if guest.established { "connected" } else { "connecting" });
    text(out, "direction", if guest.outbound { "outbound" } else { "inbound" });
    out.push(b'}');
}

pub fn only_get(ask: &Ask) -> Result<(), Reply> {
    if ask.post { Err(refusal(405, "this route takes GET")) } else { Ok(()) }
}

impl Api {
    pub fn new(hub: Arc<Hub>) -> Api {
        Api { hub, readers: Mutex::new(Vec::new()) }
    }

    pub fn reading<T>(&self, work: impl FnOnce(&mut Readers) -> T) -> T {
        let held = self.readers.lock().ok().and_then(|mut held| held.pop());
        let mut readers = held.unwrap_or_else(|| self.hub.readers());
        let out = work(&mut readers);
        if let Ok(mut held) = self.readers.lock() {
            if held.len() < 64 {
                held.push(readers);
            }
        }
        out
    }

    fn net(&self) -> Result<Arc<NetFacts>, Reply> {
        self.hub.net().ok_or_else(|| refusal(503, "the node is not on the network yet"))
    }

    fn peer(&self, ask: &Ask, id: &[u8]) -> Result<Reply, Reply> {
        only_get(ask)?;
        if multiaddr::PeerId::from_base58(id).is_err() {
            return Err(refusal(400, "invalid peer ID"));
        }
        let net = self.net()?;
        let held = net.guests.iter().find(|guest| guest.peer_id == id).ok_or_else(|| refusal(404, "peer not found"))?;
        Ok(data(|out| guest(out, held)))
    }

    pub fn state_root_of(&self, picture: &Picture, root: &Root) -> Option<Root> {
        let found = self.at_root(picture, *root)?;
        let held = self.held(&found).ok()?;
        let message = held.message(self.hub.shapes_at(held.slot)).filter(|message| message.len() >= 80)?;
        message[48..80].try_into().ok()
    }

    pub fn picture(&self) -> Result<Arc<Picture>, Reply> {
        self.hub.picture().ok_or_else(|| refusal(503, "the node has no head yet"))
    }

    pub fn held(&self, found: &Found) -> Result<Arc<Held>, Reply> {
        self.reading(|readers| self.hub.block(&found.root, readers)).ok_or_else(|| refusal(404, &format!("beacon block with root {}{}", shown(&found.root), self.kept_from(found.slot))))
    }

    fn kept_from(&self, slot: u64) -> String {
        match self.hub.picture() {
            Some(picture) if slot < picture.since => format!(": this node keeps blocks from slot {} on", picture.since),
            _ => String::new(),
        }
    }

    fn at_root(&self, picture: &Picture, root: Root) -> Option<Found> {
        let final_slot = picture.final_slot();
        if let Some(link) = picture.link(&root) {
            return Some(Found { root, slot: link.slot, canonical: true, optimistic: link.optimistic, finalized: link.slot <= final_slot });
        }
        let place = self.hub.place(&root, Kind::Block)?;
        let settled = place.slot < final_slot;
        let optimistic = if settled { picture.links.last().is_none_or(|link| link.optimistic) } else { !picture.engine };
        Some(Found { root, slot: place.slot, canonical: settled, optimistic, finalized: settled })
    }

    pub fn at_slot(&self, picture: &Picture, slot: u64) -> Option<Found> {
        if slot > picture.head.slot {
            return None;
        }
        match picture.at(slot) {
            Slot::Block(root) => self.at_root(picture, root),
            Slot::Empty => None,
            Slot::Unknown => self.hub.stored_at(slot).first().and_then(|root| self.at_root(picture, *root)),
        }
    }

    pub fn block_id(&self, picture: &Picture, id: &[u8]) -> Result<Found, Reply> {
        let missing = |what: String| refusal(404, &format!("beacon block {what}"));
        match id {
            b"head" => self.at_root(picture, picture.head.node.root).ok_or_else(|| missing(String::from("at the head"))),
            b"finalized" => self.at_root(picture, picture.head.finalized.root).ok_or_else(|| missing(format!("with root {}", shown(&picture.head.finalized.root)))),
            b"justified" => self.at_root(picture, picture.head.justified.root).ok_or_else(|| missing(format!("with root {}", shown(&picture.head.justified.root)))),
            b"genesis" => self.at_slot(picture, 0).ok_or_else(|| missing(String::from("at slot 0"))),
            _ if id.starts_with(b"0x") => {
                let root = root_of(id).ok_or_else(|| refusal(400, "invalid block ID: a root is 32 bytes in hex"))?;
                self.at_root(picture, root).ok_or_else(|| missing(format!("with root {}", shown(&root))))
            }
            _ => {
                let slot = if id.first().is_some_and(|byte| byte.is_ascii_digit()) { decimal(id) } else { None };
                let slot = slot.ok_or_else(|| refusal(400, "invalid block ID: head, genesis, finalized, justified, a slot or a root"))?;
                self.at_slot(picture, slot).ok_or_else(|| missing(format!("at slot {slot}{}", self.kept_from(slot))))
            }
        }
    }

    fn header(&self, held: &Held, canonical: bool, out: &mut Vec<u8>) -> bool {
        let shapes = self.hub.shapes_at(held.slot);
        let (Some(message), Some(body_root)) = (held.message(shapes), held.body_root(shapes)) else { return false };
        if message.len() < 84 || held.ssz.len() < 100 {
            return false;
        }
        out.push(b'{');
        hex(out, "root", &held.root);
        flag(out, "canonical", canonical);
        out.extend_from_slice(b",\"header\":{\"message\":{");
        number(out, "slot", u64::from_le_bytes(message[..8].try_into().unwrap_or_default()));
        number(out, "proposer_index", u64::from_le_bytes(message[8..16].try_into().unwrap_or_default()));
        hex(out, "parent_root", &message[16..48]);
        hex(out, "state_root", &message[48..80]);
        hex(out, "body_root", &body_root);
        out.push(b'}');
        hex(out, "signature", &held.ssz[4..100]);
        out.extend_from_slice(b"}}");
        true
    }

    fn child_of(&self, picture: &Picture, parent: &Found) -> Option<Found> {
        if let Some(link) = picture.links.iter().rev().find(|link| link.parent == parent.root && link.root != parent.root) {
            return self.at_root(picture, link.root);
        }
        if !parent.canonical {
            return None;
        }
        let (slot, root) = self.hub.stored_after(parent.slot)?;
        if slot >= picture.final_slot() {
            return None;
        }
        self.at_root(picture, root)
    }

    fn headers(&self, ask: &Ask) -> Result<Reply, Reply> {
        only_get(ask)?;
        let picture = self.picture()?;
        let (mut slot, mut parent) = (None, None);
        for (name, value) in pairs(ask.query).ok_or_else(|| refusal(400, "invalid query: Invalid query string"))? {
            match name.as_slice() {
                b"slot" => slot = Some(decimal(&value).ok_or_else(|| refusal(400, "invalid query: Invalid query string"))?),
                b"parent_root" => parent = Some(root_of(&value).ok_or_else(|| refusal(400, "invalid query: Invalid query string"))?),
                _ => {}
            }
        }
        let found = match (slot, parent) {
            (None, None) => self.block_id(&picture, b"head")?,
            (None, Some(parent)) => {
                let above = self.at_root(&picture, parent).ok_or_else(|| refusal(404, &format!("beacon block with root {}", shown(&parent))))?;
                self.child_of(&picture, &above).ok_or_else(|| refusal(404, &format!("child of block with root {}", shown(&parent))))?
            }
            (Some(slot), _) => self.at_slot(&picture, slot).ok_or_else(|| refusal(404, &format!("beacon block at slot {slot}{}", self.kept_from(slot))))?,
        };
        let held = self.held(&found)?;
        if let (Some(slot), Some(parent)) = (slot, parent) {
            let shapes = self.hub.shapes_at(held.slot);
            if held.message(shapes).is_none_or(|message| message.len() < 48 || message[16..48] != parent) {
                return Err(refusal(404, &format!("no canonical block at slot {slot} with parent root {}", shown(&parent))));
            }
        }
        let mut out = Vec::with_capacity(1024);
        begin(&mut out, None, found.optimistic, found.finalized);
        out.push(b'[');
        if !self.header(&held, found.canonical, &mut out) {
            return Err(refusal(500, "a stored block could not be read"));
        }
        out.extend_from_slice(b"]}");
        Ok(whole(out))
    }

    fn block(&self, ask: &Ask, id: &[u8], what: &[u8]) -> Result<Reply, Reply> {
        only_get(ask)?;
        let picture = self.picture()?;
        let found = self.block_id(&picture, id)?;
        let mut out = Vec::new();
        if what == b"root" {
            begin(&mut out, None, found.optimistic, found.finalized);
            out.push(b'{');
            hex(&mut out, "root", &found.root);
            out.extend_from_slice(b"}}");
            return Ok(whole(out));
        }
        let held = self.held(&found)?;
        let shapes = self.hub.shapes_at(held.slot);
        let broken = || refusal(500, "a stored block could not be read");
        match what {
            b"header" => {
                begin(&mut out, None, found.optimistic, found.finalized);
                if !self.header(&held, found.canonical, &mut out) {
                    return Err(broken());
                }
                out.push(b'}');
                Ok(whole(out))
            }
            b"block" if wants_bytes(ask.accept) => Ok(versioned(Reply { status: 200, kind: BYTES, headers: Vec::new(), body: Body::Whole(held.ssz.clone()) }, shapes.name)),
            b"block" => {
                out.reserve(held.ssz.len() * 5 / 2 + 256);
                begin(&mut out, Some(shapes.name), found.optimistic, found.finalized);
                if !beaconjson::write(&shapes.plan, shapes.forms.signed_block, &held.ssz, &mut out) {
                    return Err(broken());
                }
                out.push(b'}');
                Ok(versioned(whole(out), shapes.name))
            }
            _ => {
                let message = held.message(shapes).ok_or_else(broken)?;
                let (body, inside) = shapes.plan.part(shapes.forms.block, message, "body").ok_or_else(broken)?;
                let (form, list) = shapes.plan.part(body, inside, "attestations").ok_or_else(broken)?;
                begin(&mut out, Some(shapes.name), found.optimistic, found.finalized);
                if !beaconjson::write(&shapes.plan, form, list, &mut out) {
                    return Err(broken());
                }
                out.push(b'}');
                Ok(versioned(whole(out), shapes.name))
            }
        }
    }

    fn node(&self, ask: &Ask, version: &[u8], what: &[u8]) -> Result<Reply, Reply> {
        only_get(ask)?;
        match (version, what) {
            (b"v1", b"version") => Ok(data(|out| {
                out.push(b'{');
                text(out, "version", &format!("{NAME}/{VERSION}/{}-{}", std::env::consts::ARCH, std::env::consts::OS));
                out.push(b'}');
            })),
            (b"v2", b"version") => Ok(data(|out| {
                out.extend_from_slice(b"{\"beacon_node\":{");
                text(out, "code", "SW");
                text(out, "name", NAME);
                text(out, "version", VERSION);
                text(out, "commit", "0x00000000");
                out.extend_from_slice(b"}}");
            })),
            (b"v1", b"syncing") => {
                let picture = self.picture()?;
                let distance = self.hub.network.slot_at(unix_ms()).saturating_sub(picture.head.slot);
                Ok(data(|out| {
                    out.push(b'{');
                    flag(out, "is_syncing", distance > SYNCED_WITHIN);
                    flag(out, "is_optimistic", picture.head.optimistic);
                    flag(out, "el_offline", !picture.engine);
                    number(out, "head_slot", picture.head.slot);
                    number(out, "sync_distance", distance);
                    out.push(b'}');
                }))
            }
            (b"v1", b"identity") => {
                let net = self.net()?;
                Ok(data(|out| {
                    out.push(b'{');
                    text(out, "peer_id", &String::from_utf8_lossy(&net.peer_id));
                    text(out, "enr", &String::from_utf8_lossy(&net.enr));
                    for (name, kind, held) in [("p2p_addresses", "tcp", net.tcp), ("discovery_addresses", "udp", net.udp)] {
                        key(out, name);
                        out.push(b'[');
                        if let Some((ip, port)) = held {
                            out.push(b'"');
                            out.extend_from_slice(address(ip, kind, port, &net.peer_id).as_bytes());
                            out.push(b'"');
                        }
                        out.push(b']');
                    }
                    out.extend_from_slice(b",\"metadata\":{");
                    number(out, "seq_number", net.seq);
                    hex(out, "attnets", &net.attnets.to_le_bytes());
                    hex(out, "syncnets", &[net.syncnets]);
                    number(out, "custody_group_count", net.custody);
                    out.extend_from_slice(b"}}");
                }))
            }
            (b"v1", b"peer_count") => {
                let net = self.net()?;
                let connected = net.guests.iter().filter(|guest| guest.established).count();
                Ok(data(|out| {
                    out.push(b'{');
                    number(out, "connected", connected as u64);
                    number(out, "connecting", (net.guests.len() - connected) as u64);
                    number(out, "disconnected", 0);
                    number(out, "disconnecting", 0);
                    out.push(b'}');
                }))
            }
            (b"v1", b"peers") => {
                let net = self.net()?;
                let (mut states, mut directions) = (Vec::new(), Vec::new());
                let bad = || refusal(400, "invalid query: Invalid query string");
                for (name, value) in pairs(ask.query).ok_or_else(bad)? {
                    for part in value.split(|byte| *byte == b',') {
                        match (name.as_slice(), part) {
                            (b"state", b"connected" | b"connecting" | b"disconnected" | b"disconnecting") => states.push(part.to_vec()),
                            (b"direction", b"inbound" | b"outbound") => directions.push(part.to_vec()),
                            (b"state" | b"direction", _) => return Err(bad()),
                            _ => {}
                        }
                    }
                }
                let wanted = |guest: &&Guest| {
                    let state: &[u8] = if guest.established { b"connected" } else { b"connecting" };
                    let direction: &[u8] = if guest.outbound { b"outbound" } else { b"inbound" };
                    (states.is_empty() || states.iter().any(|held| held == state)) && (directions.is_empty() || directions.iter().any(|held| held == direction))
                };
                let mut out = b"{\"data\":[".to_vec();
                let mut count = 0u64;
                for held in net.guests.iter().filter(wanted) {
                    if count > 0 {
                        out.push(b',');
                    }
                    guest(&mut out, held);
                    count += 1;
                }
                out.extend_from_slice(format!("],\"meta\":{{\"count\":{count}}}}}").as_bytes());
                Ok(whole(out))
            }
            (b"v1", b"health") => {
                let picture = self.picture()?;
                let distance = self.hub.network.slot_at(unix_ms()).saturating_sub(picture.head.slot);
                let sound = distance <= SYNCED_WITHIN && !picture.head.optimistic && picture.engine;
                Ok(Reply { status: if sound { 200 } else { 206 }, kind: b"", headers: Vec::new(), body: Body::Whole(Vec::new()) })
            }
            _ => Err(refusal(404, "no such route")),
        }
    }

    fn spec_value(&self, name: &str, out: &mut Vec<u8>) -> bool {
        let network = &self.hub.network;
        let quoted = |out: &mut Vec<u8>, value: u64| put_quoted_decimal(out, value);
        let forks = ["GENESIS", "ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU", "GLOAS"];
        if let Some((fork, part)) = name.split_once("_FORK_") {
            let Some(scheduled) = forks.iter().position(|held| *held == fork).and_then(|at| network.forks.get(at)) else { return false };
            match part {
                "VERSION" => put_quoted_hex(out, &scheduled.version),
                _ => quoted(out, scheduled.epoch),
            }
            return true;
        }
        match name {
            "CONFIG_NAME" => {
                out.push(b'"');
                out.extend_from_slice(self.hub.name.as_bytes());
                out.push(b'"');
            }
            "ATTESTER_SLASHINGS_DISABLED_EPOCH" => quoted(out, network.attester_slashings_disabled_epoch),
            "DEPOSIT_CHAIN_ID" | "DEPOSIT_NETWORK_ID" => quoted(out, self.hub.chain_id),
            "BLOB_SCHEDULE" => {
                out.push(b'[');
                for limit in network.blob_schedule.iter().skip(1) {
                    out.push(b'{');
                    number(out, "EPOCH", limit.epoch);
                    number(out, "MAX_BLOBS_PER_BLOCK", limit.blobs);
                    out.push(b'}');
                    out.push(b',');
                }
                if out.last() == Some(&b',') {
                    out.pop();
                }
                out.push(b']');
            }
            "GAS_LIMIT_SCHEDULE" => {
                out.extend_from_slice(b"[{");
                number(out, "EPOCH", network.fork_epoch(beacon::Fork::Gloas));
                number(out, "GAS_LIMIT", 200_000_000);
                out.extend_from_slice(b"}]");
            }
            _ => return false,
        }
        true
    }

    fn own(&self, name: &str) -> Option<&'static str> {
        beacon_spec::of(self.hub.name).iter().find(|(held, _)| *held == name).map(|(_, value)| *value)
    }

    fn config(&self, ask: &Ask, what: &[u8]) -> Result<Reply, Reply> {
        only_get(ask)?;
        match what {
            b"spec" => {
                let mut out = Vec::with_capacity(16 * 1024);
                out.extend_from_slice(b"{\"data\":{");
                for (name, value) in beacon_spec::KEYS {
                    key(&mut out, name);
                    match (value.is_empty(), self.own(name)) {
                        (false, _) => out.extend_from_slice(format!("\"{value}\"").as_bytes()),
                        (true, Some(value)) => out.extend_from_slice(format!("\"{value}\"").as_bytes()),
                        (true, None) => {
                            if !self.spec_value(name, &mut out) {
                                return Err(refusal(500, &format!("{name} is not known for this network")));
                            }
                        }
                    }
                }
                out.extend_from_slice(b"}}");
                Ok(whole(out))
            }
            b"fork_schedule" => Ok(data(|out| {
                out.push(b'[');
                let mut before = self.hub.network.forks.first().map_or([0; 4], |first| first.version);
                for scheduled in self.hub.network.forks.iter().filter(|scheduled| scheduled.epoch != u64::MAX) {
                    out.push(b'{');
                    hex(out, "previous_version", &before);
                    hex(out, "current_version", &scheduled.version);
                    number(out, "epoch", scheduled.epoch);
                    out.extend_from_slice(b"},");
                    before = scheduled.version;
                }
                if out.last() == Some(&b',') {
                    out.pop();
                }
                out.push(b']');
            })),
            b"deposit_contract" => {
                let address = self.own("DEPOSIT_CONTRACT_ADDRESS").ok_or_else(|| refusal(500, "the deposit contract of this network is not known"))?;
                Ok(data(|out| {
                    out.push(b'{');
                    number(out, "chain_id", self.hub.chain_id);
                    text(out, "address", address);
                    out.push(b'}');
                }))
            }
            _ => Err(refusal(404, "no such route")),
        }
    }

    fn genesis(&self, ask: &Ask) -> Result<Reply, Reply> {
        only_get(ask)?;
        let network = &self.hub.network;
        Ok(data(|out| {
            out.push(b'{');
            number(out, "genesis_time", network.genesis_time);
            hex(out, "genesis_validators_root", &network.genesis_validators_root);
            hex(out, "genesis_fork_version", &network.forks.first().map_or([0; 4], |first| first.version));
            out.push(b'}');
        }))
    }

    fn heads(&self, ask: &Ask) -> Result<Reply, Reply> {
        only_get(ask)?;
        let picture = self.picture()?;
        Ok(data(|out| {
            out.extend_from_slice(b"[{");
            number(out, "slot", picture.head.slot);
            hex(out, "root", &picture.head.node.root);
            flag(out, "execution_optimistic", picture.head.optimistic);
            out.extend_from_slice(b"}]");
        }))
    }

    fn route(&self, ask: &Ask) -> Result<Reply, Reply> {
        let parts: Vec<&[u8]> = ask.path.split(|byte| *byte == b'/').collect();
        if parts.len() < 4 || !parts[0].is_empty() || parts[1] != b"eth" {
            return Err(refusal(404, "no such route"));
        }
        let version = parts[2];
        match (version, parts[3], &parts[4..]) {
            (_, b"node", [what]) => self.node(ask, version, what),
            (b"v1", b"node", [b"peers", id]) => self.peer(ask, id),
            (b"v1", b"events", []) => self.events(ask),
            (b"v1" | b"v2", b"beacon", [b"pool", what]) => self.pool(ask, version, what),
            (b"v1", b"config", [what]) => self.config(ask, what),
            (b"v1", b"beacon", [b"genesis"]) => self.genesis(ask),
            (b"v1", b"beacon", [b"headers"]) => self.headers(ask),
            (b"v1", b"beacon", [b"headers", id]) => self.block(ask, id, b"header"),
            (b"v1", b"beacon", [b"blocks", id, b"root"]) => self.block(ask, id, b"root"),
            (b"v2", b"beacon", [b"blocks", id, b"attestations"]) => self.block(ask, id, b"attestations"),
            (b"v2", b"beacon", [b"blocks", id]) => self.block(ask, id, b"block"),
            (b"v1" | b"v2", b"beacon", [b"blocks" | b"blinded_blocks"]) if ask.post => Err(refusal(501, "this node does not take blocks to publish")),
            (b"v1", b"beacon", [b"states", id, rest @ ..]) => self.states(ask, id, rest),
            (b"v1", b"beacon", [b"blobs", id]) => self.blobs(ask, id, false),
            (b"v1", b"beacon", [b"blob_sidecars", id]) => self.blobs(ask, id, true),
            (b"v1", b"beacon", [b"execution_payload_envelopes", id]) => self.envelope(ask, id),
            (b"v1", b"beacon", [b"execution_payload_envelopes" | b"execution_payload_bids"]) if ask.post => Err(refusal(501, "this node does not take payloads or bids to publish")),
            (b"v1", b"debug", [b"beacon", b"data_column_sidecars", id]) => self.column_sidecars(ask, id),
            (b"v2", b"debug", [b"beacon", b"heads"]) => self.heads(ask),
            (b"v2", b"debug", [b"beacon", b"states", id]) => self.debug_state(ask, id),
            (b"v1" | b"v2", b"debug", [b"fork_choice"]) => Err(refusal(501, "the fork choice of this node cannot be listed yet")),
            (_, b"validator", _) => Err(refusal(501, "validator duties are not served by this node")),
            _ => Err(refusal(404, "no such route")),
        }
    }
}

impl Desk for Api {
    fn answer(&self, ask: &Ask) -> Reply {
        match self.route(ask) {
            Ok(reply) => reply,
            Err(reply) => reply,
        }
    }

    fn refusal(&self, status: u16, message: &str) -> Reply {
        refusal(status, message)
    }
}
