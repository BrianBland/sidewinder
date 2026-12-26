use std::sync::mpsc::channel;
use std::sync::Arc;

use beaconchain::Root;

use crate::beacon_door::{Ask, Body, Reply, EVENTS};
use crate::beacon_routes::{flag, hex, number, pairs, refusal, Api};
use crate::beacon_view::{Picture, TOPICS};

fn root_before(api: &Api, picture: &Picture, slot: u64) -> Root {
    match picture.before(slot) {
        Some(link) => link.root,
        None => api.hub.stored_before(slot).map_or([0; 32], |(_, root)| root),
    }
}

fn head(api: &Api, before: Option<&Picture>, now: &Picture, state: &Root, out: &mut Vec<u8>) {
    let per_epoch = api.hub.network.preset.slots_per_epoch;
    let epoch = now.head.slot / per_epoch;
    out.push(b'{');
    number(out, "slot", now.head.slot);
    hex(out, "block", &now.head.node.root);
    hex(out, "state", state);
    flag(out, "epoch_transition", before.is_some_and(|before| before.head.slot / per_epoch != epoch));
    hex(out, "previous_duty_dependent_root", &root_before(api, now, (epoch.saturating_sub(1) * per_epoch).saturating_sub(1)));
    hex(out, "current_duty_dependent_root", &root_before(api, now, (epoch * per_epoch).saturating_sub(1)));
    flag(out, "execution_optimistic", now.head.optimistic);
    out.push(b'}');
}

fn reorg(api: &Api, before: &Picture, now: &Picture, state: &Root, out: &mut Vec<u8>) -> bool {
    if now.link(&before.head.node.root).is_some() || before.head.node.root == now.head.node.root {
        return false;
    }
    let Some(shared) = now.links.iter().find(|link| before.link(&link.root).is_some()) else { return false };
    let old = api.state_root_of(before, &before.head.node.root).unwrap_or_default();
    out.push(b'{');
    number(out, "slot", now.head.slot);
    number(out, "depth", before.head.slot.saturating_sub(shared.slot));
    hex(out, "old_head_block", &before.head.node.root);
    hex(out, "new_head_block", &now.head.node.root);
    hex(out, "old_head_state", &old);
    hex(out, "new_head_state", state);
    number(out, "epoch", now.head.slot / api.hub.network.preset.slots_per_epoch);
    flag(out, "execution_optimistic", now.head.optimistic);
    out.push(b'}');
    true
}

pub fn start(api: Arc<Api>) -> Result<(), String> {
    let (changes, changed) = channel();
    api.hub.watch(changes);
    let work = move || {
        for (before, now) in changed {
            let bus = &api.hub.bus;
            let moved = before.as_ref().is_none_or(|before| before.head.node.root != now.head.node.root);
            let mut out = Vec::new();
            if moved && (bus.wants(0) || bus.wants(4)) {
                let state = api.state_root_of(&now, &now.head.node.root).unwrap_or_default();
                if bus.wants(0) {
                    head(&api, before.as_deref(), &now, &state, &mut out);
                    bus.tell(0, &out);
                }
                out.clear();
                if bus.wants(4) && before.as_ref().is_some_and(|before| reorg(&api, before, &now, &state, &mut out)) {
                    bus.tell(4, &out);
                }
            }
            if bus.wants(3) && before.as_ref().is_some_and(|before| before.head.finalized.root != now.head.finalized.root) {
                out.clear();
                out.push(b'{');
                hex(&mut out, "block", &now.head.finalized.root);
                hex(&mut out, "state", &api.state_root_of(&now, &now.head.finalized.root).unwrap_or_default());
                number(&mut out, "epoch", now.head.finalized.epoch);
                flag(&mut out, "execution_optimistic", now.links.last().is_none_or(|link| link.optimistic));
                out.push(b'}');
                bus.tell(3, &out);
            }
        }
    };
    std::thread::Builder::new().name(String::from("beacon-api-events")).spawn(work).map(drop).map_err(|error| error.to_string())
}

impl Api {
    pub fn events(&self, ask: &Ask) -> Result<Reply, Reply> {
        if ask.post {
            return Err(refusal(405, "this route takes GET"));
        }
        let mut mask = 0u32;
        for (name, value) in pairs(ask.query).ok_or_else(|| refusal(400, "invalid query: Invalid query string"))? {
            if name != b"topics" {
                continue;
            }
            for topic in value.split(|byte| *byte == b',') {
                let at = TOPICS.iter().position(|held| held.as_bytes() == topic).ok_or_else(|| refusal(400, "unable to parse query"))?;
                mask |= 1 << at;
            }
        }
        if mask == 0 {
            return Err(refusal(400, "missing field `topics`"));
        }
        let events = self.hub.bus.listen(mask).ok_or_else(|| refusal(503, "too many readers of events"))?;
        Ok(Reply { status: 200, kind: EVENTS, headers: Vec::new(), body: Body::Events(events) })
    }
}
