use std::sync::mpsc::{channel, Sender};
use std::time::{Duration, Instant};

use beaconchain::{Chain, Root};
use beaconstore::{Kind, Place};

use crate::beacon_api::Answer;
use crate::beacon_chain::Disk;
use crate::beacon_door::{wants_bytes, Ask, Body, Reply, BYTES};
use crate::beacon_pool::form;
use beaconjson::query::numbers;

use crate::beacon_routes::{begin, only_get, pairs, refusal, shown, versioned, whole, Api};
use crate::beacon_view::{Held, Job, Step};

const PATIENCE: Duration = Duration::from_secs(5);
const COLUMNS: u64 = 128;
const ENOUGH: usize = 64;

struct Lookup {
    root: Root,
    tell: Sender<Vec<Place>>,
}

impl Job for Lookup {
    fn step(&mut self, chain: &mut Chain<Disk>, _until: Instant) -> Step {
        let _ = self.tell.send(chain.shelf().columns_of(&self.root));
        Step::Done
    }
}

pub fn listed(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(items.iter().map(|item| item.len() + 4).sum());
    let mut at = items.len() * 4;
    for item in items {
        out.extend_from_slice(&(at as u32).to_le_bytes());
        at += item.len();
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

impl Api {
    fn columns_held(&self, root: &Root) -> Result<Vec<Place>, Reply> {
        let (tell, hear) = channel();
        if !self.hub.ask(Box::new(Lookup { root: *root, tell })) {
            return Err(refusal(503, "the chain is not running"));
        }
        hear.recv_timeout(PATIENCE).map_err(|_| refusal(503, "the chain had no time to look in its store"))
    }

    fn blob_hashes(&self, held: &Held) -> Option<Vec<Root>> {
        let shapes = self.hub.shapes_at(held.slot);
        let message = held.message(shapes)?;
        let (body, inside) = shapes.plan.part(shapes.forms.block, message, "body")?;
        let (_, list) = if held.gloas {
            let (signed, wrapped) = shapes.plan.part(body, inside, "signed_execution_payload_bid")?;
            let (bid, plain) = shapes.plan.part(signed, wrapped, "message")?;
            shapes.plan.part(bid, plain, "blob_kzg_commitments")?
        } else {
            shapes.plan.part(body, inside, "blob_kzg_commitments")?
        };
        Some(beacon::columns::versioned_hashes(list))
    }

    pub fn column_sidecars(&self, ask: &Ask, id: &[u8]) -> Result<Reply, Reply> {
        only_get(ask)?;
        let picture = self.picture()?;
        let found = self.block_id(&picture, id)?;
        let wanted = numbers(ask.query, b"indices", COLUMNS).ok_or_else(|| refusal(400, "unable to parse query"))?;
        let shapes = self.hub.shapes_at(found.slot);
        let sidecar = form(shapes, "DataColumnSidecar").ok_or_else(|| refusal(500, "column sidecars have no form here"))?;
        let mut columns = Vec::new();
        for place in self.columns_held(&found.root)? {
            let Kind::Column(index) = place.kind else { continue };
            if wanted.as_ref().is_some_and(|wanted| !wanted.contains(&u64::from(index))) {
                continue;
            }
            columns.push(self.reading(|readers| self.hub.column(&place, readers)).ok_or_else(|| refusal(500, "a stored column could not be read"))?);
        }
        if wants_bytes(ask.accept) {
            return Ok(versioned(Reply { status: 200, kind: BYTES, headers: Vec::new(), body: Body::Whole(listed(&columns)) }, shapes.name));
        }
        let mut out = Vec::with_capacity(columns.iter().map(|column| column.len() * 2 + 4096).sum::<usize>() + 256);
        begin(&mut out, Some(shapes.name), found.optimistic, found.finalized);
        out.push(b'[');
        for (at, column) in columns.iter().enumerate() {
            if at > 0 {
                out.push(b',');
            }
            if !beaconjson::write(&shapes.plan, sidecar, column, &mut out) {
                return Err(refusal(500, "a stored column could not be read"));
            }
        }
        out.extend_from_slice(b"]}");
        Ok(versioned(whole(out), shapes.name))
    }

    pub fn blobs(&self, ask: &Ask, id: &[u8], sidecars: bool) -> Result<Reply, Reply> {
        only_get(ask)?;
        let picture = self.picture()?;
        let found = self.block_id(&picture, id)?;
        let unreadable = || refusal(400, "unable to parse query");
        let mut asked: Vec<Root> = Vec::new();
        for (name, value) in pairs(ask.query).ok_or_else(unreadable)? {
            let fine = match name.as_slice() {
                b"indices" if sidecars => numbers(ask.query, b"indices", u64::MAX).is_some(),
                b"versioned_hashes" if !sidecars => value.split(|byte| *byte == b',').all(|one| crate::beacon_routes::root_of(one).map(|hash| asked.push(hash)).is_some()),
                _ => true,
            };
            if !fine {
                return Err(unreadable());
            }
        }
        let held = self.held(&found)?;
        let shapes = self.hub.shapes_at(held.slot);
        if sidecars && held.gloas {
            return Err(refusal(400, "a block of gloas has no blob sidecars: its blobs are under /eth/v1/beacon/blobs"));
        }
        let hashes = self.blob_hashes(&held).ok_or_else(|| refusal(500, "a stored block could not be read"))?;
        let wanted: Vec<Root> = hashes.into_iter().filter(|hash| asked.is_empty() || asked.contains(hash)).collect();
        let mut blobs = Vec::new();
        if let (false, false, Some(shelf)) = (wanted.is_empty(), sidecars, self.shelf.get()) {
            blobs = match shelf.blobs(held.slot, &wanted) {
                Answer::Blobs(blobs) => blobs,
                Answer::Missing(reason) => return Err(refusal(404, reason)),
                Answer::Failed(reason) => return Err(refusal(503, &reason)),
            };
        } else if !wanted.is_empty() {
            let kept = self.columns_held(&found.root)?.len();
            return Err(refusal(500, &format!("blobs are put together from {ENOUGH} of the {COLUMNS} columns of a block, and this node keeps {kept} of this one")));
        }
        let version = if sidecars { Some(shapes.name) } else { None };
        let reply = if wants_bytes(ask.accept) {
            Reply { status: 200, kind: BYTES, headers: Vec::new(), body: Body::Whole(blobs.concat()) }
        } else {
            let mut out = Vec::with_capacity(blobs.iter().map(|blob| blob.len() * 2 + 8).sum::<usize>() + 256);
            begin(&mut out, version, found.optimistic, found.finalized);
            out.push(b'[');
            for (at, blob) in blobs.iter().enumerate() {
                out.extend_from_slice(if at > 0 { b",\"" } else { b"\"" });
                beaconjson::text::put_hex(&mut out, blob);
                out.push(b'"');
            }
            out.extend_from_slice(b"]}");
            whole(out)
        };
        Ok(if sidecars { versioned(reply, shapes.name) } else { reply })
    }

    pub fn envelope(&self, ask: &Ask, id: &[u8]) -> Result<Reply, Reply> {
        if ask.post {
            return Err(refusal(501, "this node does not take payload envelopes to publish"));
        }
        let picture = self.picture()?;
        let found = self.block_id(&picture, id)?;
        let none = || refusal(404, &format!("execution payload envelope for block root {}", shown(&found.root)));
        let ssz = self.reading(|readers| self.hub.envelope(&found.root, readers)).ok_or_else(none)?;
        let shapes = self.hub.shapes_at(found.slot);
        let signed = form(shapes, "SignedExecutionPayloadEnvelope").ok_or_else(none)?;
        if wants_bytes(ask.accept) {
            return Ok(versioned(Reply { status: 200, kind: BYTES, headers: Vec::new(), body: Body::Whole(ssz) }, shapes.name));
        }
        let mut out = Vec::with_capacity(ssz.len() * 5 / 2 + 256);
        begin(&mut out, Some(shapes.name), found.optimistic, found.finalized);
        if !beaconjson::write(&shapes.plan, signed, &ssz, &mut out) {
            return Err(refusal(500, "a stored payload envelope could not be read"));
        }
        out.push(b'}');
        Ok(versioned(whole(out), shapes.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_items_without_a_fixed_size_starts_with_where_each_begins() {
        assert_eq!(listed(&[]), Vec::<u8>::new());
        assert_eq!(listed(&[vec![1], Vec::new(), vec![2, 3]]), vec![12, 0, 0, 0, 13, 0, 0, 0, 13, 0, 0, 0, 1, 2, 3]);
        let long = listed(&[vec![7; 300], vec![9; 2]]);
        assert_eq!(&long[..8], &[8, 0, 0, 0, 52, 1, 0, 0]);
        assert_eq!(long.len(), 310);
    }
}
