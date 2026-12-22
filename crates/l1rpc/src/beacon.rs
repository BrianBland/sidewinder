use crate::block::BlobClaim;
use crate::field;
use crate::field::Fault;

pub struct Sidecar {
    pub index: u64,
    pub commitment: [u8; 48],
    pub blob: Vec<u8>,
}

fn data<'a>(document: &'a json::Document<'a>) -> Result<json::Value<'a>, Fault> {
    field::required(&document.root(), "data")
}

pub fn decode_genesis_time(reply: &[u8]) -> Result<u64, Fault> {
    let document = field::parse(reply)?;
    field::decimal_of(&field::required(&data(&document)?, "genesis_time")?, "genesis_time")
}

pub fn decode_seconds_per_slot(reply: &[u8]) -> Result<u64, Fault> {
    let document = field::parse(reply)?;
    let seconds = field::decimal_of(&field::required(&data(&document)?, "SECONDS_PER_SLOT")?, "SECONDS_PER_SLOT")?;
    if seconds == 0 {
        return Err(Fault::Invalid("SECONDS_PER_SLOT"));
    }
    Ok(seconds)
}

pub fn slot_at(genesis_time: u64, seconds_per_slot: u64, timestamp: u64) -> Option<u64> {
    if seconds_per_slot == 0 || timestamp < genesis_time {
        return None;
    }
    let elapsed = timestamp - genesis_time;
    if elapsed % seconds_per_slot != 0 {
        return None;
    }
    Some(elapsed / seconds_per_slot)
}

pub fn decode_sidecars(reply: &[u8]) -> Result<Vec<Sidecar>, Fault> {
    let document = field::parse(reply)?;
    let list = data(&document)?;
    if list.kind() != json::Kind::Array {
        return Err(Fault::Invalid("data"));
    }
    let mut sidecars: Vec<Sidecar> = Vec::with_capacity(list.len());
    let mut items = list.iter_array();
    loop {
        let item = match items.next() {
            Some(item) => item,
            None => break,
        };
        let mut blob: Vec<u8> = Vec::with_capacity(derive::BYTES_PER_BLOB);
        field::bytes(&item, "blob", &mut blob)?;
        if blob.len() != derive::BYTES_PER_BLOB {
            return Err(Fault::Invalid("blob"));
        }
        sidecars.push(Sidecar {
            index: field::decimal_of(&field::required(&item, "index")?, "index")?,
            commitment: field::fixed::<48>(&item, "kzg_commitment")?,
            blob: blob,
        });
    }
    Ok(sidecars)
}

pub fn missing_blob(claims: &[BlobClaim], sidecars: &[Sidecar]) -> Option<BlobClaim> {
    let mut index: usize = 0;
    while index < claims.len() {
        let claim = claims[index];
        let mut found = false;
        let mut at: usize = 0;
        while at < sidecars.len() {
            if derive::commitment_matches_versioned_hash(&sidecars[at].commitment, &claim.versioned_hash) {
                found = true;
            }
            at += 1;
        }
        if !found {
            return Some(claim);
        }
        index += 1;
    }
    None
}
