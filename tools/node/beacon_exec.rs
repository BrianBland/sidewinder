use beacon::blocks::field_of;
use beacon::config::Fork;
use beacon::execution::{self, Execution};
use beacon::types::Types;
use beacon::Network;
use lightclient::HeadEvent;

use crate::consensus::Sight;

const BODY_PAYLOAD: usize = 9;
const BODY_REQUESTS: usize = 12;

pub type Tell = Box<dyn Fn(Sight) + Send + Sync>;

pub struct Feeder {
    types: [Types; 2],
    pub tell: Tell,
}

impl Feeder {
    pub fn new(network: &Network, tell: Tell) -> Feeder {
        Feeder { types: [Types::new(network.preset, Fork::Fulu), Types::new(network.preset, Fork::Gloas)], tell }
    }

    fn block(&self, signed: &[u8]) -> Option<Execution> {
        let types = &self.types[0];
        let block = types.schema.fields(types.signed_block?, signed)?.first()?.of(signed);
        let spans = types.schema.fields(types.block?, block)?;
        let (parent, body) = (spans.get(2)?.of(block), spans.get(4)?.of(block));
        execution::read(types, field_of(types, body, BODY_PAYLOAD)?.of(body), field_of(types, body, BODY_REQUESTS)?.of(body), parent.try_into().ok()?)
    }

    fn envelope(&self, signed: &[u8]) -> Option<Execution> {
        let types = &self.types[1];
        let envelope = types.schema.fields(types.signed_envelope?, signed)?.first()?.of(signed);
        let spans = types.schema.fields(types.envelope?, envelope)?;
        execution::read(types, spans.first()?.of(envelope), spans.get(1)?.of(envelope), spans.get(4)?.of(envelope).try_into().ok()?)
    }

    pub fn feed(&self, gloas: bool, bytes: &[u8]) {
        if let Some(found) = if gloas { self.envelope(bytes) } else { self.block(bytes) } {
            (self.tell)(Sight::Head(HeadEvent::Payload { hash: found.hash, header: found.header, body: found.body, bal: found.access_list }));
        }
    }
}
