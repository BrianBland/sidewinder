use beaconchain::chain::Head;
use beaconnet::kinds::KINDS;
use beaconnet::node::Tally;
use meter::{Counter, Gauge, Histogram, Kind, Page};

const IMPORT: [u64; meter::BOUNDS] = [1_000_000, 2_000_000, 3_000_000, 5_000_000, 7_500_000, 10_000_000, 15_000_000, 20_000_000, 30_000_000, 50_000_000, 75_000_000, 100_000_000, 200_000_000, 500_000_000, 1_000_000_000];
const DELAY: [u64; meter::BOUNDS] = [250_000_000, 500_000_000, 750_000_000, 1_000_000_000, 1_250_000_000, 1_500_000_000, 1_750_000_000, 2_000_000_000, 2_500_000_000, 3_000_000_000, 4_000_000_000, 5_000_000_000, 6_000_000_000, 8_000_000_000, 12_000_000_000];
const TOPICS: [&str; KINDS] = [
    "block", "aggregate", "attestation", "voluntary_exit", "proposer_slashing", "attester_slashing", "credential_change", "sync_contribution", "data_column", "payload", "payload_attestation", "bid", "proposer_preferences",
];

static SLOTS: [Gauge; 4] = [const { Gauge::new() }; 4];
static OPTIMISTIC: Gauge = Gauge::new();
static PEERS: Gauge = Gauge::new();
static MESSAGES: [Counter; KINDS] = [const { Counter::new() }; KINDS];
static ASKS: Counter = Counter::new();
static ASKS_FAILED: Counter = Counter::new();
static ANSWERS: Counter = Counter::new();
static SERVED: Counter = Counter::new();
static IMPORTS: Histogram = Histogram::new(IMPORT);
static DELAYS: Histogram = Histogram::new(DELAY);
static REFUSED: Counter = Counter::new();
static REORGS: Counter = Counter::new();

pub fn clock(slot: u64) {
    SLOTS[0].set(Some(slot));
}

pub fn head(head: &Head, slots_per_epoch: u64, reorg: bool) {
    SLOTS[1].set(Some(head.slot));
    SLOTS[2].set(Some(head.justified.epoch * slots_per_epoch));
    SLOTS[3].set(Some(head.finalized.epoch * slots_per_epoch));
    OPTIMISTIC.set(Some(u64::from(head.optimistic)));
    REORGS.add(u64::from(reorg));
}

pub fn imported(nanos: u64, after_slot_start_ms: Option<u64>) {
    IMPORTS.observe(nanos);
    if let Some(delay) = after_slot_start_ms {
        DELAYS.observe(delay * 1_000_000);
    }
}

pub fn refused() {
    REFUSED.add(1);
}

pub fn peers() -> u64 {
    PEERS.value().unwrap_or(0)
}

pub fn network(peers: usize, tally: &Tally) {
    PEERS.set(Some(peers as u64));
    for (counter, count) in MESSAGES.iter().zip(tally.arrivals) {
        counter.set_total(count);
    }
    ASKS.set_total(tally.asks);
    ASKS_FAILED.set_total(tally.asks_failed);
    ANSWERS.set_total(tally.questions.iter().sum());
    SERVED.set_total(tally.bytes_out);
}

pub fn write(page: &mut Page) {
    if SLOTS[0].value().is_none() {
        return;
    }
    page.family(b"sidewinder_beacon_slot", Kind::Gauge, b"Slots of the beacon chain: the clock's, the head's, the first of the justified and of the finalized epoch.");
    for (of, slot) in ["clock", "head", "justified", "finalized"].iter().zip(&SLOTS) {
        if let Some(slot) = slot.value() {
            page.sample(b"sidewinder_beacon_slot", &[(b"of", of.as_bytes())], slot);
        }
    }
    page.gauge(b"sidewinder_beacon_head_optimistic", b"1 while the payload of the head has not been executed yet.", OPTIMISTIC.value());
    page.gauge(b"sidewinder_beacon_peers", b"Connected peers of the full consensus client.", PEERS.value());
    page.histogram(b"sidewinder_beacon_block_import_seconds", b"Checking a beacon block and adding it to the chain.", &IMPORTS);
    page.histogram(b"sidewinder_beacon_block_delay_seconds", b"From the start of a slot to the import of its beacon block, for blocks imported within their slot.", &DELAYS);
    page.counter(b"sidewinder_beacon_blocks_refused_total", b"Beacon blocks that break the rules.", REFUSED.total());
    page.counter(b"sidewinder_beacon_reorgs_total", b"Times the head moved to another branch.", REORGS.total());
    page.family(b"sidewinder_beacon_messages_received_total", Kind::Counter, b"Gossip of the beacon chain, each message once.");
    for (topic, count) in TOPICS.iter().zip(&MESSAGES) {
        page.sample(b"sidewinder_beacon_messages_received_total", &[(b"topic", topic.as_bytes())], count.total());
    }
    page.counter(b"sidewinder_beacon_requests_sent_total", b"Requests to beacon peers.", ASKS.total());
    page.counter(b"sidewinder_beacon_requests_failed_total", b"Requests to beacon peers without a usable answer.", ASKS_FAILED.total());
    page.counter(b"sidewinder_beacon_requests_answered_total", b"Requests of beacon peers for blocks, payloads and data columns.", ANSWERS.total());
    page.counter(b"sidewinder_beacon_served_bytes_total", b"Bytes sent to beacon peers in answers.", SERVED.total());
}
