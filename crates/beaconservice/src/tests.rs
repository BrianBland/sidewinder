use beacon::config::BlobLimit;
use beacon::config::Fork;
use beacon::config::Network;
use beacon::config::Scheduled;
use beacon::config::MINIMAL_PRESET;
use beaconnet::service::Do;
use beaconnet::BeaconNet;
use beaconnet::Bounds;
use beaconnet::Kind;
use beaconnet::Out;
use beaconnet::Outcome;
use beaconnet::Reply;
use beaconnet::Settings;
use beaconnet::Standing;
use beaconwire::wire;
use beaconwire::wire::Asked;
use clnet::swarm::Machine;
use gossipsub::Validation;

use crate::Handle;

fn network(gloas: u64) -> Network {
    let names = [Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
    let mut forks = Vec::new();
    for (index, fork) in names.into_iter().enumerate() {
        let epoch = if fork == Fork::Gloas { gloas } else { 0 };
        forks.push(Scheduled { fork, epoch, version: [index as u8, 0, 0, 9] });
    }
    Network {
        preset: MINIMAL_PRESET,
        genesis_time: 1000,
        slot_ms: 12_000,
        genesis_validators_root: [7; 32],
        forks,
        blob_schedule: vec![BlobLimit { epoch: 0, blobs: 6 }],
        attester_slashings_disabled_epoch: u64::MAX,
    }
}

fn block(slot: u64, bytes: usize) -> Vec<u8> {
    let mut plain = slot.to_le_bytes().to_vec();
    let mut state = slot.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    while plain.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        plain.push(state as u8);
    }
    plain
}

fn lone(seed: u8, custody: u64) -> BeaconNet {
    let network = network(0);
    let now = clnet::reactor::clock();
    let slot = network.slot_at(now.wall_ms);
    let settings = Settings {
        network,
        bootnodes: Vec::new(),
        target_peers: 4,
        discovery: false,
        custody_groups: custody,
        standing: Standing { head_root: [seed; 32], head_slot: slot, finalized_root: [0; 32], finalized_epoch: 0, earliest_slot: slot },
        bounds: Bounds::USUAL,
    };
    BeaconNet::new(settings, &[seed; 32], now).unwrap()
}

fn wait_for<T>(handle: &Handle, seconds: u64, mut pick: impl FnMut(&Out) -> Option<T>) -> T {
    let started = std::time::Instant::now();
    while started.elapsed().as_secs() < seconds {
        for out in handle.wait(64, 50) {
            if let Some(found) = pick(&out) {
                return found;
            }
        }
    }
    panic!("nothing came in {seconds} s");
}

#[test]
fn two_services_talk_over_real_sockets_through_their_queues() {
    let any = [127, 0, 0, 1];
    let mut first = Handle::start(lone(1, 4), (any, 0), Some((any, 0)), 1_024, 1 << 24).unwrap();
    let port = loop {
        if let Some(view) = first.view() {
            break view.tcp_port;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let mut net = lone(2, 4);
    net.swarm().add_static_peer(None, any, port);
    let mut second = Handle::start(net, (any, 0), None, 1_024, 1 << 24).unwrap();
    let peer = wait_for(&second, 20, |out| if let Out::Status { conn, status } = out { Some((*conn, *status)) } else { None });
    assert!(peer.1.head_root == [1; 32]);
    assert!(second.send(Do::Ask { id: 7, asked: Asked::BlocksByRoot { roots: vec![[3; 32], [4; 32]] }, preferred: vec![peer.0], avoid: Vec::new(), budget: 1 << 20 }));
    let (ticket, asked) = wait_for(&first, 20, |out| if let Out::Question { ticket, asked, .. } = out { Some((*ticket, asked.clone())) } else { None });
    assert!(asked == Asked::BlocksByRoot { roots: vec![[3; 32], [4; 32]] });
    let digest = network(0).digest_at(0);
    let chunks = vec![wire::stored(digest, &block(3, 70_000)), wire::stored(digest, &block(4, 9))];
    assert!(first.send(Do::Answer { ticket, reply: Reply::Chunks { chunks, last: true } }));
    let (chunks, outcome) = wait_for(&second, 20, |out| if let Out::Answered { id: 7, chunks, outcome, .. } = out { Some((chunks.clone(), *outcome)) } else { None });
    assert!(outcome == Outcome::Complete && chunks.len() == 2 && chunks[0].plain == block(3, 70_000) && chunks[1].plain == block(4, 9));
    assert!(second.send(Do::Publish { kind: Kind::Exit, bytes: block(5, 112) }));
    let started = std::time::Instant::now();
    let mut ticket = None;
    while ticket.is_none() && started.elapsed().as_secs() < 20 {
        second.send(Do::Publish { kind: Kind::Exit, bytes: block(started.elapsed().as_millis() as u64 + 10, 112) });
        ticket = first.wait(64, 100).iter().find_map(|out| if let Out::Arrival { ticket, kind: Kind::Exit, .. } = out { Some(*ticket) } else { None });
    }
    assert!(first.send(Do::Verdict { ticket: ticket.unwrap(), outcome: Validation::Ignore }));
    assert!(first.view().unwrap().peers == 1 && first.view().unwrap().tally.questions[1] == 1);
    second.stop();
    first.stop();
    assert!(first.view().unwrap().peers == 0 && !first.send(Do::Stop) == false);
}
