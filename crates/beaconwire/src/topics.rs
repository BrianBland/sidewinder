use beacon::config::Fork;
use beacon::config::Network;
use beacon::hash::same_bytes;
use clnet::swarm::Swarm;

use crate::wire;

pub const SLOTS_AHEAD: u64 = 8;
pub const EPOCHS_BEHIND: u64 = 2;

pub struct Topic<K> {
    pub name: Vec<u8>,
    pub fork: Fork,
    pub kind: K,
    pub digest: [u8; 4],
}

pub struct Topics<K> {
    pub list: Vec<Topic<K>>,
}

impl<K: Copy> Topics<K> {
    pub fn new() -> Topics<K> {
        Topics { list: Vec::new() }
    }

    pub fn index(&self, name: &[u8]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.list.len() {
            if same_bytes(self.list[index].name.as_slice(), name) {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn join(&mut self, swarm: &mut Swarm, digest: [u8; 4], fork: Fork, name: &[u8], kind: K, now_ms: u64) -> bool {
        let full = wire::topic(digest, name);
        if self.index(full.as_slice()).is_some() {
            return false;
        }
        swarm.subscribe(full.as_slice(), now_ms);
        self.list.push(Topic { name: full, fork: fork, kind: kind, digest: digest });
        true
    }

    pub fn leave(&mut self, swarm: &mut Swarm, index: usize, now_ms: u64) -> Topic<K> {
        let gone = self.list.swap_remove(index);
        swarm.unsubscribe(gone.name.as_slice(), now_ms);
        gone
    }

    pub fn retire(&mut self, swarm: &mut Swarm, network: &Network, epoch: u64, now_ms: u64) -> usize {
        if epoch < EPOCHS_BEHIND {
            return 0;
        }
        let digest = network.digest_at(epoch);
        let next = network.digest_at(epoch + 1);
        let old = network.digest_at(epoch - EPOCHS_BEHIND);
        let mut gone: usize = 0;
        let mut index: usize = 0;
        while index < self.list.len() {
            let own = self.list[index].digest;
            if same_bytes(own.as_slice(), digest.as_slice()) || same_bytes(own.as_slice(), next.as_slice()) || same_bytes(own.as_slice(), old.as_slice()) {
                index += 1;
            } else {
                self.leave(swarm, index, now_ms);
                gone += 1;
            }
        }
        gone
    }
}
