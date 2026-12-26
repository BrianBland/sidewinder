use beacon::custody;
use clnet::swarm::Now;
use multiaddr::PeerId;

use crate::wire::Status;

pub struct Friend<X> {
    pub conn: u64,
    pub ip: [u8; 4],
    pub status: Option<Status>,
    pub status_ms: u64,
    pub metadata_asked: bool,
    pub custody: u64,
    pub node_id: Option<[u8; 32]>,
    pub columns: Vec<u64>,
    pub agent: Vec<u8>,
    pub strikes: u32,
    pub window_ms: u64,
    pub window_count: u32,
    pub more: X,
}

pub struct Friends<X> {
    pub list: Vec<Friend<X>>,
    most_strikes: u32,
    most_inbound: u32,
    inbound_window_ms: u64,
}

pub fn node_id_of(peer: &PeerId) -> Option<[u8; 32]> {
    let key = peer.secp256k1_key()?;
    let point = secp256k1::decompress_pubkey(&key)?;
    Some(keccak::keccak256(point.as_slice()))
}

pub fn columns_of(node_id: &[u8; 32], custody: u64) -> Vec<u64> {
    let mut held: Vec<u64> = Vec::new();
    let groups = custody::groups(node_id, custody);
    let mut at: usize = 0;
    while at < groups.len() {
        held.extend_from_slice(custody::columns_of_group(groups[at]).as_slice());
        at += 1;
    }
    held
}

impl<X> Friends<X> {
    pub fn new(most_strikes: u32, most_inbound: u32, inbound_window_ms: u64) -> Friends<X> {
        Friends { list: Vec::new(), most_strikes: most_strikes, most_inbound: most_inbound, inbound_window_ms: inbound_window_ms }
    }

    pub fn index(&self, conn: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.list.len() {
            if self.list[index].conn == conn {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn meet(&mut self, conn: u64, ip: [u8; 4], peer: &PeerId, now: Now, more: X) {
        self.list.push(Friend {
            conn: conn,
            ip: ip,
            status: None,
            status_ms: now.mono_ms,
            metadata_asked: false,
            custody: 0,
            node_id: node_id_of(peer),
            columns: Vec::new(),
            agent: Vec::new(),
            strikes: 0,
            window_ms: now.mono_ms,
            window_count: 0,
            more: more,
        });
    }

    pub fn lose(&mut self, conn: u64) -> Option<Friend<X>> {
        let index = self.index(conn)?;
        Some(self.list.swap_remove(index))
    }

    pub fn learn_custody(&mut self, conn: u64, custody: u64) -> bool {
        let index = match self.index(conn) {
            Some(index) => index,
            None => return false,
        };
        let friend = &mut self.list[index];
        if friend.custody == custody || custody > custody::GROUPS {
            return false;
        }
        friend.custody = custody;
        friend.columns = match &friend.node_id {
            Some(node_id) => columns_of(node_id, custody),
            None => Vec::new(),
        };
        true
    }

    pub fn admit(&mut self, index: usize, now: Now) -> bool {
        let friend = &mut self.list[index];
        if now.mono_ms.saturating_sub(friend.window_ms) > self.inbound_window_ms {
            friend.window_ms = now.mono_ms;
            friend.window_count = 0;
        }
        friend.window_count += 1;
        friend.window_count <= self.most_inbound
    }

    pub fn strike(&mut self, index: usize) -> bool {
        self.list[index].strikes += 1;
        self.list[index].strikes >= self.most_strikes
    }

    pub fn condemn(&mut self, index: usize) {
        self.list[index].strikes = self.most_strikes;
    }
}
