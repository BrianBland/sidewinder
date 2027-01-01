use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use beacon::Network;
use beaconchain::anchor::{self, Fault};
use beaconchain::{Anchor, Root};

const PATIENCE: Duration = Duration::from_secs(480);
const THREADS: usize = 8;
const MOST_EPOCHS_BELOW: u64 = 64;

#[derive(Default)]
pub struct Finals(Mutex<Vec<(u64, Root)>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Vouched,
    Below(u64),
    Denied,
    NotYet,
}

impl Finals {
    pub fn add(&self, slot: u64, root: Root) {
        if let Ok(mut finals) = self.0.lock() {
            if !finals.contains(&(slot, root)) {
                finals.push((slot, root));
            }
        }
    }

    pub fn standing(&self, slot: u64, root: &Root) -> Standing {
        let Ok(finals) = self.0.lock() else { return Standing::Denied };
        if finals.iter().any(|(_, last)| last == root) {
            return Standing::Vouched;
        }
        if finals.iter().any(|(last, _)| *last == slot) {
            return Standing::Denied;
        }
        match finals.iter().filter(|(last, _)| *last > slot).min() {
            Some((above, _)) => Standing::Below(*above),
            None => Standing::NotYet,
        }
    }
}

fn words_of(fault: Fault) -> &'static str {
    match fault {
        Fault::TooShort | Fault::NotAState => "not a beacon state",
        Fault::OtherNetwork => "a state of another network",
        Fault::OldFork => "a state from before the Fulu fork",
        Fault::BetweenBlocks => "a state of an empty slot, which no block vouches for",
    }
}

pub fn read(network: &Network, path: &str, finals: &Finals, stopping: &AtomicBool) -> Result<Option<(Anchor, Option<u64>)>, String> {
    let fail = |what: &str| format!("{path}: {what}");
    let started = Instant::now();
    let bytes = std::fs::read(path).map_err(|error| fail(&error.to_string()))?;
    let loaded = started.elapsed();
    let anchor = anchor::read(network, &bytes, THREADS).map_err(|fault| fail(words_of(fault)))?;
    println!("I\tcheckpoint\tstate\tslot={}\tbytes={}\tload_ms={}\tread_ms={}\t{}", anchor.slot, bytes.len(), loaded.as_millis(), (started.elapsed() - loaded).as_millis(), path);
    let waited = Instant::now();
    while !stopping.load(Ordering::Acquire) {
        match finals.standing(anchor.slot, &anchor.root) {
            Standing::Below(above) if above - anchor.slot > MOST_EPOCHS_BELOW * network.preset.slots_per_epoch => return Err(fail(&format!("an old state, of slot {}", anchor.slot))),
            Standing::Vouched => return Ok(Some((anchor, None))),
            Standing::Below(above) => return Ok(Some((anchor, Some(above)))),
            Standing::Denied => return Err(fail(&format!("the state of slot {} is not one that this node's checkpoint leads to", anchor.slot))),
            Standing::NotYet if waited.elapsed() > PATIENCE => return Err(fail(&format!("nothing vouches for slot {}", anchor.slot))),
            Standing::NotYet => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_state_that_a_final_block_names_is_vouched_for() {
        let finals = Finals::default();
        assert_eq!(finals.standing(100, &[1; 32]), Standing::NotYet);
        finals.add(96, [2; 32]);
        assert_eq!(finals.standing(100, &[1; 32]), Standing::NotYet);
        finals.add(100, [1; 32]);
        finals.add(128, [3; 32]);
        assert_eq!(finals.standing(100, &[1; 32]), Standing::Vouched);
        assert_eq!(finals.standing(100, &[4; 32]), Standing::Denied);
        assert_eq!(finals.standing(112, &[4; 32]), Standing::Below(128));
        assert_eq!(finals.standing(90, &[4; 32]), Standing::Below(96));
        assert_eq!(finals.standing(160, &[4; 32]), Standing::NotYet);
    }

    #[test]
    fn a_state_of_another_network_or_of_the_last_slot_of_time_is_refused() {
        let network = Network::hoodi();
        let path = std::env::temp_dir().join(format!("sw-checkpoint-test-{}", std::process::id()));
        for (genesis, word) in [([9u8; 32], "another network"), (network.genesis_validators_root, "not a beacon state")] {
            let mut body = vec![0u8; 4096];
            body[8..40].copy_from_slice(&genesis);
            body[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
            std::fs::write(&path, &body).unwrap();
            let fault = read(&network, path.to_str().unwrap(), &Finals::default(), &AtomicBool::new(false)).err().unwrap();
            assert!(fault.contains(word), "{fault}");
        }
        std::fs::remove_file(&path).unwrap();
    }
}
