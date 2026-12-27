use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

use beacon::Network;
use beaconchain::Root;

use crate::beacon_chain::{unix_ms, Event, Gate, Shut, Word};
use crate::run::hex;
use crate::{consensus, fetch, halt};

const MOST_BLOCK_BYTES: usize = 32 << 20;

fn get(source: &str, path: &str, accept: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    fetch::get(&format!("{}{}", source.trim_end_matches('/'), path), accept, MOST_BLOCK_BYTES, &mut |_, piece| {
        bytes.extend_from_slice(piece);
        Ok(())
    })?;
    Ok(bytes)
}

fn block(source: &str, name: &str) -> Result<Vec<u8>, String> {
    get(source, &format!("/eth/v2/beacon/blocks/{}", name), "application/octet-stream")
}

fn texts_after(text: &str, key: &str) -> Vec<String> {
    let quoted = format!("\"{}\":\"", key);
    text.split(&quoted).skip(1).filter_map(|rest| rest.split('"').next()).map(String::from).collect()
}

fn told_by(source: &str) -> Result<Event, String> {
    let head = String::from_utf8_lossy(&get(source, "/eth/v1/beacon/headers/head", "application/json")?).into_owned();
    let checkpoints = String::from_utf8_lossy(&get(source, "/eth/v1/beacon/states/head/finality_checkpoints", "application/json")?).into_owned();
    let root = texts_after(&head, "root").first().map(|text| consensus::root("the head", text)).ok_or("no head")?;
    let epochs: Vec<u64> = texts_after(&checkpoints, "epoch").iter().filter_map(|text| text.parse().ok()).collect();
    let roots: Vec<Root> = texts_after(&checkpoints, "root").iter().map(|text| consensus::root("a checkpoint", text)).collect();
    let ([_, justified, finalized], [_, justified_root, finalized_root]) = (epochs.as_slice(), roots.as_slice()) else { return Err(String::from("no checkpoints")) };
    Ok(Event::Told { root, justified: (*justified, *justified_root), finalized: (*finalized, *finalized_root) })
}

fn serve(source: &str, events: &Gate, heard: &Receiver<Word>) {
    while let Ok(word) = heard.try_recv() {
        match word {
            Word::Ask(root) => match block(source, &format!("0x{}", hex(&root))) {
                Ok(body) => drop(events.send(Event::Block(body))),
                Err(reason) => say!("W\tblock\t0x{}\t{}", hex(&root), reason),
            },
            Word::AskPayload(root) => drop(events.send(Event::Payload(root))),
            _ => {}
        }
    }
}

pub fn follow(source: &str, network: &Network, from: u64, events: &Gate, heard: &Receiver<Word>, stopping: &AtomicBool) {
    let mut slot = from + 1;
    while !stopping.load(Ordering::Acquire) {
        serve(source, events, heard);
        let unix = unix_ms();
        let now = network.slot_at(unix);
        let into = unix.saturating_sub(network.slot_start_ms(now));
        if slot > now || (slot == now && into < network.slot_ms / 2) {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        match block(source, &slot.to_string()) {
            Ok(body) => {
                if events.send(Event::Block(body)) == Err(Shut::Full) {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            }
            Err(reason) if reason.ends_with("status 404") => say!("I\tempty\tslot={}", slot),
            Err(reason) => {
                say!("W\tblocks\tslot={}\t{}", slot, reason);
                std::thread::sleep(Duration::from_secs(4));
                continue;
            }
        }
        slot += 1;
    }
}

pub fn compare(source: &str, network: &Network, events: &Sender<Event>) {
    let mut compared = 0;
    while !halt::asked() {
        std::thread::sleep(Duration::from_millis(50));
        let unix = unix_ms();
        let now = network.slot_at(unix);
        let into = unix.saturating_sub(network.slot_start_ms(now));
        if !source.is_empty() && compared < now && into > network.slot_ms * 5 / 6 {
            compared = now;
            match told_by(source) {
                Ok(event) => drop(events.send(event)),
                Err(reason) => say!("W\ttold\t{}", reason),
            }
        }
    }
}
