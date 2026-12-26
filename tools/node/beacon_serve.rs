use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};

use beaconnet::node::Reply;
use beaconstore::{Kind, Place, Reader};
use keyed::HashMap;

use crate::beacon_chain::Word;
use crate::beacon_net::Bell;

const PIECE_BYTES: usize = 1 << 20;

pub enum Errand {
    Open(u64, Vec<Place>),
    More(u64),
    Drop(u64),
}

fn piece(readers: &mut (Reader, Reader), left: &mut VecDeque<Place>) -> Reply {
    let (mut chunks, mut bytes) = (Vec::new(), 0);
    while bytes < PIECE_BYTES {
        let Some(place) = left.pop_front() else { break };
        let mut chunk = Vec::new();
        let reader = if let Kind::Column(_) = place.kind { &mut readers.1 } else { &mut readers.0 };
        match reader.read(&place, &mut chunk) {
            Ok(true) => {
                bytes += chunk.len();
                chunks.push(chunk);
            }
            _ if chunks.is_empty() => return Reply::Failed,
            _ => {
                left.clear();
                break;
            }
        }
    }
    Reply::Chunks { chunks, last: left.is_empty() }
}

fn work(errands: &Receiver<Errand>, readers: &mut (Reader, Reader), words: &Sender<Word>, bell: &Bell) {
    let mut open: HashMap<u64, VecDeque<Place>> = HashMap::default();
    while let Ok(errand) = errands.recv() {
        let (ticket, mut left) = match errand {
            Errand::Open(ticket, places) => (ticket, VecDeque::from(places)),
            Errand::More(ticket) => match open.remove(&ticket) {
                Some(left) => (ticket, left),
                None => continue,
            },
            Errand::Drop(ticket) => {
                open.remove(&ticket);
                continue;
            }
        };
        let reply = piece(readers, &mut left);
        if !left.is_empty() {
            open.insert(ticket, left);
        }
        if words.send(Word::Reply(ticket, reply)).is_err() {
            return;
        }
        bell.ring();
    }
}

pub fn start(mut readers: (Reader, Reader), words: Sender<Word>, bell: Bell) -> Result<Sender<Errand>, String> {
    let (errands, orders) = channel();
    let work = move || work(&orders, &mut readers, &words, &bell);
    std::thread::Builder::new().name(String::from("beacon-serve")).spawn(work).map_err(|error| error.to_string())?;
    Ok(errands)
}
