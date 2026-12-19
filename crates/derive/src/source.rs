use types::TxType;

use crate::blob::commitment_matches_versioned_hash;
use crate::blob::decode_blob;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InboxKind {
    Calldata,
    Blob,
    UndecodableBlob,
    MissingBlob,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InboxData {
    pub sender: [u8; 20],
    pub kind: InboxKind,
    pub data: Vec<u8>,
}

pub struct BlobSidecar<'a> {
    pub commitment: &'a [u8; 48],
    pub blob: &'a [u8],
}

pub fn recover_sender<'a>(tx: &types::Transaction<'a>) -> Option<[u8; 20]> {
    let signature = match tx.signature() {
        Some(signature) => signature,
        None => return None,
    };
    let hash = match tx.signing_hash() {
        Some(hash) => hash,
        None => return None,
    };
    secp256k1::recover_address(&hash, &signature.r, &signature.s, signature.recovery_id)
}

fn find_blob<'a>(sidecars: &[BlobSidecar<'a>], versioned_hash: &[u8; 32]) -> Option<&'a [u8]> {
    let mut index = 0;
    while index < sidecars.len() {
        if commitment_matches_versioned_hash(sidecars[index].commitment, versioned_hash) {
            return Some(sidecars[index].blob);
        }
        index += 1;
    }
    None
}

pub fn collect_inbox_data<'a>(raw_transactions: &[&[u8]], batch_inbox: &[u8; 20], blobs_enabled: bool, sidecars: &[BlobSidecar<'a>]) -> Vec<InboxData> {
    let mut items: Vec<InboxData> = Vec::new();
    let mut index = 0;
    while index < raw_transactions.len() {
        let raw = raw_transactions[index];
        index += 1;
        let tx = match types::decode(raw) {
            Ok(tx) => tx,
            Err(_) => continue,
        };
        match tx.tx_type {
            TxType::Legacy | TxType::Eip2930 | TxType::Eip1559 | TxType::Eip4844 => {}
            _ => continue,
        }
        match tx.to {
            Some(to) => {
                if to != *batch_inbox {
                    continue;
                }
            }
            None => continue,
        }
        let sender = match recover_sender(&tx) {
            Some(sender) => sender,
            None => continue,
        };
        if tx.tx_type != TxType::Eip4844 || !blobs_enabled {
            items.push(InboxData { sender: sender, kind: InboxKind::Calldata, data: crate::varint::copy_bytes(tx.input()) });
            continue;
        }
        let mut blob_index = 0;
        while blob_index < tx.blob_versioned_hash_count {
            let versioned_hash = match tx.blob_versioned_hash(blob_index) {
                Some(hash) => hash,
                None => break,
            };
            blob_index += 1;
            match find_blob(sidecars, &versioned_hash) {
                Some(blob) => match decode_blob(blob) {
                    Ok(data) => items.push(InboxData { sender: sender, kind: InboxKind::Blob, data: data }),
                    Err(_) => items.push(InboxData { sender: sender, kind: InboxKind::UndecodableBlob, data: Vec::new() }),
                },
                None => items.push(InboxData { sender: sender, kind: InboxKind::MissingBlob, data: Vec::new() }),
            }
        }
    }
    items
}
