use evm::{Log, B256};
use keccak::keccak256_many;
use seglog::bytes::{push_count, Reader};

use crate::record::{Block, Receipt};

const SUCCESS: u8 = 1;
const HAS_NONCE: u8 = 2;
const HAS_VERSION: u8 = 4;
const OWN_TOTAL: u8 = 8;
const SIGNATURE: usize = 64;
const SIGNED_TAIL: usize = 66;
const LEAST_TRANSACTION: usize = 26;
const LEAST_LOG: usize = 22;
const WORD: usize = 32;

pub struct Packed {
    pub head: Vec<u8>,
    pub signatures: Vec<u8>,
    pub body: Vec<u8>,
}

fn padding(word: &[u8]) -> usize {
    word.iter().take_while(|byte| **byte == 0).count()
}

fn push_words(out: &mut Vec<u8>, bytes: &[u8]) {
    for word in bytes.chunks(WORD) {
        if word.len() < WORD {
            return out.extend_from_slice(word);
        }
        let rest = word.get(padding(word)..).unwrap_or(&[]);
        out.push(rest.len() as u8);
        out.extend_from_slice(rest);
    }
}

fn take_words(reader: &mut Reader, len: usize) -> Option<Vec<u8>> {
    if len / WORD > reader.left() {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    while len.saturating_sub(out.len()) >= WORD {
        let rest = reader.byte()? as usize;
        out.resize(out.len().saturating_add(WORD.checked_sub(rest)?), 0);
        out.extend_from_slice(reader.take(rest)?);
    }
    out.extend_from_slice(reader.take(len.saturating_sub(out.len()))?);
    Some(out)
}

fn start_of_words(bytes: &[u8]) -> usize {
    let (mut zeros, mut run) = ([0usize; WORD], 0usize);
    for (at, byte) in bytes.iter().enumerate().rev() {
        run = if *byte == 0 { run.saturating_add(1).min(WORD) } else { 0 };
        if let Some(sum) = zeros.get_mut(at % WORD).filter(|_| bytes.len().saturating_sub(at) >= WORD) {
            *sum = sum.saturating_add(run);
        }
    }
    let most = zeros.iter().fold(0usize, |most, sum| most.max(*sum));
    zeros.iter().position(|sum| *sum == most).unwrap_or(0)
}

fn push_receipt(out: &mut Vec<u8>, receipt: &Receipt, total: u64) {
    let (nonce, version, own) = (receipt.deposit_nonce, receipt.deposit_receipt_version, receipt.cumulative_gas_used != total);
    let flag = |set: bool, flag: u8| if set { flag } else { 0 };
    out.push(receipt.type_byte);
    out.push(flag(receipt.success, SUCCESS) | flag(nonce.is_some(), HAS_NONCE) | flag(version.is_some(), HAS_VERSION) | flag(own, OWN_TOTAL));
    push_count(out, receipt.gas_used);
    for number in [nonce, version, if own { Some(receipt.cumulative_gas_used) } else { None }].into_iter().flatten() {
        push_count(out, number);
    }
    push_count(out, receipt.logs.len() as u64);
    for log in receipt.logs.iter() {
        let topics = log.topics.get(..log.topic_count).unwrap_or(log.topics.as_slice());
        out.push(topics.len() as u8);
        push_count(out, log.data.len() as u64);
        out.extend_from_slice(log.address.as_slice());
        for (at, topic) in topics.iter().enumerate() {
            if at == 0 {
                out.extend_from_slice(topic.as_slice());
            } else {
                push_words(out, topic.as_slice());
            }
        }
        push_words(out, log.data.as_slice());
    }
}

fn take_log(reader: &mut Reader) -> Option<Log> {
    let (topic_count, len, address) = (reader.byte()? as usize, reader.count()? as usize, reader.address()?);
    let mut topics = [[0u8; WORD]; 4];
    for (at, topic) in topics.get_mut(..topic_count)?.iter_mut().enumerate() {
        *topic = if at == 0 { reader.word()? } else { *take_words(reader, WORD)?.first_chunk::<WORD>()? };
    }
    Some(Log { address, topics, topic_count, data: take_words(reader, len)? })
}

fn take_receipt(reader: &mut Reader, before: u64) -> Option<Receipt> {
    let (type_byte, flags, gas_used) = (reader.byte()?, reader.byte()?, reader.count()?);
    let deposit_nonce = if flags & HAS_NONCE != 0 { Some(reader.count()?) } else { None };
    let deposit_receipt_version = if flags & HAS_VERSION != 0 { Some(reader.count()?) } else { None };
    let cumulative_gas_used = if flags & OWN_TOTAL != 0 { reader.count()? } else { before.wrapping_add(gas_used) };
    let count = reader.count()? as usize;
    if count > reader.left() / LEAST_LOG {
        return None;
    }
    let mut logs: Vec<Log> = Vec::with_capacity(count);
    while logs.len() < count {
        logs.push(take_log(reader)?);
    }
    Some(Receipt { type_byte, success: flags & SUCCESS != 0, gas_used, cumulative_gas_used, logs, deposit_nonce, deposit_receipt_version })
}

fn signature_of(raw: &[u8]) -> Option<(&[u8], [u8; SIGNATURE])> {
    let at = raw.len().checked_sub(SIGNED_TAIL)?;
    let (left, right) = (raw.get(at..)?.first_chunk::<33>()?, raw.last_chunk::<33>()?);
    let mut signature = [0u8; SIGNATURE];
    let (first, second) = signature.split_first_chunk_mut::<32>()?;
    *first = *left.get(1..)?.first_chunk::<32>()?;
    *second.first_chunk_mut::<32>()? = *right.get(1..)?.first_chunk::<32>()?;
    if left.first() == Some(&0xa0) && right.first() == Some(&0xa0) { Some((raw.get(..at)?, signature)) } else { None }
}

pub fn pack(block: &Block) -> Packed {
    let (mut head, mut signatures, mut body) = (Vec::new(), Vec::new(), Vec::new());
    head.push(block.timestamp_millis.is_some() as u8);
    push_count(&mut head, block.timestamp_millis.unwrap_or(0));
    head.extend_from_slice(block.header.as_slice());
    let mut total = 0u64;
    for (receipt, (raw, sender)) in block.receipts.iter().zip(block.transactions.iter().zip(block.senders.iter())) {
        let signed = signature_of(raw.as_slice());
        let rest = signed.as_ref().map_or(raw.as_slice(), |signed| signed.0);
        let (start, words) = rest.split_at(start_of_words(rest).min(rest.len()));
        push_count(&mut body, (words.len() as u64).wrapping_mul(2).wrapping_add(signed.is_some() as u64));
        body.push(start.len() as u8);
        body.extend_from_slice(start);
        push_words(&mut body, words);
        body.extend_from_slice(sender.as_slice());
        signatures.extend_from_slice(signed.as_ref().map_or(&[], |signed| signed.1.as_slice()));
        total = total.wrapping_add(receipt.gas_used);
        push_receipt(&mut body, receipt, total);
        total = receipt.cumulative_gas_used;
    }
    body.extend_from_slice(block.withdrawals.as_slice());
    Packed { head, signatures, body }
}

pub fn unpack_head(number: u64, hash: &B256, head: &[u8]) -> Option<Block> {
    let mut reader = Reader::new(head);
    let (stamped, millis) = (reader.byte()? != 0, reader.count()?);
    Some(Block {
        number,
        hash: *hash,
        header: reader.take(reader.left())?.to_vec(),
        timestamp_millis: if stamped { Some(millis) } else { None },
        transactions: Vec::new(),
        tx_hashes: Vec::new(),
        senders: Vec::new(),
        receipts: Vec::new(),
        withdrawals: Vec::new(),
    })
}

fn take_transaction(body: &mut Reader, signatures: &mut Reader) -> Option<Vec<u8>> {
    let (coded, start) = (body.count()?, body.byte()? as usize);
    let mut raw = body.take(start)?.to_vec();
    raw.append(&mut take_words(body, (coded / 2) as usize)?);
    if coded % 2 == 1 {
        for _ in 0..2 {
            raw.push(0xa0);
            raw.extend_from_slice(signatures.take(SIGNATURE / 2)?);
        }
    }
    Some(raw)
}

pub fn unpack_body(block: &mut Block, count: usize, signatures: &[u8], body: &[u8]) -> Option<()> {
    let (mut body, mut signatures) = (Reader::new(body), Reader::new(signatures));
    if count > body.left() / LEAST_TRANSACTION {
        return None;
    }
    (block.receipts, block.transactions, block.senders) = (Vec::with_capacity(count), Vec::with_capacity(count), Vec::with_capacity(count));
    let mut total = 0u64;
    while block.receipts.len() < count {
        block.transactions.push(take_transaction(&mut body, &mut signatures)?);
        block.senders.push(body.address()?);
        let receipt = take_receipt(&mut body, total)?;
        total = receipt.cumulative_gas_used;
        block.receipts.push(receipt);
    }
    block.withdrawals = body.take(body.left())?.to_vec();
    block.tx_hashes.resize(count, [0u8; 32]);
    let views: Vec<&[u8]> = block.transactions.iter().map(|raw| raw.as_slice()).collect();
    if views.len() == block.tx_hashes.len() {
        keccak256_many(views.as_slice(), block.tx_hashes.as_mut_slice());
    }
    Some(())
}
