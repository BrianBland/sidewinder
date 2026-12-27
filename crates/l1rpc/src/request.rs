use json::Writer;

use crate::block::BlobClaim;

fn open(writer: &mut Writer, method: &[u8]) {
    writer.begin_object();
    writer.key(b"jsonrpc");
    writer.string(b"2.0");
    writer.key(b"id");
    writer.number_u64(1);
    writer.key(b"method");
    writer.string(method);
    writer.key(b"params");
    writer.begin_array();
}

fn close(mut writer: Writer) -> Vec<u8> {
    writer.end_array();
    writer.end_object();
    writer.into_bytes()
}

pub fn block_by_number(number: u64, transactions: bool) -> Vec<u8> {
    let mut quantity: Vec<u8> = Vec::new();
    hex::encode_quantity_u64(number, &mut quantity);
    block_by_tag(quantity.as_slice(), transactions)
}

pub fn block_by_tag(tag: &[u8], transactions: bool) -> Vec<u8> {
    let mut writer = Writer::new();
    open(&mut writer, b"eth_getBlockByNumber");
    writer.string(tag);
    writer.boolean(transactions);
    close(writer)
}

pub fn receipts_by_hash(hash: &[u8; 32]) -> Vec<u8> {
    let mut text: Vec<u8> = Vec::with_capacity(66);
    hex::encode_prefixed(hash.as_slice(), &mut text);
    let mut writer = Writer::new();
    open(&mut writer, b"eth_getBlockReceipts");
    writer.string(text.as_slice());
    close(writer)
}

fn put_decimal(value: u64, out: &mut Vec<u8>) {
    let mut digits = [0u8; 20];
    let mut at: usize = 20;
    let mut rest = value;
    while at > 0 {
        at -= 1;
        digits[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

pub fn blobs_target(slot: u64, claims: &[BlobClaim]) -> Vec<u8> {
    let mut target: Vec<u8> = Vec::new();
    target.extend_from_slice(b"/eth/v1/beacon/blobs/");
    put_decimal(slot, &mut target);
    let mut index: usize = 0;
    while index < claims.len() {
        target.push(if index == 0 { b'?' } else { b'&' });
        target.extend_from_slice(b"versioned_hashes=");
        hex::encode_prefixed(claims[index].versioned_hash.as_slice(), &mut target);
        index += 1;
    }
    target
}
