use json::Writer;
use rlp::Rlp;

use crate::render::write_quantity_word;

fn field(cursor: &mut rlp::ListCursor) -> Option<[u8; 32]> {
    match cursor.next() {
        Some(Ok(item)) => item.as_u256_bytes().ok(),
        _ => None,
    }
}

fn part<'a>(cursor: &mut rlp::ListCursor<'a>) -> Option<Rlp<'a>> {
    match cursor.next() {
        Some(Ok(item)) => Some(item),
        _ => None,
    }
}

pub fn withdrawal_of(item: &Rlp) -> Option<payload::Withdrawal> {
    let mut fields = item.items().ok()?;
    let withdrawal = payload::Withdrawal {
        index: part(&mut fields)?.as_u64().ok()?,
        validator_index: part(&mut fields)?.as_u64().ok()?,
        address: part(&mut fields)?.as_address().ok()?,
        amount: part(&mut fields)?.as_u64().ok()?,
    };
    if fields.is_done() { Some(withdrawal) } else { None }
}

pub fn write_withdrawals(writer: &mut Writer, encoded: &[u8]) -> bool {
    writer.begin_array();
    let whole = write_each_withdrawal(writer, encoded).is_some();
    writer.end_array();
    whole
}

fn write_each_withdrawal(writer: &mut Writer, encoded: &[u8]) -> Option<()> {
    if encoded.is_empty() {
        return Some(());
    }
    let mut items = rlp::decode_exact(encoded).ok()?.items().ok()?;
    while !items.is_done() {
        let withdrawal = withdrawal_of(&part(&mut items)?)?;
        writer.begin_object();
        writer.key(b"index");
        writer.quantity_u64(withdrawal.index);
        writer.key(b"validatorIndex");
        writer.quantity_u64(withdrawal.validator_index);
        writer.key(b"address");
        writer.hex_bytes(withdrawal.address.as_slice());
        writer.key(b"amount");
        writer.quantity_u64(withdrawal.amount);
        writer.end_object();
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Word,
    Quantity,
    Bytes,
}

fn write_changes(writer: &mut Writer, changes: &Rlp, name: &[u8], shape: Shape) -> Option<()> {
    writer.begin_array();
    let mut items = changes.items().ok()?;
    while !items.is_done() {
        let mut change = part(&mut items)?.items().ok()?;
        let index = part(&mut change)?.as_u64().ok()?;
        writer.begin_object();
        writer.key(b"index");
        writer.quantity_u64(index);
        writer.key(name);
        match shape {
            Shape::Word => writer.hex_bytes(field(&mut change)?.as_slice()),
            Shape::Quantity => write_quantity_word(writer, &field(&mut change)?),
            Shape::Bytes => writer.hex_bytes(part(&mut change)?.as_bytes().ok()?),
        }
        writer.end_object();
        if !change.is_done() {
            return None;
        }
    }
    writer.end_array();
    Some(())
}

fn write_account_access(writer: &mut Writer, entry: &Rlp) -> Option<()> {
    let mut fields = entry.items().ok()?;
    writer.begin_object();
    writer.key(b"address");
    writer.hex_bytes(part(&mut fields)?.as_address().ok()?.as_slice());
    writer.key(b"storageChanges");
    writer.begin_array();
    let mut slots = part(&mut fields)?.items().ok()?;
    while !slots.is_done() {
        let mut slot = part(&mut slots)?.items().ok()?;
        writer.begin_object();
        writer.key(b"key");
        writer.hex_bytes(field(&mut slot)?.as_slice());
        writer.key(b"changes");
        write_changes(writer, &part(&mut slot)?, b"value", Shape::Word)?;
        writer.end_object();
        if !slot.is_done() {
            return None;
        }
    }
    writer.end_array();
    writer.key(b"storageReads");
    writer.begin_array();
    let mut reads = part(&mut fields)?.items().ok()?;
    while !reads.is_done() {
        writer.hex_bytes(field(&mut reads)?.as_slice());
    }
    writer.end_array();
    writer.key(b"balanceChanges");
    write_changes(writer, &part(&mut fields)?, b"value", Shape::Quantity)?;
    writer.key(b"nonceChanges");
    write_changes(writer, &part(&mut fields)?, b"value", Shape::Quantity)?;
    writer.key(b"codeChanges");
    write_changes(writer, &part(&mut fields)?, b"code", Shape::Bytes)?;
    writer.end_object();
    if fields.is_done() { Some(()) } else { None }
}

pub fn write_block_access_list(writer: &mut Writer, encoded: &[u8]) -> bool {
    writer.begin_array();
    let mut accounts = match rlp::decode_exact(encoded).and_then(|list| list.items()) {
        Ok(accounts) => accounts,
        Err(_) => return false,
    };
    while !accounts.is_done() {
        let entry = match part(&mut accounts) {
            Some(entry) => entry,
            None => return false,
        };
        if write_account_access(writer, &entry).is_none() {
            return false;
        }
    }
    writer.end_array();
    true
}

fn put_transaction(out: &mut Vec<u8>, raw: &[u8]) {
    if raw.len() > 0 && raw[0] >= 0xc0 {
        out.extend_from_slice(raw);
    } else {
        rlp::encode_bytes(out, raw);
    }
}

pub fn encode_block(header: &[u8], transactions: &[&[u8]], withdrawals: Option<&[u8]>) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(crate::render::block_size(header, transactions, withdrawals.map_or(0, |list| list.len())) as usize);
    let whole = rlp::begin_list(&mut out);
    out.extend_from_slice(header);
    let listed = rlp::begin_list(&mut out);
    let mut index: usize = 0;
    while index < transactions.len() {
        put_transaction(&mut out, transactions[index]);
        index += 1;
    }
    rlp::end_list(&mut out, listed);
    rlp::encode_list_header(&mut out, 0);
    if let Some(list) = withdrawals {
        out.extend_from_slice(list);
    }
    rlp::end_list(&mut out, whole);
    out
}
