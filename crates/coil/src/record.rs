use crate::changes::ChangeSet;
use crate::codec::{decode_account, decode_word, key32};
pub use ::record::frame::{
    BODY_FIXED, KIND_APPLY, KIND_UNWIND, MAX_BODY, RECORD_HEADER, RECORD_MAGIC, begin, block, body, code_count, finish, hash, header_body_len, kind,
    lsn, padded_len, parent, push_short, section_count, set_counts, set_skipped, skipped, valid, whole,
};
pub use ::record::invert::{FLAG_ACCOUNT, FLAG_NEW, FLAG_OLD, invert};
pub use ::record::read::Reader;

pub const ACCOUNT_TRIE: [u8; 32] = [0u8; 32];

pub fn collect(record: &[u8], changes: &mut ChangeSet) -> Option<()> {
    let mut reader = body(record);
    for _ in 0..section_count(record) {
        let key = key32(reader.take(32)?);
        let flags = reader.u8()?;
        if flags & FLAG_OLD != 0 {
            reader.short()?;
        }
        let new = if flags & FLAG_NEW != 0 { Some(reader.short()?) } else { None };
        if flags & FLAG_ACCOUNT != 0 {
            match new {
                Some(bytes) => changes.set_account_hashed(&key, &decode_account(bytes)?.0),
                None => changes.delete_account_hashed(&key),
            }
        }
        for _ in 0..reader.u32()? {
            let slot = key32(reader.take(32)?);
            reader.short()?;
            changes.set_slot_hashed(&key, &slot, decode_word(reader.short()?)?);
        }
    }
    Some(())
}

pub fn olds<F: FnMut(&[u8; 32], &[u8; 32], &[u8])>(record: &[u8], mut keep: F) -> Option<()> {
    for accounts in [true, false] {
        let mut reader = body(record);
        for _ in 0..code_count(record) {
            reader.take(32)?;
            let len = reader.u32()? as usize;
            reader.take(len)?;
        }
        for _ in 0..section_count(record) {
            let key = key32(reader.take(32)?);
            let flags = reader.u8()?;
            let old = if flags & FLAG_OLD != 0 { reader.short()? } else { &record[0..0] };
            if flags & FLAG_NEW != 0 {
                reader.short()?;
            }
            if accounts && flags & FLAG_ACCOUNT != 0 {
                keep(&ACCOUNT_TRIE, &key, old);
            }
            for _ in 0..reader.u32()? {
                let slot = key32(reader.take(32)?);
                let old = reader.short()?;
                reader.short()?;
                if !accounts {
                    keep(&key, &slot, old);
                }
            }
        }
        if !reader.done() {
            return None;
        }
    }
    Some(())
}
