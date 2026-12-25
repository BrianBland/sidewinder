use evm::B256;
use payload::Withdrawal;
use rlp::Rlp;
use types::Header;

use crate::fault::BlockError;

pub const LARGEST_BLOCK: usize = 8_388_608;

pub struct EthBlock<'a> {
    pub header: Header<'a>,
    pub transactions: Vec<&'a [u8]>,
    pub withdrawals: Vec<Withdrawal>,
    pub ommers: usize,
    pub size: usize,
}

fn malformed(_: rlp::Error) -> BlockError {
    BlockError::Encoding
}

fn read_withdrawal(item: &Rlp) -> Result<Withdrawal, BlockError> {
    let mut fields = item.items().map_err(malformed)?;
    let mut field = || match fields.next() {
        Some(field) => field.map_err(malformed),
        None => Err(BlockError::Encoding),
    };
    let withdrawal = Withdrawal {
        index: field()?.as_u64().map_err(malformed)?,
        validator_index: field()?.as_u64().map_err(malformed)?,
        address: field()?.as_address().map_err(malformed)?,
        amount: field()?.as_u64().map_err(malformed)?,
    };
    if fields.is_done() { Ok(withdrawal) } else { Err(BlockError::Encoding) }
}

pub fn put_withdrawal(out: &mut Vec<u8>, withdrawal: &Withdrawal) {
    let entry = rlp::begin_list(out);
    rlp::encode_u64(out, withdrawal.index);
    rlp::encode_u64(out, withdrawal.validator_index);
    rlp::encode_bytes(out, withdrawal.address.as_slice());
    rlp::encode_u64(out, withdrawal.amount);
    rlp::end_list(out, entry);
}

fn is_legacy(raw: &[u8]) -> bool {
    raw.first().is_some_and(|first| *first >= 0xc0)
}

impl<'a> EthBlock<'a> {
    pub fn decode(raw: &'a [u8]) -> Result<EthBlock<'a>, BlockError> {
        let whole = rlp::decode_exact(raw).map_err(malformed)?;
        let mut parts = whole.items().map_err(malformed)?;
        let mut part = || match parts.next() {
            Some(part) => part.map_err(malformed),
            None => Err(BlockError::Encoding),
        };
        let header = types::decode_header(part()?.raw()).map_err(|_| BlockError::Encoding)?;
        let mut transactions: Vec<&'a [u8]> = Vec::new();
        let mut listed = part()?.items().map_err(malformed)?;
        while let Some(item) = listed.next() {
            let item = item.map_err(malformed)?;
            let raw = if item.is_list() { item.raw() } else { item.payload() };
            if raw.is_empty() || is_legacy(raw) != item.is_list() {
                return Err(BlockError::Encoding);
            }
            transactions.push(raw);
        }
        let ommers = part()?.item_count().map_err(malformed)?;
        let mut withdrawals: Vec<Withdrawal> = Vec::new();
        let mut listed = part()?.items().map_err(malformed)?;
        while let Some(item) = listed.next() {
            withdrawals.push(read_withdrawal(&item.map_err(malformed)?)?);
        }
        if !parts.is_done() {
            return Err(BlockError::Encoding);
        }
        Ok(EthBlock { header, transactions, withdrawals, ommers, size: raw.len() })
    }

    pub fn assemble(header: Header<'a>, transactions: Vec<&'a [u8]>, withdrawals: Vec<Withdrawal>) -> EthBlock<'a> {
        let mut block = EthBlock { header, transactions, withdrawals, ommers: 0, size: 0 };
        let mut small: Vec<u8> = Vec::new();
        block.header.encode(&mut small);
        let withdrawn = rlp::begin_list(&mut small);
        for withdrawal in block.withdrawals.iter() {
            put_withdrawal(&mut small, withdrawal);
        }
        rlp::end_list(&mut small, withdrawn);
        let mut bodies: usize = 0;
        for raw in block.transactions.iter() {
            bodies += if is_legacy(raw) { raw.len() } else { rlp::encoded_len_bytes(raw) };
        }
        block.size = rlp::encoded_len_list(small.len() + 1 + rlp::encoded_len_list(bodies));
        block
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let whole = rlp::begin_list(out);
        self.header.encode(out);
        let transactions = rlp::begin_list(out);
        for raw in self.transactions.iter() {
            if is_legacy(raw) {
                out.extend_from_slice(raw);
            } else {
                rlp::encode_bytes(out, raw);
            }
        }
        rlp::end_list(out, transactions);
        let ommers = rlp::begin_list(out);
        rlp::end_list(out, ommers);
        let withdrawals = rlp::begin_list(out);
        for withdrawal in self.withdrawals.iter() {
            put_withdrawal(out, withdrawal);
        }
        rlp::end_list(out, withdrawals);
        rlp::end_list(out, whole);
    }

    pub fn last_index(&self) -> u32 {
        self.transactions.len() as u32 + 1
    }

    pub fn transactions_root(&self) -> B256 {
        types::ordered_trie_root(self.transactions.as_slice())
    }

    pub fn withdrawals_root(&self) -> B256 {
        EthBlock::withdrawals_root_of(self.withdrawals.as_slice())
    }

    pub fn withdrawals_root_of(withdrawals: &[Withdrawal]) -> B256 {
        let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(withdrawals.len());
        for withdrawal in withdrawals.iter() {
            let mut one: Vec<u8> = Vec::with_capacity(48);
            put_withdrawal(&mut one, withdrawal);
            encoded.push(one);
        }
        let items: Vec<&[u8]> = encoded.iter().map(|one| one.as_slice()).collect();
        types::ordered_trie_root(items.as_slice())
    }
}
