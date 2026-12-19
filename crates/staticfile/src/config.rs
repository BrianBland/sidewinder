use crate::Error;

pub const NIPPY_JAR_VERSION: u64 = 1;
pub const DEFAULT_BLOCKS_PER_FILE: u64 = 500_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentKind {
    Headers,
    Transactions,
    Receipts,
    TransactionSenders,
    AccountChangeSets,
    StorageChangeSets,
}

impl SegmentKind {
    pub fn from_index(index: u32) -> Option<SegmentKind> {
        match index {
            0 => Some(SegmentKind::Headers),
            1 => Some(SegmentKind::Transactions),
            2 => Some(SegmentKind::Receipts),
            3 => Some(SegmentKind::TransactionSenders),
            4 => Some(SegmentKind::AccountChangeSets),
            5 => Some(SegmentKind::StorageChangeSets),
            _ => None,
        }
    }

    pub fn file_label(self) -> &'static [u8] {
        match self {
            SegmentKind::Headers => b"headers",
            SegmentKind::Transactions => b"transactions",
            SegmentKind::Receipts => b"receipts",
            SegmentKind::TransactionSenders => b"transaction-senders",
            SegmentKind::AccountChangeSets => b"account-change-sets",
            SegmentKind::StorageChangeSets => b"storage-change-sets",
        }
    }

    pub fn is_change_based(self) -> bool {
        self == SegmentKind::AccountChangeSets || self == SegmentKind::StorageChangeSets
    }

    pub fn is_transaction_based(self) -> bool {
        self == SegmentKind::Transactions || self == SegmentKind::Receipts || self == SegmentKind::TransactionSenders
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    Uncompressed,
    Lz4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

impl Span {
    pub fn contains(&self, value: u64) -> bool {
        value >= self.start && value <= self.end
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub expected_blocks: Span,
    pub blocks: Option<Span>,
    pub transactions: Option<Span>,
    pub kind: SegmentKind,
    pub changeset_offsets: u64,
    pub columns: usize,
    pub rows: u64,
    pub compression: Compression,
    pub max_row_size: u64,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        if self.at >= self.bytes.len() {
            return Err(Error::BadConfig);
        }
        let value = self.bytes[self.at];
        self.at += 1;
        Ok(value)
    }

    fn word(&mut self, width: usize) -> Result<u64, Error> {
        if width > self.bytes.len() - self.at {
            return Err(Error::BadConfig);
        }
        let mut value = 0u64;
        let mut index = 0;
        while index < width {
            value |= (self.bytes[self.at + index] as u64) << (8 * index as u32);
            index += 1;
        }
        self.at += width;
        Ok(value)
    }

    fn span(&mut self) -> Result<Span, Error> {
        let start = self.word(8)?;
        let end = self.word(8)?;
        if start > end {
            return Err(Error::BadConfig);
        }
        Ok(Span { start, end })
    }

    fn optional_span(&mut self) -> Result<Option<Span>, Error> {
        match self.byte()? {
            0 => Ok(None),
            1 => Ok(Some(self.span()?)),
            _ => Err(Error::BadConfig),
        }
    }
}

pub fn parse(bytes: &[u8]) -> Result<Config, Error> {
    let mut reader = Reader { bytes, at: 0 };
    if reader.word(8)? != NIPPY_JAR_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let expected_blocks = reader.span()?;
    let blocks = reader.optional_span()?;
    let transactions = reader.optional_span()?;
    let kind = match SegmentKind::from_index(reader.word(4)? as u32) {
        Some(kind) => kind,
        None => return Err(Error::BadConfig),
    };
    let changeset_offsets = if kind.is_change_based() { reader.word(8)? } else { 0 };
    let columns = reader.word(8)?;
    let rows = reader.word(8)?;
    let compression = match reader.byte()? {
        0 => Compression::Uncompressed,
        1 => match reader.word(4)? {
            1 => Compression::Lz4,
            _ => return Err(Error::UnsupportedCompression),
        },
        _ => return Err(Error::BadConfig),
    };
    let max_row_size = reader.word(8)?;
    if reader.at != bytes.len() || columns == 0 || columns > 64 || rows > (1 << 48) {
        return Err(Error::BadConfig);
    }
    Ok(Config {
        expected_blocks,
        blocks,
        transactions,
        kind,
        changeset_offsets,
        columns: columns as usize,
        rows,
        compression,
        max_row_size,
    })
}
