use crate::transaction::EIP1559_TX_TYPE;
use crate::transaction::EIP2930_TX_TYPE;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Transfer {
    pub type_byte: u8,
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub max_fee: u128,
    pub max_tip: u128,
    pub gas_limit: u64,
    pub to: [u8; 20],
    pub value: u128,
}

struct Fields<'a> {
    raw: &'a [u8],
    at: usize,
}

impl Fields<'_> {
    #[inline(always)]
    fn number(&mut self) -> Option<u128> {
        let first = *self.raw.get(self.at)?;
        self.at += 1;
        if first <= 0x80 {
            return if first == 0 { None } else { Some((first & 0x7f) as u128) };
        }
        let length = (first - 0x80) as usize;
        if length > 16 {
            return None;
        }
        let window = self.window(length)?;
        let value = u128::from_be_bytes(window) >> (8 * (16 - length));
        self.at += length;
        if window[0] == 0 || value < 0x80 { None } else { Some(value) }
    }

    #[inline(always)]
    fn window(&self, length: usize) -> Option<[u8; 16]> {
        match self.raw.get(self.at..self.at.wrapping_add(16)) {
            Some(window) => window.try_into().ok(),
            None => {
                let mut window = [0u8; 16];
                window.get_mut(..length)?.copy_from_slice(self.raw.get(self.at..self.at.wrapping_add(length))?);
                Some(window)
            }
        }
    }

    #[inline(always)]
    fn small(&mut self) -> Option<u64> {
        u64::try_from(self.number()?).ok()
    }

    #[inline(always)]
    fn exactly(&mut self, byte: u8) -> Option<()> {
        let found = *self.raw.get(self.at)?;
        self.at += 1;
        (found == byte).then_some(())
    }

    #[inline(always)]
    fn scalar(&mut self) -> Option<()> {
        let first = *self.raw.get(self.at)?;
        self.at += 1;
        if first <= 0x80 {
            return (first != 0).then_some(());
        }
        let length = (first - 0x80) as usize;
        let lead = *self.raw.get(self.at)?;
        self.at += length;
        (length <= 32 && lead != 0 && (length > 1 || lead >= 0x80)).then_some(())
    }
}

pub fn transfer_of(raw: &[u8]) -> Option<Transfer> {
    let first = *raw.first()?;
    let typed = match first {
        0xc0..=0xff => false,
        EIP2930_TX_TYPE | EIP1559_TX_TYPE => true,
        _ => return None,
    };
    let start = typed as usize;
    let header = *raw.get(start)?;
    let (at, length) = match header {
        0xc0..=0xf7 => (start + 1, (header - 0xc0) as usize),
        0xf8 => (start + 2, *raw.get(start + 1).filter(|length| **length >= 56)? as usize),
        _ => return None,
    };
    if at + length != raw.len() {
        return None;
    }
    let mut fields = Fields { raw, at };
    let mut chain_id = if typed { Some(fields.small()?) } else { None };
    let nonce = fields.small()?;
    let max_tip = fields.number()?;
    let max_fee = if first == EIP1559_TX_TYPE { fields.number()? } else { max_tip };
    let gas_limit = fields.small()?;
    fields.exactly(0x94)?;
    let to: [u8; 20] = fields.raw.get(fields.at..fields.at.wrapping_add(20))?.try_into().ok()?;
    fields.at += 20;
    let value = fields.number()?;
    fields.exactly(0x80)?;
    if typed {
        fields.exactly(0xc0)?;
        if fields.number()? > 1 {
            return None;
        }
    } else {
        let v = fields.small()?;
        if v != 27 && v != 28 {
            chain_id = Some(v.checked_sub(35)? / 2);
        }
    }
    fields.scalar()?;
    fields.scalar()?;
    if fields.at != raw.len() {
        return None;
    }
    Some(Transfer { type_byte: if typed { first } else { 0 }, chain_id, nonce, max_fee, max_tip, gas_limit, to, value })
}
