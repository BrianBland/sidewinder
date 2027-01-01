use crate::fse::{literal_lengths, match_lengths, offsets, Kind, LITERAL_LENGTH_BASE, LITERAL_LENGTH_BITS, MATCH_LENGTH_BASE, MATCH_LENGTH_BITS};
use crate::highest_bit;
use crate::pack::{shares, BitWriter, StateTable};
use crate::usual::Usual;

#[derive(Clone, Copy)]
pub struct Sequence {
    pub literals: u32,
    pub length: u32,
    pub offset: u32,
}

pub struct Codes {
    pub literals: Vec<u8>,
    pub lengths: Vec<u8>,
    pub offsets: Vec<u8>,
}

fn code_of(bases: &[u32], value: u32) -> u8 {
    bases.partition_point(|base| *base <= value).saturating_sub(1) as u8
}

fn code_bits(bases: &[u32], widths: &[u8], code: u8, value: u32, bits: &mut BitWriter) {
    if let (Some(base), Some(width)) = (bases.get(code as usize), widths.get(code as usize)) {
        bits.add(value.saturating_sub(*base), *width as u32);
    }
}

enum Table<'a> {
    Fixed(StateTable),
    Single(u8),
    Own(Described),
    Usual(&'a StateTable),
}

pub fn seen_in(codes: &[u8], kind: &Kind) -> Vec<u32> {
    let mut seen: Vec<u32> = Vec::new();
    seen.resize(kind.codes, 0);
    for code in codes {
        if let Some(count) = seen.get_mut(*code as usize) {
            *count = count.saturating_add(1);
        }
    }
    seen
}

pub struct Described {
    pub table: StateTable,
    pub description: Vec<u8>,
}

pub fn described(seen: &[u32], max_log: u32) -> Option<Described> {
    let shares = shares(seen, max_log)?;
    let mut description = Vec::new();
    shares.write(&mut description);
    Some(Described { table: StateTable::of(shares.counts.get(..shares.symbols)?, shares.log)?, description })
}

impl<'a> Table<'a> {
    fn cost(&self, seen: &[u32]) -> Option<u64> {
        let described = match self {
            Table::Own(own) => own.description.len(),
            Table::Fixed(_) | Table::Usual(_) | Table::Single(_) => 0,
        };
        Some(self.states()?.cost(seen)?.saturating_add(described as u64))
    }

    fn of(codes: &[u8], kind: &Kind, usual: Option<&'a StateTable>) -> Option<Table<'a>> {
        let first = codes.first().copied()?;
        if codes.len() > 2 && codes.iter().all(|code| *code == first) {
            return Some(Table::Single(first));
        }
        let seen = seen_in(codes, kind);
        let own = described(seen.as_slice(), kind.max_log).map(Table::Own);
        let tables = [usual.map(Table::Usual), StateTable::of(kind.usual, kind.usual_log).map(Table::Fixed), own];
        let mut best: Option<(u64, Table<'a>)> = None;
        for table in tables.into_iter().flatten() {
            let Some(cost) = table.cost(seen.as_slice()) else { continue };
            if best.as_ref().is_none_or(|best| cost < best.0) {
                best = Some((cost, table));
            }
        }
        best.map(|best| best.1)
    }

    fn mode(&self) -> u8 {
        match self {
            Table::Fixed(_) => 0,
            Table::Single(_) => 1,
            Table::Own(_) => 2,
            Table::Usual(_) => 3,
        }
    }

    fn describe(&self, out: &mut Vec<u8>) {
        match self {
            Table::Fixed(_) | Table::Usual(_) => {}
            Table::Single(symbol) => out.push(*symbol),
            Table::Own(own) => out.extend_from_slice(own.description.as_slice()),
        }
    }

    fn states(&self) -> Option<&StateTable> {
        match self {
            Table::Fixed(table) => Some(table),
            Table::Own(own) => Some(&own.table),
            Table::Usual(table) => Some(*table),
            Table::Single(_) => None,
        }
    }

    fn first(&self, symbol: u8) -> u32 {
        self.states().map_or(0, |table| table.first(symbol))
    }

    fn step(&self, bits: &mut BitWriter, state: u32, symbol: u8) -> u32 {
        self.states().map_or(0, |table| table.step(bits, state, symbol))
    }

    fn close(&self, bits: &mut BitWriter, state: u32) {
        if let Some(table) = self.states() {
            bits.add(state, table.log);
        }
    }
}

fn write_count(out: &mut Vec<u8>, count: usize) {
    if count < 128 {
        out.push(count as u8);
    } else if count < 0x7f00 {
        out.push((count / 256).saturating_add(128) as u8);
        out.push(count as u8);
    } else {
        out.push(255);
        out.extend_from_slice((count.saturating_sub(0x7f00) as u16).to_le_bytes().as_slice());
    }
}

impl Codes {
    pub fn of(sequences: &[Sequence]) -> Codes {
        let mut codes = Codes { literals: Vec::new(), lengths: Vec::new(), offsets: Vec::new() };
        for sequence in sequences {
            codes.literals.push(code_of(LITERAL_LENGTH_BASE.as_slice(), sequence.literals));
            codes.lengths.push(code_of(MATCH_LENGTH_BASE.as_slice(), sequence.length));
            codes.offsets.push(highest_bit(sequence.offset) as u8);
        }
        codes
    }
}

pub fn write_sequences(sequences: &[Sequence], usual: Option<&Usual>, out: &mut Vec<u8>) -> Option<()> {
    write_count(out, sequences.len());
    if sequences.is_empty() {
        return Some(());
    }
    let codes = Codes::of(sequences);
    let literals = Table::of(codes.literals.as_slice(), &literal_lengths(), usual.map(|usual| &usual.literal_lengths.table))?;
    let offsets = Table::of(codes.offsets.as_slice(), &offsets(), usual.map(|usual| &usual.offsets.table))?;
    let lengths = Table::of(codes.lengths.as_slice(), &match_lengths(), usual.map(|usual| &usual.match_lengths.table))?;
    out.push(literals.mode() << 6 | offsets.mode() << 4 | lengths.mode() << 2);
    literals.describe(out);
    offsets.describe(out);
    lengths.describe(out);
    let mut bits = BitWriter::new(out);
    let mut states: Option<(u32, u32, u32)> = None;
    for (at, sequence) in sequences.iter().enumerate().rev() {
        let (literal, length, offset) = (codes.literals.get(at).copied()?, codes.lengths.get(at).copied()?, codes.offsets.get(at).copied()?);
        states = Some(match states {
            None => (literals.first(literal), lengths.first(length), offsets.first(offset)),
            Some((literal_state, length_state, offset_state)) => {
                let offset_state = offsets.step(&mut bits, offset_state, offset);
                let length_state = lengths.step(&mut bits, length_state, length);
                (literals.step(&mut bits, literal_state, literal), length_state, offset_state)
            }
        });
        code_bits(LITERAL_LENGTH_BASE.as_slice(), LITERAL_LENGTH_BITS.as_slice(), literal, sequence.literals, &mut bits);
        code_bits(MATCH_LENGTH_BASE.as_slice(), MATCH_LENGTH_BITS.as_slice(), length, sequence.length, &mut bits);
        bits.add(sequence.offset, offset as u32);
    }
    let (literal_state, length_state, offset_state) = states?;
    lengths.close(&mut bits, length_state);
    offsets.close(&mut bits, offset_state);
    literals.close(&mut bits, literal_state);
    bits.finish_marked();
    Some(())
}

