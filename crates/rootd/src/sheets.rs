use std::sync::Arc;

const ROWS: usize = 1024;

#[derive(Clone)]
pub struct Sheets {
    sheets: Vec<Arc<Vec<u8>>>,
    width: usize,
    rows: usize,
}

impl Sheets {
    pub fn new(width: usize) -> Sheets {
        Sheets { sheets: Vec::new(), width, rows: 0 }
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn len(&self) -> usize {
        self.rows * self.width
    }

    pub fn row(&self, row: usize) -> &[u8] {
        let at = row % ROWS * self.width;
        &self.sheets[row / ROWS][at..at + self.width]
    }

    pub fn write(&mut self, row: usize, bytes: &[u8]) {
        while self.sheets.len() <= row / ROWS {
            let mut blank: Vec<u8> = Vec::new();
            blank.resize(ROWS * self.width, 0u8);
            self.sheets.push(Arc::new(blank));
        }
        if row >= self.rows {
            self.rows = row + 1;
        }
        let at = row % ROWS * self.width;
        let sheet = &mut self.sheets[row / ROWS];
        if Arc::get_mut(sheet).is_none() {
            let copy: Vec<u8> = sheet.as_slice().to_vec();
            *sheet = Arc::new(copy);
        }
        if let Some(own) = Arc::get_mut(sheet) {
            own.as_mut_slice()[at..at + self.width].copy_from_slice(bytes);
        }
    }

    pub fn append_to(&self, out: &mut Vec<u8>) {
        let mut left = self.len();
        for sheet in self.sheets.iter() {
            let take = left.min(sheet.len());
            out.extend_from_slice(&sheet.as_slice()[0..take]);
            left -= take;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Sheets, ROWS};

    #[test]
    fn a_lent_copy_keeps_what_it_held_while_rows_change_and_grow() {
        let mut sheets = Sheets::new(8);
        let mut known: Vec<u64> = Vec::new();
        let mut state = 0x9e37_79b9u64;
        for round in 0..40u64 {
            let lent = sheets.clone();
            let held = known.clone();
            for _ in 0..200 {
                state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(round);
                let row = (state >> 33) as usize % (known.len() + 90);
                if known.len() <= row {
                    known.resize(row + 1, 0);
                }
                known[row] = state;
                sheets.write(row, &state.to_le_bytes());
            }
            for (sheets, known) in [(&lent, &held), (&sheets, &known)] {
                let mut bytes = vec![7u8];
                sheets.append_to(&mut bytes);
                let expected: Vec<u8> = known.iter().flat_map(|word| word.to_le_bytes()).collect();
                assert_eq!((sheets.rows(), sheets.len()), (known.len(), expected.len()));
                assert_eq!(&bytes[1..], expected.as_slice());
            }
        }
        assert!(sheets.rows() > 2 * ROWS);
        assert_eq!(sheets.row(ROWS + 3), known[ROWS + 3].to_le_bytes());
    }
}
