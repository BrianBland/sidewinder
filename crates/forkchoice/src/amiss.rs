use std::cell::Cell;

#[derive(Clone)]
pub struct Amiss {
    count: Cell<u32>,
}

impl PartialEq for Amiss {
    fn eq(&self, other: &Amiss) -> bool {
        self.count.get() == other.count.get()
    }
}

impl Eq for Amiss {}

impl Amiss {
    pub fn new() -> Amiss {
        Amiss { count: Cell::new(0) }
    }

    pub fn count(&self) -> u32 {
        self.count.get()
    }

    #[cold]
    #[inline(never)]
    pub fn note(&self) {
        self.count.set(self.count.get().saturating_add(1));
    }

    #[inline]
    pub fn read<T: Copy>(&self, column: &[T], at: usize, otherwise: T) -> T {
        match column.get(at) {
            Some(found) => *found,
            None => {
                self.note();
                otherwise
            }
        }
    }

    #[inline]
    pub fn write<T: Copy>(&self, column: &mut [T], at: usize, value: T) {
        match column.get_mut(at) {
            Some(cell) => *cell = value,
            None => self.note(),
        }
    }
}
