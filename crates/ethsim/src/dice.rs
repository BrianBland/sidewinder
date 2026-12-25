#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Dice(pub u64);

impl Dice {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        let mixed = (self.0 ^ self.0 >> 33).wrapping_mul(0xff51_afd7_ed55_8ccd);
        mixed ^ mixed >> 33
    }

    pub fn below(&mut self, most: u64) -> u64 {
        (self.next() >> 8) % most.max(1)
    }

    pub fn one_in(&mut self, most: u64) -> bool {
        self.below(most) == 0
    }
}
