use kzg::Committer;
use u256::U256;

use crate::contracts::word_of;
use crate::contracts::words;
use crate::contracts::Contract;
use crate::dice::Dice;
use crate::sign::address_of;
use crate::sign::blob_transaction;
use crate::sign::Fields;

const GWEI: u64 = 1_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mood {
    Calm,
    Hostile,
}

pub struct Crowd {
    pub dice: Dice,
    pub people: u32,
    pub copies: u8,
    pub mood: Mood,
    pub with_cells: bool,
    pub blobs: bool,
    committer: Committer,
}

impl Crowd {
    pub fn new(seed: u64, people: u32, copies: u8, mood: Mood) -> Crowd {
        Crowd { dice: Dice(seed), people, copies, mood, with_cells: true, blobs: mood == Mood::Hostile, committer: Committer::new() }
    }

    pub fn someone(&mut self) -> u32 {
        self.dice.below(self.people as u64) as u32
    }

    fn copy(&mut self) -> u8 {
        let (first, second) = (self.dice.below(self.copies as u64), self.dice.below(self.copies as u64));
        first.min(second) as u8
    }

    fn call(&mut self, fields: &mut Fields, contract: Contract, gas: u64, input: &[U256]) {
        (fields.to, fields.gas, fields.value, fields.input) = (Some(contract.address(self.copy())), gas, 0, words(input));
    }

    fn usual(&mut self, fields: &mut Fields, who: u32) {
        let other = word_of(&address_of(self.someone()));
        match self.dice.below(20) {
            0..=7 => {
                let amount = U256::from_u64(1 + self.dice.below(50));
                self.call(fields, Contract::Token, 90_000, &[other, amount]);
            }
            8..=11 => fields.to = Some(address_of(self.someone())),
            12..=15 => self.call(fields, Contract::Pool, 90_000, &[word_of(&address_of(who))]),
            16 | 17 => {
                let count = 1_000 + self.dice.below(12_000);
                self.call(fields, Contract::Burner, 60_000 + 130 * count, &[U256::from_u64(count)]);
            }
            18 => {
                let (base, count) = (self.dice.next(), 1 + self.dice.below(6));
                self.call(fields, Contract::Writer, 100_000 + 160_000 * count, &[U256::from_u64(base), U256::from_u64(count), U256::ONE]);
            }
            _ => self.call(fields, Contract::Factory, 700_000, &[]),
        }
    }

    fn hostile(&mut self, fields: &mut Fields, who: u32, nonce: u64) {
        let other = self.someone();
        match self.dice.below(14) {
            0 => self.call(fields, Contract::Token, 90_000, &[word_of(&address_of(other)), U256::from_u64(5_000_000)]),
            1 => self.call(fields, Contract::Fickle, 30_000 + self.dice.0 % 120_000, &[]),
            2 => self.call(fields, Contract::Scene, 200_000 + self.dice.0 % 900_000, &[]),
            3 => (fields.to, fields.gas) = (Some(address_of(other)), 100_000),
            4 | 5 => {
                let target = if self.dice.one_in(4) { [0; 20] } else { Contract::ALL[self.dice.below(8) as usize].address(0) };
                fields.kind = 4;
                (fields.to, fields.gas) = (Some(address_of(other)), 400_000);
                fields.authorities = vec![(other, self.dice.below(3), target), (who, nonce + 1, Contract::Drain.address(0))];
                fields.authorities.truncate(1 + self.dice.below(2) as usize);
            }
            6 => (fields.to, fields.gas) = (Some(address_of(other)), 1_000_000 + self.dice.below(15_000_000)),
            7 => {
                let count = 5 + self.dice.below(60);
                let base = self.dice.below(200);
                let value = self.dice.below(2);
                self.call(fields, Contract::Writer, 50_000 + 200_000 * count, &[U256::from_u64(base), U256::from_u64(count), U256::from_u64(value)]);
                fields.gas = fields.gas.min(16_000_000);
            }
            8 => {
                let count = 10_000 + self.dice.below(100_000);
                self.call(fields, Contract::Burner, 16_000_000, &[U256::from_u64(count)]);
            }
            9 => {
                (fields.to, fields.gas, fields.value) = (None, 400_000, 0);
                fields.input = vec![0x60, 0x01, 0x5f, 0xf3];
            }
            10 => (fields.value, fields.to) = (900_000_000_000_000_000, Some(address_of(other))),
            11 => fields.kind = self.dice.below(2) as u8,
            12 => fields.fee = GWEI / 2 + self.dice.below(GWEI),
            _ => self.usual(fields, who),
        }
    }

    pub fn draw(&mut self, who: u32, nonce: u64) -> Vec<u8> {
        let mut fields = Fields::plain(nonce);
        let bits = self.dice.below(12);
        fields.tip = GWEI / 1_000 * (1 + self.dice.below(1 << bits));
        fields.kind = if self.dice.one_in(5) { 0 } else { 2 };
        if self.mood == Mood::Hostile {
            self.hostile(&mut fields, who, nonce);
        } else {
            self.usual(&mut fields, who);
        }
        if fields.kind < 2 {
            fields.fee = GWEI + fields.tip;
        }
        if self.blobs && fields.kind == 2 && fields.to.is_some() && self.dice.one_in(6) {
            let seeds: Vec<u8> = (0..1 + self.dice.below(4)).map(|_| self.dice.next() as u8).collect();
            return blob_transaction(who, fields, &self.committer, seeds.as_slice(), self.with_cells).raw;
        }
        fields.sign(who)
    }
}
