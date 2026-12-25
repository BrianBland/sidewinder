use ethereum::Codes;
use ethereum::UnitDb;
use evm::Address;
use evm::Database;
use evm::ExitStatus;
use evm::Fault;
use evm::HaltReason;
use evm::Journal;
use evm::Left;
use evm::NativeSet;
use evm::PrecompileSet;
use evm::Sight;
use evm::Watch;
use executor::BlockContext;
use executor::Simulation;
use executor::Simulator;
use json::Writer;
use keyed::HashMap;
use keyed::HashSet;
use sched::StateReader;
use u256::U256;

use crate::frames::End;
use crate::lens::Pulse;
use crate::lookups::address_of;
use crate::run::Trouble;
use crate::texts::put_end;

const BEAT: u32 = 4096;
const MOST_ENTRIES: usize = 65_536;
const MOST_ROUNDS: usize = 64;
const HIGHEST_PRECOMPILE: u16 = 0x0400;

pub type AccessList = Vec<(Address, Vec<U256>)>;

pub struct Listed {
    pub list: AccessList,
    pub gas_used: u64,
    pub error: Vec<u8>,
}

struct Lister<'l, P> {
    pulse: &'l P,
    left_out: &'l HashSet<Address>,
    list: AccessList,
    places: HashMap<Address, usize>,
    slots: HashSet<(Address, [u64; 4])>,
    end: End,
    count: u32,
    late: bool,
}

impl<'l, P: Pulse> Lister<'l, P> {
    fn new(pulse: &'l P, left_out: &'l HashSet<Address>) -> Lister<'l, P> {
        Lister { pulse, left_out, list: Vec::new(), places: HashMap::default(), slots: HashSet::default(), end: End::Success, count: 0, late: false }
    }

    fn place(&mut self, address: &Address) -> usize {
        if let Some(place) = self.places.get(address) {
            return *place;
        }
        self.places.insert(*address, self.list.len());
        self.list.push((*address, Vec::new()));
        self.list.len() - 1
    }

    fn address(&mut self, address: &Address) {
        if !self.left_out.contains(address) {
            let _ = self.place(address);
        }
    }

    fn slot(&mut self, address: &Address, key: U256) {
        if self.slots.insert((*address, key.0)) {
            let place = self.place(address);
            self.list[place].1.push(key);
        }
    }

    fn size(&self) -> usize {
        self.places.len() + self.slots.len()
    }

    fn full(&self) -> bool {
        self.size() > MOST_ENTRIES
    }
}

impl<P: Pulse> Watch for Lister<'_, P> {
    const FRAMES: bool = true;
    const STEPS: bool = true;

    fn leave<D: Database>(&mut self, _journal: &mut Journal<D>, left: &Left) {
        if left.depth == 0 {
            self.end = match left.status {
                ExitStatus::Success => End::Success,
                ExitStatus::Revert => End::Revert,
                ExitStatus::Halt(_) => End::Halt(left.fault.unwrap_or(Fault::Halt(HaltReason::OutOfGas))),
            };
        }
    }

    fn step<D: Database>(&mut self, _journal: &mut Journal<D>, sight: &Sight) -> bool {
        self.count += 1;
        if self.count == BEAT {
            self.count = 0;
            if !self.pulse.beat() {
                self.late = true;
                return false;
            }
        }
        let height = sight.stack.len();
        match sight.op {
            0x54 | 0x55 if height >= 1 => self.slot(sight.address, sight.stack[height - 1]),
            0x31 | 0x3b | 0x3c | 0x3f | 0xff if height >= 1 => self.address(&address_of(&sight.stack[height - 1])),
            0xf1 | 0xf2 | 0xf4 | 0xfa if height >= 5 => self.address(&address_of(&sight.stack[height - 2])),
            _ => {}
        }
        !self.full()
    }
}

pub fn list_accesses<R: StateReader, N: NativeSet, P: Pulse>(
    context: &BlockContext,
    reader: &R,
    natives: &N,
    pulse: &P,
    call: &Simulation,
    gas_limit: u64,
    given: &[(Address, Vec<U256>)],
) -> Result<Listed, Trouble> {
    let mut codes = Codes::new();
    let mut left_out: HashSet<Address> = HashSet::default();
    left_out.insert(call.from);
    for index in 0..=HIGHEST_PRECOMPILE {
        let address = precompiles::address_of(index);
        if context.precompiles.contains(&address) {
            left_out.insert(address);
        }
    }
    match call.to {
        Some(to) => {
            left_out.insert(to);
        }
        None => {
            let mut journal = Journal::new(UnitDb::new(reader, &mut codes));
            let account = journal.load_account(&call.from);
            left_out.insert(evm::create_address(&call.from, journal.nonce(account)));
        }
    }
    let mut lister = Lister::new(pulse, &left_out);
    for (address, keys) in given.iter() {
        if !left_out.contains(address) {
            lister.address(address);
            for key in keys.iter() {
                lister.slot(address, *key);
            }
        }
    }
    let mut size = lister.size();
    let mut list = lister.list;
    for _ in 0..MOST_ROUNDS {
        let mut next = Lister::new(pulse, &left_out);
        for (address, keys) in list.iter() {
            next.address(address);
            for key in keys.iter() {
                next.slot(address, *key);
            }
        }
        let db = UnitDb::new(reader, &mut codes);
        let mut simulator = Simulator::over(context.clone(), db, natives).without_memo();
        let kept = simulator.run_kept(call, gas_limit, list.as_slice(), &mut next);
        if next.late || !pulse.beat() {
            return Err(Trouble::Late);
        }
        if next.full() {
            return Err(Trouble::TooLarge);
        }
        if simulator.into_db().missing != 0 {
            return Err(Trouble::Missing);
        }
        let kept = kept.map_err(Trouble::Refused)?;
        if next.size() == size {
            let mut error = Vec::new();
            put_end(&mut error, &next.end);
            return Ok(Listed { list, gas_used: kept.gas.charged, error });
        }
        size = next.size();
        list = next.list;
    }
    Err(Trouble::Late)
}

pub fn write_list(writer: &mut Writer, listed: &Listed) {
    writer.begin_object();
    writer.key(b"accessList");
    writer.begin_array();
    for (address, keys) in listed.list.iter() {
        writer.begin_object();
        writer.key(b"address");
        writer.hex_bytes(address);
        writer.key(b"storageKeys");
        writer.begin_array();
        for key in keys.iter() {
            crate::words::word(writer, key);
        }
        writer.end_array();
        writer.end_object();
    }
    writer.end_array();
    if !listed.error.is_empty() {
        writer.key(b"error");
        writer.string(listed.error.as_slice());
    }
    writer.key(b"gasUsed");
    writer.quantity_u64(listed.gas_used);
    writer.end_object();
}
