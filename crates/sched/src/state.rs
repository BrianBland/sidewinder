use keyed::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::Desk;
use evm::Env;
use evm::Flight;
use evm::FrozenCode;
use evm::Journal;
use evm::Landing;
use evm::NativeCall;
use evm::NativeResult;
use evm::NativeSet;
use evm::PrecompileResult;
use evm::Script;
use evm::Spec;
use evm::Vision;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::Speculation;
use u256::U256;

use crate::scouts::Mission;

pub struct Wait {
    pub(crate) checking: bool,
    pub(crate) loan: Option<std::sync::Weak<crate::park::Loan>>,
    pub(crate) mission: Option<Arc<Mission>>,
    pub(crate) flits: bool,
    pub(crate) absent: bool,
    pub patience: u32,
    pub nanos: u64,
    pub stops: u32,
}

impl Wait {
    pub fn patient() -> Wait {
        Wait { checking: false, loan: None, mission: None, flits: false, absent: false, patience: u32::MAX, nanos: 0, stops: 0 }
    }
}

pub trait StateReader {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>>;
    fn storage(&self, address: &Address, slot: &U256) -> Option<U256>;
    fn code(&self, code_hash: &B256) -> Option<Vec<u8>>;
    fn block_hash(&self, number: u64) -> Option<B256>;
    fn has_storage(&self, _address: &Address) -> bool {
        false
    }
    fn leave(&self) {}
    fn executed(&self) {}
    fn waited(&self, _raw: &[u8], _nanos: u64) {}
    fn expired(&self) -> bool {
        false
    }
    fn patience(&self) -> u32 {
        u32::MAX
    }
    fn waits(&self) -> u32 {
        0
    }
    fn probing(&self) -> bool {
        false
    }
    fn account_within(&self, address: &Address, _wait: &mut Wait) -> Option<Option<AccountInfo>> {
        self.account(address)
    }
    fn storage_within(&self, address: &Address, slot: &U256, _wait: &mut Wait) -> Option<U256> {
        self.storage(address, slot)
    }
    fn code_within(&self, code_hash: &B256, _wait: &mut Wait) -> Option<Vec<u8>> {
        self.code(code_hash)
    }
    fn image(&self, _code_hash: &B256) -> Option<Arc<FrozenCode>> {
        None
    }
    fn publish(&self, _code_hash: &B256, _image: FrozenCode) {}
    fn ahead(&self) -> bool {
        false
    }
    fn resident_account(&self, _address: &Address, _wait: &mut Wait) -> Option<Option<AccountInfo>> {
        None
    }
    fn resident_storage(&self, _address: &Address, _key: &U256, _wait: &mut Wait) -> Option<U256> {
        None
    }
    fn stalls(&self, _address: &Address, _slot: Option<&U256>) -> Option<u64> {
        None
    }
    fn scouts(&self) -> bool {
        false
    }
    fn call_back(&self) {}
    fn landed(&self, _address: &Address, _slot: Option<&U256>, _ticket: &mut u64) -> bool {
        true
    }
    fn glimpse_account(&self, _address: &Address) -> Option<Option<AccountInfo>> {
        None
    }
    fn glimpse_storage(&self, _address: &Address, _slot: &U256) -> Option<U256> {
        None
    }
    fn glimpse_code(&self, _code_hash: &B256) -> Option<Vec<u8>> {
        None
    }
    fn foreseen(&self, _vision: &Vision) {}
    fn wrote(&self, _speculation: &Speculation) {}
    fn hint(&self, _address: &Address) -> bool {
        false
    }
}

pub fn publish_codes<S: StateReader>(base: &S, codes: &HashMap<B256, Rc<Bytecode>>) {
    for (code_hash, code) in codes.iter() {
        if (code.analyzed() || code.delegation_target().is_some()) && base.image(code_hash).is_none() {
            base.publish(code_hash, code.freeze());
        }
    }
}

pub trait Lane: NativeSet {
    fn begin(&self);
    fn tainted(&self) -> bool;
}

pub trait Lanes {
    type Lane: Lane;
    fn open(&self) -> Self::Lane;
}

pub struct SharedNatives<'a, N> {
    pub natives: &'a N,
}

pub struct SharedLane<'a, N> {
    natives: &'a N,
}

impl<'a, N: NativeSet> NativeSet for SharedLane<'a, N> {
    const COMPILES: bool = N::COMPILES;

    #[inline]
    fn ready(&self, script: &Script, cell: u32) -> u32 {
        self.natives.ready(script, cell)
    }

    #[inline]
    fn fly<D: Database>(&self, flight: Flight, desk: &mut Desk<D>) -> Option<Landing> {
        self.natives.fly(flight, desk)
    }

    fn contains(&self, address: &Address) -> bool {
        self.natives.contains(address)
    }

    fn run<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> PrecompileResult {
        self.natives.run(journal, env, spec, call, input)
    }

    fn prewarmed(&self, address: &Address) -> bool {
        self.natives.prewarmed(address)
    }

    fn run_native<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> NativeResult {
        self.natives.run_native(journal, env, spec, call, input)
    }
}

impl<'a, N: NativeSet> Lane for SharedLane<'a, N> {
    fn begin(&self) {}

    fn tainted(&self) -> bool {
        false
    }
}

impl<'a, N: NativeSet> Lanes for SharedNatives<'a, N> {
    type Lane = SharedLane<'a, N>;

    fn open(&self) -> SharedLane<'a, N> {
        SharedLane { natives: self.natives }
    }
}

#[derive(Clone, Copy)]
pub struct OwnedNatives<N> {
    pub natives: N,
}

impl<N: NativeSet> NativeSet for OwnedNatives<N> {
    const COMPILES: bool = N::COMPILES;

    #[inline]
    fn ready(&self, script: &Script, cell: u32) -> u32 {
        self.natives.ready(script, cell)
    }

    #[inline]
    fn fly<D: Database>(&self, flight: Flight, desk: &mut Desk<D>) -> Option<Landing> {
        self.natives.fly(flight, desk)
    }

    fn contains(&self, address: &Address) -> bool {
        self.natives.contains(address)
    }

    fn run<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> PrecompileResult {
        self.natives.run(journal, env, spec, call, input)
    }

    fn prewarmed(&self, address: &Address) -> bool {
        self.natives.prewarmed(address)
    }

    fn run_native<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> NativeResult {
        self.natives.run_native(journal, env, spec, call, input)
    }
}

impl<N: NativeSet> Lane for OwnedNatives<N> {
    fn begin(&self) {}

    fn tainted(&self) -> bool {
        false
    }
}

impl<N: NativeSet + Clone> Lanes for OwnedNatives<N> {
    type Lane = OwnedNatives<N>;

    fn open(&self) -> OwnedNatives<N> {
        OwnedNatives { natives: self.natives.clone() }
    }
}

pub struct ReaderDb<'a, S> {
    base: &'a S,
    codes: HashMap<B256, Rc<Bytecode>>,
    empty: Rc<Bytecode>,
    pub missing: u32,
}

impl<'a, S: StateReader> ReaderDb<'a, S> {
    pub fn new(base: &'a S) -> ReaderDb<'a, S> {
        ReaderDb { base, codes: HashMap::default(), empty: Rc::new(Bytecode::empty()), missing: 0 }
    }

    pub fn publish(&self) {
        publish_codes(self.base, &self.codes);
    }
}

pub fn load_code<S: StateReader>(
    base: &S,
    cache: &mut HashMap<B256, Rc<Bytecode>>,
    empty: &Rc<Bytecode>,
    code_hash: &B256,
    wait: &mut Wait,
) -> Option<Rc<Bytecode>> {
    if *code_hash == KECCAK_EMPTY {
        return Some(Rc::clone(empty));
    }
    let cached: Option<Rc<Bytecode>> = match cache.get(code_hash) {
        Some(code) => Some(Rc::clone(code)),
        None => None,
    };
    match cached {
        Some(code) => return Some(code),
        None => {}
    }
    match base.image(code_hash) {
        Some(image) => {
            let code = Rc::new(Bytecode::thaw(&image));
            cache.insert(*code_hash, Rc::clone(&code));
            return Some(code);
        }
        None => {}
    }
    match base.code_within(code_hash, wait) {
        Some(bytes) => {
            let code = Rc::new(Bytecode::new(bytes.as_slice()));
            cache.insert(*code_hash, Rc::clone(&code));
            Some(code)
        }
        None => None,
    }
}

impl<'a, S: StateReader> Database for ReaderDb<'a, S> {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.base.account(address) {
            Some(found) => found,
            None => {
                self.missing += 1;
                None
            }
        }
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        match load_code(self.base, &mut self.codes, &self.empty, code_hash, &mut Wait::patient()) {
            Some(code) => code,
            None => {
                self.missing += 1;
                Rc::clone(&self.empty)
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.base.storage(address, slot) {
            Some(value) => value,
            None => {
                self.missing += 1;
                U256::ZERO
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.base.block_hash(number) {
            Some(hash) => hash,
            None => {
                self.missing += 1;
                [0u8; 32]
            }
        }
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        self.base.has_storage(address)
    }

    fn basic_since(&mut self, _address: &Address, base: Option<AccountInfo>) -> Option<AccountInfo> {
        base
    }

    fn storage_since(&mut self, _address: &Address, _slot: &U256, base: U256) -> U256 {
        base
    }
}
