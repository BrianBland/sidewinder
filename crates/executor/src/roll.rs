use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

use evm::Address;
use evm::B256;
use types::Bundle;
use types::Transfer;

use crate::simulate::TRANSFER_GAS;
use crate::transaction::recover_senders;

const NARROW: usize = 4;
const WIDE: usize = 16;
const SHARES: usize = 32;
const PAGE: usize = 64;
const SPINS: u32 = 4096;

#[derive(Clone, Copy)]
pub struct Prepared {
    pub size: u32,
    pub transfer: Option<Transfer>,
    pub leaf: Option<(u64, B256)>,
}

struct Signed {
    sender: Option<Address>,
    hash: B256,
    prepared: Prepared,
}

struct Page {
    leaves: Vec<B256>,
    transfers: Vec<Option<Transfer>>,
    busy: usize,
}

pub struct Roll {
    transactions: Bundle,
    gas_used: u64,
    width: usize,
    slices: Vec<OnceLock<Vec<Signed>>>,
    claimed: AtomicUsize,
    pages: Vec<OnceLock<Page>>,
    pages_claimed: AtomicUsize,
    waited: AtomicU64,
}

fn pause(spins: &mut u32) {
    if *spins < SPINS {
        *spins += 1;
        std::hint::spin_loop();
    } else {
        std::thread::yield_now();
    }
}

fn is_busy(raw: &[u8], transfer: &Option<Transfer>) -> bool {
    match transfer {
        Some(transfer) => transfer.gas_limit > TRANSFER_GAS,
        None => types::gas_limit_of(raw).is_none_or(|gas| gas > TRANSFER_GAS),
    }
}

fn receipt_leaves(transfers: &[(u8, u64)]) -> Vec<B256> {
    let mut bytes: Vec<u8> = Vec::with_capacity(transfers.len() * 272);
    let mut ends: Vec<usize> = Vec::with_capacity(transfers.len());
    for (type_byte, gas_used) in transfers.iter() {
        types::encode_transfer_receipt(*type_byte, *gas_used, &mut bytes);
        ends.push(bytes.len());
    }
    let mut start: usize = 0;
    let receipts: Vec<&[u8]> = ends.iter().map(|end| &bytes[std::mem::replace(&mut start, *end)..*end]).collect();
    types::ordered_leaves(receipts.as_slice())
}

impl Roll {
    pub fn new(transactions: Bundle, gas_used: u64) -> Roll {
        let width = transactions.len().div_ceil(SHARES).clamp(NARROW, WIDE);
        let slices = (0..transactions.len().div_ceil(width)).map(|_| OnceLock::new()).collect();
        let pages = (0..transactions.len().div_ceil(PAGE)).map(|_| OnceLock::new()).collect();
        Roll { transactions, gas_used, width, slices, claimed: AtomicUsize::new(0), pages, pages_claimed: AtomicUsize::new(0), waited: AtomicU64::new(0) }
    }

    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    pub fn slices(&self) -> usize {
        self.slices.len()
    }

    pub fn transactions(&self) -> &Bundle {
        &self.transactions
    }

    fn range(&self, slice: usize, width: usize) -> std::ops::Range<usize> {
        slice * width..self.len().min((slice + 1) * width)
    }

    fn read_page(&self, page: usize) -> Page {
        let range = self.range(page, PAGE);
        let raws: Vec<&[u8]> = range.clone().map(|index| self.transactions.raw(index)).collect();
        let transfers: Vec<Option<Transfer>> = raws.iter().map(|raw| types::transfer_of(raw)).collect();
        let busy = raws.iter().zip(transfers.iter()).rposition(|(raw, transfer)| is_busy(raw, transfer)).map_or(0, |last| range.start + last + 1);
        Page { leaves: types::ordered_leaves(raws.as_slice()), transfers, busy }
    }

    fn read_pages(&self) {
        while self.pages_claimed.load(Ordering::Relaxed) < self.pages.len() {
            let page = self.pages_claimed.fetch_add(1, Ordering::Relaxed);
            if page < self.pages.len() {
                let _ = self.pages[page].set(self.read_page(page));
            }
        }
    }

    fn page(&self, page: usize) -> &Page {
        let mut spins: u32 = 0;
        loop {
            if let Some(page) = self.pages[page].get() {
                return page;
            }
            self.read_pages();
            pause(&mut spins);
        }
    }

    pub fn leaves(&self) -> Vec<B256> {
        self.read_pages();
        let mut all: Vec<B256> = Vec::with_capacity(self.len());
        for page in 0..self.pages.len() {
            all.extend_from_slice(self.page(page).leaves.as_slice());
        }
        all
    }

    pub fn busy_end(&self) -> usize {
        self.read_pages();
        (0..self.pages.len()).rev().map(|page| self.page(page).busy).find(|busy| *busy > 0).unwrap_or(0)
    }

    fn sign(&self, slice: usize, busy_end: usize) -> Vec<Signed> {
        let range = self.range(slice, self.width);
        let raws: Vec<&[u8]> = range.clone().map(|index| self.transactions.raw(index)).collect();
        let mut hashes: Vec<B256> = vec![[0u8; 32]; raws.len()];
        keccak::keccak256_many(raws.as_slice(), hashes.as_mut_slice());
        let mut signed: Vec<Signed> = Vec::with_capacity(raws.len());
        let mut calm: Vec<(u8, u64)> = Vec::new();
        for ((index, sender), hash) in range.zip(recover_senders(raws.as_slice())).zip(hashes) {
            let transfer = self.page(index / PAGE).transfers[index % PAGE];
            let mut prepared = Prepared { size: l1fee::fastlz_size(self.transactions.raw(index)), transfer, leaf: None };
            let after = (self.len() - 1 - index) as u64 * TRANSFER_GAS;
            if let (true, Some(transfer), Some(gas_used)) = (index >= busy_end, transfer, self.gas_used.checked_sub(after)) {
                calm.push((transfer.type_byte, gas_used));
                prepared.leaf = Some((gas_used, [0u8; 32]));
            }
            signed.push(Signed { sender, hash, prepared });
        }
        let mut leaves = receipt_leaves(calm.as_slice()).into_iter();
        for (_, leaf) in signed.iter_mut().filter_map(|signed| signed.prepared.leaf.as_mut()) {
            *leaf = leaves.next().unwrap_or_default();
        }
        signed
    }

    fn help(&self, busy_end: usize) -> bool {
        let slice = self.claimed.fetch_add(1, Ordering::Relaxed);
        if slice >= self.slices.len() {
            return false;
        }
        let _ = self.slices[slice].set(self.sign(slice, busy_end));
        true
    }

    pub fn work(&self) {
        if self.claimed.load(Ordering::Relaxed) < self.slices.len() {
            let busy_end = self.busy_end();
            while self.claimed.load(Ordering::Relaxed) < self.slices.len() && self.help(busy_end) {}
        }
    }

    fn signed(&self, index: usize) -> &Signed {
        match self.slices[index / self.width].get() {
            Some(signed) => &signed[index % self.width],
            None => self.await_signed(index),
        }
    }

    #[cold]
    fn await_signed(&self, index: usize) -> &Signed {
        let slice = index / self.width;
        let began = sys::time::monotonic_nanos();
        let mut spins: u32 = 0;
        loop {
            if let Some(signed) = self.slices[slice].get() {
                self.waited.fetch_add(sys::time::monotonic_nanos() - began, Ordering::Relaxed);
                return &signed[index % self.width];
            }
            if self.claimed.load(Ordering::Relaxed) <= slice {
                let _ = self.help(self.busy_end());
            } else {
                pause(&mut spins);
            }
        }
    }

    pub fn dismiss(&self) {
        self.claimed.store(self.slices.len(), Ordering::Relaxed);
    }

    pub fn waited(&self) -> u64 {
        self.waited.load(Ordering::Relaxed)
    }

    pub fn sender(&self, index: usize) -> Option<Address> {
        self.signed(index).sender
    }

    pub fn hash(&self, index: usize) -> B256 {
        self.signed(index).hash
    }

    pub fn prepared(&self, index: usize) -> &Prepared {
        &self.signed(index).prepared
    }
}

#[derive(Clone, Copy)]
pub enum Senders<'a> {
    Unknown,
    Known(&'a [Address]),
    Arriving(&'a Roll),
}

impl<'a> Senders<'a> {
    pub fn of(senders: Option<&'a [Address]>) -> Senders<'a> {
        match senders {
            Some(senders) => Senders::Known(senders),
            None => Senders::Unknown,
        }
    }

    pub fn covers(&self, count: usize) -> bool {
        match self {
            Senders::Unknown => false,
            Senders::Known(senders) => senders.len() == count,
            Senders::Arriving(roll) => roll.len() == count,
        }
    }

    pub fn get(&self, index: usize) -> Option<Address> {
        match self {
            Senders::Unknown => None,
            Senders::Known(senders) => Some(senders[index]),
            Senders::Arriving(roll) => roll.sender(index),
        }
    }

    pub fn prepared(&self, index: usize) -> Option<&'a Prepared> {
        match self {
            Senders::Arriving(roll) => Some(roll.prepared(index)),
            _ => None,
        }
    }
}
