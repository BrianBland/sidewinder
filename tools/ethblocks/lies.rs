use u256::U256;

#[derive(Clone)]
pub struct Entry {
    pub address: [u8; 20],
    pub changes: Vec<(U256, Vec<(u64, U256)>)>,
    pub reads: Vec<U256>,
    pub balances: Vec<(u64, U256)>,
    pub nonces: Vec<(u64, u64)>,
    pub codes: Vec<(u64, Vec<u8>)>,
}

pub type Accounts = Vec<Entry>;

fn put_word(out: &mut Vec<u8>, word: &U256) {
    rlp::encode_be_trimmed(out, &word.to_be_bytes());
}

fn put_changes<T>(out: &mut Vec<u8>, changes: &[(u64, T)], put: impl Fn(&mut Vec<u8>, &T)) {
    let whole = rlp::begin_list(out);
    for (index, value) in changes {
        let one = rlp::begin_list(out);
        rlp::encode_u64(out, *index);
        put(out, value);
        rlp::end_list(out, one);
    }
    rlp::end_list(out, whole);
}

pub fn encode(accounts: &Accounts) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let whole = rlp::begin_list(&mut out);
    for entry in accounts {
        let one = rlp::begin_list(&mut out);
        rlp::encode_bytes(&mut out, &entry.address);
        let changes = rlp::begin_list(&mut out);
        for (key, values) in &entry.changes {
            let slot = rlp::begin_list(&mut out);
            put_word(&mut out, key);
            put_changes(&mut out, values, put_word);
            rlp::end_list(&mut out, slot);
        }
        rlp::end_list(&mut out, changes);
        let reads = rlp::begin_list(&mut out);
        for key in &entry.reads {
            put_word(&mut out, key);
        }
        rlp::end_list(&mut out, reads);
        put_changes(&mut out, &entry.balances, put_word);
        put_changes(&mut out, &entry.nonces, |out, nonce| rlp::encode_u64(out, *nonce));
        put_changes(&mut out, &entry.codes, |out, code| rlp::encode_bytes(out, code));
        rlp::end_list(&mut out, one);
    }
    rlp::end_list(&mut out, whole);
    out
}

fn fields<'a>(item: rlp::Rlp<'a>) -> Vec<rlp::Rlp<'a>> {
    let mut cursor = item.items().unwrap();
    let mut out: Vec<rlp::Rlp<'a>> = Vec::new();
    while let Some(field) = cursor.next() {
        out.push(field.unwrap());
    }
    out
}

fn changes_of<'a, T>(item: rlp::Rlp<'a>, read: impl Fn(&rlp::Rlp<'a>) -> T) -> Vec<(u64, T)> {
    fields(item).into_iter().map(fields).map(|pair| (pair[0].as_u64().unwrap(), read(&pair[1]))).collect()
}

fn word_of(item: &rlp::Rlp) -> U256 {
    U256::from_be_bytes(&item.as_u256_bytes().unwrap())
}

pub fn decode(raw: &[u8]) -> Accounts {
    fields(rlp::decode_exact(raw).unwrap())
        .into_iter()
        .map(|entry| {
            let parts = fields(entry);
            Entry {
                address: parts[0].as_address().unwrap(),
                changes: fields(parts[1]).into_iter().map(fields).map(|slot| (word_of(&slot[0]), changes_of(slot[1], word_of))).collect(),
                reads: fields(parts[2]).iter().map(word_of).collect(),
                balances: changes_of(parts[3], word_of),
                nonces: changes_of(parts[4], |nonce| nonce.as_u64().unwrap()),
                codes: changes_of(parts[5], |code| code.as_bytes().unwrap().to_vec()),
            }
        })
        .collect()
}

pub struct Dice(pub u64);

impl Dice {
    pub fn below(&mut self, count: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % count
    }
}

pub const KINDS: [&str; 24] = [
    "account left out",
    "account added",
    "slot read added",
    "slot read left out",
    "all reads left out",
    "slot change added",
    "slot change left out",
    "change turned into a read",
    "read turned into a change",
    "slot value plus one",
    "slot index later",
    "slot index earlier",
    "value of a later transaction",
    "balance plus one",
    "balance near 2^256",
    "balance left out",
    "balance index moved",
    "nonce plus one",
    "nonce 2^64-1",
    "nonce left out",
    "code byte flipped",
    "code left out",
    "two accounts swapped",
    "change that changes nothing",
];

fn pick<'e>(accounts: &'e mut Accounts, dice: &mut Dice, fits: impl Fn(&Entry) -> bool) -> Option<&'e mut Entry> {
    let mut places: Vec<usize> = (0..accounts.len()).filter(|at| fits(&accounts[*at])).collect();
    if places.is_empty() {
        return None;
    }
    let at = places.swap_remove(dice.below(places.len()));
    Some(&mut accounts[at])
}

fn unused(entry: &Entry, dice: &mut Dice) -> U256 {
    let mut key = U256::from_u64(dice.below(1 << 20) as u64);
    while entry.reads.contains(&key) || entry.changes.iter().any(|(other, _)| *other == key) {
        key = key.add(U256::ONE);
    }
    key
}

fn settle(entry: &mut Entry) {
    entry.reads.sort_by_key(|key| key.to_be_bytes());
    entry.changes.sort_by_key(|(key, _)| key.to_be_bytes());
}

fn moved(index: u64, last: u64, dice: &mut Dice) -> Option<u64> {
    let other = dice.below(last as usize + 1) as u64;
    if other == index { None } else { Some(other) }
}

fn shift<T: Clone>(changes: &mut Vec<(u64, T)>, last: u64, dice: &mut Dice) -> Option<()> {
    let at = dice.below(changes.len());
    let to = moved(changes[at].0, last, dice)?;
    if changes.iter().any(|(index, _)| *index == to) {
        return None;
    }
    changes[at].0 = to;
    changes.sort_by_key(|(index, _)| *index);
    Some(())
}

pub fn lie(kind: usize, honest: &Accounts, last: u64, dice: &mut Dice) -> Option<Accounts> {
    let mut told = honest.clone();
    match KINDS[kind] {
        "account left out" => {
            let at = dice.below(told.len());
            let _ = told.remove(at);
        }
        "account added" => {
            let mut address = [0u8; 20];
            address.iter_mut().for_each(|byte| *byte = dice.below(256) as u8);
            told.push(Entry { address, changes: vec![], reads: vec![], balances: vec![], nonces: vec![], codes: vec![] });
            told.sort_by_key(|entry| entry.address);
        }
        "slot read added" => {
            let entry = pick(&mut told, dice, |_| true)?;
            let key = unused(entry, dice);
            entry.reads.push(key);
            settle(entry);
        }
        "slot read left out" => {
            let entry = pick(&mut told, dice, |entry| !entry.reads.is_empty())?;
            let at = dice.below(entry.reads.len());
            let _ = entry.reads.remove(at);
        }
        "all reads left out" => {
            if told.iter().all(|entry| entry.reads.is_empty()) {
                return None;
            }
            told.iter_mut().for_each(|entry| entry.reads.clear());
        }
        "slot change added" => {
            let entry = pick(&mut told, dice, |_| true)?;
            let key = unused(entry, dice);
            entry.changes.push((key, vec![(dice.below(last as usize + 1) as u64, U256::from_u64(7))]));
            settle(entry);
        }
        "slot change left out" => {
            let entry = pick(&mut told, dice, |entry| !entry.changes.is_empty())?;
            let at = dice.below(entry.changes.len());
            let _ = entry.changes.remove(at);
        }
        "change turned into a read" => {
            let entry = pick(&mut told, dice, |entry| !entry.changes.is_empty())?;
            let at = dice.below(entry.changes.len());
            let (key, _) = entry.changes.remove(at);
            entry.reads.push(key);
            settle(entry);
        }
        "read turned into a change" => {
            let entry = pick(&mut told, dice, |entry| !entry.reads.is_empty())?;
            let at = dice.below(entry.reads.len());
            let key = entry.reads.remove(at);
            entry.changes.push((key, vec![(dice.below(last as usize + 1) as u64, U256::from_u64(9))]));
            settle(entry);
        }
        "slot value plus one" => {
            let entry = pick(&mut told, dice, |entry| !entry.changes.is_empty())?;
            let at = dice.below(entry.changes.len());
            let values = &mut entry.changes[at].1;
            let which = dice.below(values.len());
            values[which].1 = values[which].1.add(U256::ONE);
        }
        "slot index later" => {
            let entry = pick(&mut told, dice, |entry| entry.changes.iter().any(|(_, values)| values[values.len() - 1].0 < last))?;
            let (_, values) = entry.changes.iter_mut().find(|(_, values)| values[values.len() - 1].0 < last)?;
            values.last_mut()?.0 += 1;
        }
        "slot index earlier" => {
            let entry = pick(&mut told, dice, |entry| entry.changes.iter().any(|(_, values)| values[0].0 > 0))?;
            let (_, values) = entry.changes.iter_mut().find(|(_, values)| values[0].0 > 0)?;
            values[0].0 -= 1;
        }
        "value of a later transaction" => {
            let entry = pick(&mut told, dice, |entry| entry.changes.iter().any(|(_, values)| values.len() > 1))?;
            let (_, values) = entry.changes.iter_mut().find(|(_, values)| values.len() > 1)?;
            if values[0].1 == values[1].1 {
                return None;
            }
            values[0].1 = values[1].1;
        }
        "balance plus one" => {
            let entry = pick(&mut told, dice, |entry| !entry.balances.is_empty())?;
            let at = dice.below(entry.balances.len());
            entry.balances[at].1 = entry.balances[at].1.add(U256::ONE);
        }
        "balance near 2^256" => {
            let entry = pick(&mut told, dice, |entry| !entry.balances.is_empty())?;
            let at = dice.below(entry.balances.len());
            entry.balances[at].1 = U256::MAX.sub(U256::from_u64(dice.below(3) as u64));
        }
        "balance left out" => {
            let entry = pick(&mut told, dice, |entry| !entry.balances.is_empty())?;
            let at = dice.below(entry.balances.len());
            let _ = entry.balances.remove(at);
        }
        "balance index moved" => {
            let entry = pick(&mut told, dice, |entry| !entry.balances.is_empty())?;
            shift(&mut entry.balances, last, dice)?;
        }
        "nonce plus one" => {
            let entry = pick(&mut told, dice, |entry| !entry.nonces.is_empty())?;
            let at = dice.below(entry.nonces.len());
            entry.nonces[at].1 = entry.nonces[at].1.wrapping_add(1);
        }
        "nonce 2^64-1" => {
            let entry = pick(&mut told, dice, |entry| !entry.nonces.is_empty())?;
            let at = dice.below(entry.nonces.len());
            if entry.nonces[at].1 == u64::MAX {
                return None;
            }
            entry.nonces[at].1 = u64::MAX;
        }
        "nonce left out" => {
            let entry = pick(&mut told, dice, |entry| !entry.nonces.is_empty())?;
            let at = dice.below(entry.nonces.len());
            let _ = entry.nonces.remove(at);
        }
        "code byte flipped" => {
            let entry = pick(&mut told, dice, |entry| entry.codes.iter().any(|(_, code)| !code.is_empty()))?;
            let (_, code) = entry.codes.iter_mut().find(|(_, code)| !code.is_empty())?;
            let at = dice.below(code.len());
            code[at] ^= 1;
        }
        "code left out" => {
            let entry = pick(&mut told, dice, |entry| !entry.codes.is_empty())?;
            let _ = entry.codes.remove(0);
        }
        "two accounts swapped" => {
            if told.len() < 2 {
                return None;
            }
            let at = dice.below(told.len() - 1);
            told.swap(at, at + 1);
        }
        "change that changes nothing" => {
            let entry = pick(&mut told, dice, |entry| entry.changes.iter().any(|(_, values)| values[values.len() - 1].0 < last))?;
            let (_, values) = entry.changes.iter_mut().find(|(_, values)| values[values.len() - 1].0 < last)?;
            let (_, value) = *values.last()?;
            values.push((last, value));
        }
        _ => unreachable!(),
    }
    Some(told)
}

fn name(address: &[u8; 20]) -> String {
    address.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn difference(built: &Accounts, given: &Accounts) -> String {
    let mut found: Vec<String> = Vec::new();
    for (ours, theirs, word) in [(built, given, "only built"), (given, built, "only given")] {
        for entry in ours.iter().filter(|entry| !theirs.iter().any(|other| other.address == entry.address)) {
            found.push(format!("{word} {}", name(&entry.address)));
        }
    }
    for ours in built {
        let Some(theirs) = given.iter().find(|other| other.address == ours.address) else {
            continue;
        };
        let parts = [
            ("changes", format!("{:x?}", ours.changes), format!("{:x?}", theirs.changes)),
            ("reads", format!("{:x?}", ours.reads), format!("{:x?}", theirs.reads)),
            ("balances", format!("{:x?}", ours.balances), format!("{:x?}", theirs.balances)),
            ("nonces", format!("{:x?}", ours.nonces), format!("{:x?}", theirs.nonces)),
            ("codes", format!("{:x?}", ours.codes), format!("{:x?}", theirs.codes)),
        ];
        for (part, ours_text, theirs_text) in parts {
            if ours_text != theirs_text {
                found.push(format!("{} {part}: built {ours_text:.200} given {theirs_text:.200}", name(&ours.address)));
            }
        }
    }
    found.truncate(4);
    found.join("; ")
}
