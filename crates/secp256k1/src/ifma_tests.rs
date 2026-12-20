use crate::consts::FIELD_P;
use crate::field5::Fe5;
use crate::ifma;
use crate::ifma::Job;
use crate::ifma::Outcome;
use crate::ifma::LANES;
use crate::ifma_kernels::fe_mul_x2;
use crate::ifma_kernels::fe_sqr_x2;
use crate::parse;
use crate::recover_batch;
use crate::recover_pubkey;
use crate::sign_recoverable;
use crate::RecoverInput;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
    0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const GX: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
    0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

fn signed(rng: &mut Rng) -> RecoverInput {
    let mut secret = rng.bytes();
    secret[0] &= 0x7f;
    secret[31] |= 1;
    let msg = rng.bytes();
    let (sig, recid) = sign_recoverable(&secret, &msg).unwrap();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    s.copy_from_slice(&sig[32..]);
    RecoverInput { msg_hash: msg, r, s, recid }
}

fn crafted(rng: &mut Rng, kind: u64) -> RecoverInput {
    let mut item = signed(rng);
    match kind {
        0 => item.msg_hash = [0; 32],
        1 => item.recid ^= 1,
        2 => {
            item.r = [0; 32];
            item.r[16..].copy_from_slice(&rng.bytes()[16..]);
            item.recid = (rng.next() % 4) as u8;
        }
        3 => {
            item.r = rng.bytes();
            item.recid = (rng.next() % 2) as u8;
        }
        4 => item.s = [0; 32],
        5 => item.s = ORDER,
        6 => item.r = ORDER,
        7 => {
            item.r = GX;
            item.recid = 0;
            item.msg_hash = item.s;
        }
        8 => item.recid = 4,
        _ => item.r[0] = 0xff,
    }
    item
}

fn job_of(item: &RecoverInput) -> Option<Job> {
    match parse(&item.msg_hash, &item.r, &item.s, item.recid) {
        Some(value) => {
            let r_inverse = value.r.inv_var();
            Some(Job { x: value.x, odd: value.odd, u1: value.z.mul(&r_inverse).neg(), u2: value.s.mul(&r_inverse) })
        }
        None => None,
    }
}

#[test]
fn sixteen_lane_recovery_returns_the_scalar_public_key_and_defers_only_the_point_at_infinity() {
    let mut rng = Rng(0x243f6a8885a308d3);
    let mut items = Vec::new();
    for n in 0..1280u64 {
        if n % 4 == 3 { items.push(crafted(&mut rng, n / 4 % 10)) } else { items.push(signed(&mut rng)) }
    }
    let mut jobs = Vec::new();
    for item in items.iter() {
        if let Some(job) = job_of(item) {
            jobs.push((job, recover_pubkey(&item.msg_hash, &item.r, &item.s, item.recid), item.r == GX && item.msg_hash == item.s));
        }
    }
    let mut points = 0;
    let mut fallbacks = 0;
    let mut invalid = 0;
    for group in jobs.chunks(LANES) {
        let mut lanes = [group[0].0; LANES];
        for (lane, entry) in group.iter().enumerate() {
            lanes[lane] = entry.0;
        }
        let outcomes = ifma::recover(&lanes);
        for (lane, (_, want, infinity)) in group.iter().enumerate() {
            match outcomes[lane] {
                Outcome::Point(bytes) => {
                    assert_eq!(Some(bytes), *want);
                    points += 1;
                }
                Outcome::Invalid => {
                    assert_eq!(None, *want);
                    invalid += 1;
                }
                Outcome::Fallback => {
                    assert!(*infinity);
                    assert_eq!(None, *want);
                    fallbacks += 1;
                }
            }
        }
    }
    assert_eq!(fallbacks, 32);
    assert!(points > 900);
    assert!(invalid > 20);
}

#[test]
fn wide_batches_of_every_size_match_per_signature_recovery() {
    let mut rng = Rng(0x13198a2e03707344);
    let mut items = Vec::new();
    for n in 0..200u64 {
        if n % 5 == 4 { items.push(crafted(&mut rng, n % 10)) } else { items.push(signed(&mut rng)) }
    }
    let mut start = 0;
    let mut size = 1;
    while start < items.len() {
        let end = (start + size).min(items.len());
        let batch = &items[start..end];
        let mut out = vec![Some([0xee; 20]); batch.len()];
        recover_batch(batch, &mut out);
        for (item, got) in batch.iter().zip(out.iter()) {
            assert_eq!(*got, crate::recover_address(&item.msg_hash, &item.r, &item.s, item.recid));
        }
        start = end;
        size = size % 19 + 1;
    }
}

fn reduced(limbs: &[u64; 4]) -> [u64; 4] {
    Fe5::from_limbs4(limbs).normalize().to_limbs4()
}

#[test]
fn lane_field_arithmetic_agrees_with_the_scalar_field_on_canonical_and_unreduced_inputs() {
    let mut rng = Rng(0xa4093822299f31d0);
    let edges: [[u64; 4]; 6] = [
        [0, 0, 0, 0],
        [1, 0, 0, 0],
        FIELD_P,
        [FIELD_P[0] - 1, FIELD_P[1], FIELD_P[2], FIELD_P[3]],
        [u64::MAX; 4],
        [FIELD_P[0] + 1, FIELD_P[1], FIELD_P[2], FIELD_P[3]],
    ];
    for round in 0..200 {
        let mut a = [[0u64; 4]; LANES];
        let mut b = [[0u64; 4]; LANES];
        for lane in 0..LANES {
            for k in 0..4 {
                a[lane][k] = rng.next();
                b[lane][k] = rng.next();
            }
            if round < 12 {
                a[lane] = edges[(lane + round) % 6];
                b[lane] = edges[(lane * 5 + round) % 6];
            }
        }
        let fa = ifma::lanes2(&a);
        let fb = ifma::lanes2(&b);
        let product = ifma::unlanes2(&ifma::canon2(&fe_mul_x2(&fa, &fb)));
        let square = ifma::unlanes2(&ifma::canon2(&fe_sqr_x2(&fa)));
        let same = ifma::unlanes2(&ifma::canon2(&fa));
        let inverse = ifma::unlanes2(&ifma::canon2(&ifma::invert2(&fa)));
        let root = ifma::unlanes2(&ifma::canon2(&ifma::sqrt2(&fa)));
        for lane in 0..LANES {
            let x = Fe5::from_limbs4(&a[lane]);
            let y = Fe5::from_limbs4(&b[lane]);
            assert_eq!(product[lane], x.mul(&y).normalize().to_limbs4());
            assert_eq!(square[lane], x.sqr().normalize().to_limbs4());
            assert_eq!(same[lane], reduced(&a[lane]));
            assert_eq!(inverse[lane], x.normalize().inv_var().normalize().to_limbs4());
            match x.sqrt() {
                Some(r) => {
                    let r = r.normalize().to_limbs4();
                    let negated = Fe5::from_limbs4(&r).negate(1).normalize().to_limbs4();
                    assert!(root[lane] == r || root[lane] == negated);
                }
                None => {
                    let back = Fe5::from_limbs4(&root[lane]).sqr().normalize().to_limbs4();
                    assert_ne!(back, reduced(&a[lane]));
                }
            }
        }
    }
}
