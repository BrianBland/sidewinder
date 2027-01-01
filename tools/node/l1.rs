use chainspec::ChainConfig;
use derive::{Action, BlobSidecar, Build, Follower, L1BlockInput, L1Epoch, L2BlockRef, Step};
use evm::B256;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::l1_net::Net;
use crate::halt::OrStop;
use crate::run::{hex, unix_seconds};
use crate::worker::spawn;

const SECONDS_BLOBS_ARE_KEPT: u64 = 4096 * 32 * 12;
const FINALITY_POLL: Duration = Duration::from_secs(30);
const EMPTY_WAIT: Duration = Duration::from_millis(500);
const ERROR_WAIT: Duration = Duration::from_secs(3);

pub struct Block {
    pub epoch: L1Epoch,
    pub transactions: Vec<Vec<u8>>,
    pub claims: Vec<B256>,
    pub blobs: Vec<Vec<u8>>,
}

pub struct L1 {
    cfg: &'static ChainConfig,
    net: Arc<Net>,
    ceremony: kzg::Committer,
}

pub fn too_old_for_blobs(timestamp: u64) -> bool {
    unix_seconds() > timestamp + SECONDS_BLOBS_ARE_KEPT
}

fn missing_blob(claims: &[B256], commitments: &[[u8; 48]]) -> Option<B256> {
    claims.iter().find(|claim| !commitments.iter().any(|commitment| derive::commitment_matches_versioned_hash(commitment, claim))).copied()
}

impl L1 {
    pub fn new(cfg: &'static ChainConfig, net: Arc<Net>) -> L1 {
        L1 { cfg, net, ceremony: kzg::Committer::new() }
    }

    pub fn input(&self, number: u64) -> Result<Option<L1BlockInput>, String> {
        let Some(Block { epoch, transactions, claims, blobs }) = self.net.block(self.cfg, number)? else { return Ok(None) };
        let commitments: Vec<[u8; 48]> = std::thread::scope(|scope| {
            let parts: Vec<_> = blobs.iter().map(|blob| scope.spawn(|| self.ceremony.commit(blob))).collect();
            parts.into_iter().map(|part| part.join().ok().flatten().unwrap_or([0u8; 48])).collect()
        });
        if let Some(claim) = missing_blob(&claims, &commitments) {
            return Err(format!("the contents given for blob 0x{} of L1 block {} are wrong", hex(&claim), number));
        }
        let views: Vec<BlobSidecar> = commitments.iter().zip(&blobs).map(|(commitment, blob)| BlobSidecar { commitment, blob }).collect();
        let raws: Vec<&[u8]> = transactions.iter().map(Vec::as_slice).collect();
        let Some(inbox) = derive::collect_inbox_data(&raws, &self.cfg.batch_inbox_address, &views) else {
            return Err(format!("a blob of L1 block {} is missing", number));
        };
        Ok(Some(L1BlockInput { epoch, inbox }))
    }
}

pub enum Told {
    Block(Step),
    Rewound(u64),
    Refused,
}

pub enum Verdict {
    Safe(L2BlockRef, u64),
    Reset(L2BlockRef),
    Finalized(L2BlockRef),
    Build(Build),
    CaughtUp(u64),
    Note(String),
    Halted(String),
}

pub struct Watch {
    told: Sender<Told>,
    verdicts: Receiver<(u64, Verdict)>,
}

struct Voice {
    to: Sender<(u64, Verdict)>,
    turns: u64,
}

impl Voice {
    fn say(&self, verdict: Verdict) -> bool {
        self.to.send((self.turns, verdict)).is_ok()
    }
}

impl Watch {
    pub fn tell(&self, message: Told) {
        let _ = self.told.send(message);
    }

    pub fn hear(&self, turns: u64) -> Option<(u64, Verdict)> {
        match self.verdicts.try_recv() {
            Ok(verdict) => Some(verdict),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some((turns, Verdict::Halted("the L1 thread ended".to_string()))),
        }
    }
}

pub fn start(cfg: &'static ChainConfig, net: Arc<Net>, steps: Vec<Step>, safe: u64) -> Watch {
    let (tell, told) = channel::<Told>();
    let (say, verdicts) = channel::<(u64, Verdict)>();
    let voice = Voice { to: say, turns: 0 };
    let work = move || {
        let l1 = L1::new(cfg, net);
        let blocks: Option<Vec<_>> = steps.iter().map(|step| step.observed(cfg)).collect();
        drop(steps);
        match blocks.and_then(|blocks| Follower::new(cfg, blocks, safe)) {
            Some(follower) => follow(&l1, follower, &told, voice, cfg),
            None => {
                voice.say(Verdict::Halted("the L2 blocks to start from do not link".to_string()));
            }
        }
    };
    let _ = spawn("l1", work).or_stop("the L1 follower");
    Watch { told: tell, verdicts }
}

fn hear(follower: &mut Follower, told: Told, cfg: &ChainConfig, turns: &mut u64) -> Result<(), String> {
    match told {
        Told::Block(step) => {
            let number = step.number;
            let block = step.observed(cfg).ok_or_else(|| format!("block {} has no L1 info", number))?;
            if !follower.observe(block) {
                return Err(format!("block {} does not continue what the L1 follower has seen", number));
            }
        }
        Told::Rewound(number) => {
            *turns += 1;
            if !follower.rewind(number) {
                return Err(format!("cannot go back to {}, that is final", number));
            }
        }
        Told::Refused => follower.refuse(),
    }
    Ok(())
}

pub fn follow(l1: &L1, mut follower: Follower, told: &Receiver<Told>, mut voice: Voice, cfg: &ChainConfig) {
    let mut finality_at: Option<Instant> = None;
    let mut asked: Option<Build> = None;
    let mut wait = Duration::ZERO;
    let mut resets = 0;
    let mut caught = 0;
    loop {
        let mut patience = std::mem::take(&mut wait);
        loop {
            match told.recv_timeout(patience) {
                Ok(message) => {
                    if let Err(reason) = hear(&mut follower, message, cfg, &mut voice.turns) {
                        voice.say(Verdict::Halted(reason));
                        return;
                    }
                    asked = None;
                    patience = Duration::ZERO;
                }
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
        if finality_at.is_none_or(|at| at.elapsed() >= FINALITY_POLL) {
            finality_at = Some(Instant::now());
            if let Some(number) = l1.net.finalized() {
                if let Some(block) = follower.finalize(number) {
                    voice.say(Verdict::Finalized(block));
                }
            }
        }
        if follower.resets() != resets {
            resets = follower.resets();
            voice.say(Verdict::Reset(follower.safe()));
            wait = Duration::from_secs(1);
        }
        let sent = match follower.step() {
            Action::Fetch(number) => match l1.input(number) {
                Ok(Some(input)) => {
                    follower.provide(input);
                    true
                }
                Ok(None) => {
                    wait = EMPTY_WAIT;
                    let news = caught != number;
                    caught = number;
                    !news || voice.say(Verdict::CaughtUp(number - 1))
                }
                Err(reason) => {
                    wait = ERROR_WAIT;
                    voice.say(Verdict::Note(reason))
                }
            },
            Action::Check(number) => match l1.net.numbered(number) {
                Ok(hash) => {
                    follower.canonical(number, &hash.unwrap_or([0; 32]));
                    true
                }
                Err(reason) => {
                    wait = ERROR_WAIT;
                    voice.say(Verdict::Note(reason))
                }
            },
            Action::Safe(block, l1_number) => voice.say(Verdict::Safe(block, l1_number)),
            Action::Build(build) => {
                wait = Duration::from_millis(200);
                if asked.as_ref() == Some(&build) {
                    true
                } else {
                    asked = Some(build.clone());
                    voice.say(Verdict::Build(build))
                }
            }
            Action::Older(number) => voice.say(Verdict::Halted(format!("needs L2 blocks older than {}", number))),
            Action::Halted(reason) => {
                voice.say(Verdict::Halted(format!("{:?}", reason)));
                return;
            }
        };
        if !sent {
            return;
        }
    }
}
