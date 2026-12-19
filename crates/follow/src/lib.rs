pub mod backing;
pub mod commit;
pub mod gossip;
pub mod parallel;
pub mod probe;

#[cfg(test)]
mod tests;

pub use backing::CoilBacking;
pub use commit::changes_from_diff;
pub use commit::commit_block;
pub use commit::CommitError;
pub use gossip::block_from_envelope;
pub use gossip::GossipBlock;
pub use parallel::execute_parallel;
pub use parallel::CoilSource;
pub use parallel::MISS_SLOT_ZERO;
pub use probe::ProbeBacking;
