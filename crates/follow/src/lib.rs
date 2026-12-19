pub mod backing;
pub mod commit;

#[cfg(test)]
mod tests;

pub use backing::CoilBacking;
pub use commit::changes_from_diff;
pub use commit::commit_block;
pub use commit::CommitError;
