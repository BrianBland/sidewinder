mod follower;
mod observed;
mod trail;

#[cfg(test)]
mod tests;

pub use crate::follower::Action;
pub use crate::follower::Build;
pub use crate::follower::Follower;
pub use crate::follower::Halt;
pub use crate::follower::LEAD;
pub use crate::observed::difference;
pub use crate::observed::Field;
pub use crate::observed::Observed;
pub use crate::trail::Step;
pub use crate::trail::Trail;
