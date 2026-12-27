pub trait Whole {}

impl<T> Whole for T {}

pub trait Work<J, R>: Fn(J) -> R + Sync {}

impl<J, R, W: Fn(J) -> R + Sync> Work<J, R> for W {}
