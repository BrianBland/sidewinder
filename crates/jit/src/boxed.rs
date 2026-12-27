#[cfg(feature = "rattle")]
pub fn boxed<T: Copy, const N: usize>(blank: T) -> Box<[T; N]> {
    Box::new([blank; N])
}

#[cfg(not(feature = "rattle"))]
pub fn boxed<T: Copy, const N: usize>(blank: T) -> Box<[T; N]> {
    match vec![blank; N].into_boxed_slice().try_into() {
        Ok(made) => made,
        Err(_) => unreachable!(),
    }
}
