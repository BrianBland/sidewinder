macro_rules! say {
    ($($part:tt)*) => {
        println!("B\t{}", format_args!($($part)*))
    };
}
