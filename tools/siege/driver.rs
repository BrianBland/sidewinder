mod chain;
mod faults;
mod peers;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|name| name.as_str()) {
        Some("genesis") => chain::genesis(&args[1..]),
        Some("make") => chain::make(&args[1..]),
        Some("fault") => faults::run(&args[1..]),
        Some("serve") => peers::serve(&args[1..]),
        _ => panic!("siege genesis|make|serve|fault"),
    }
}
