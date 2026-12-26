#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: &'static str,
}

pub fn refuse<T>(reason: &'static str) -> Result<T, Refusal> {
    Err(Refusal { reason: reason })
}

pub fn ensure(holds: bool, reason: &'static str) -> Result<(), Refusal> {
    if holds { Ok(()) } else { Err(Refusal { reason: reason }) }
}

pub fn add(left: u64, right: u64) -> Result<u64, Refusal> {
    match left.checked_add(right) {
        Some(sum) => Ok(sum),
        None => Err(Refusal { reason: "a sum overflows" }),
    }
}

pub fn sub(left: u64, right: u64) -> Result<u64, Refusal> {
    match left.checked_sub(right) {
        Some(rest) => Ok(rest),
        None => Err(Refusal { reason: "a difference underflows" }),
    }
}

pub fn mul(left: u64, right: u64) -> Result<u64, Refusal> {
    match left.checked_mul(right) {
        Some(product) => Ok(product),
        None => Err(Refusal { reason: "a product overflows" }),
    }
}

pub fn div(left: u64, right: u64) -> Result<u64, Refusal> {
    if right == 0 { Err(Refusal { reason: "a division by zero" }) } else { Ok(left / right) }
}

pub fn rem(left: u64, right: u64) -> Result<u64, Refusal> {
    if right == 0 { Err(Refusal { reason: "a division by zero" }) } else { Ok(left % right) }
}
