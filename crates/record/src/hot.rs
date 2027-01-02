use crate::codec::{AccountValue, Home};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HotAccount {
    pub key: [u8; 32],
    pub value: Option<AccountValue>,
    pub home: Option<Home>,
}
