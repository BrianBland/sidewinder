use crate::codec::{AccountValue, Locator};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HotAccount {
    pub key: [u8; 32],
    pub value: Option<AccountValue>,
    pub locator: Option<Locator>,
}
