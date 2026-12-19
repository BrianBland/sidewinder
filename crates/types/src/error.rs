#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Empty,
    UnknownTransactionType,
    BaseTransactionUnsupported,
    BlobTransactionNotAllowed,
    MalformedRlp,
    ExpectedList,
    ExpectedString,
    MissingField,
    UnexpectedField,
    TrailingBytes,
    NonCanonicalInteger,
    IntegerTooLarge,
    WrongLength,
    InvalidBool,
    InvalidSignatureV,
    MissingDestination,
}
