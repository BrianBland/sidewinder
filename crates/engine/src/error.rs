#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    ExpectedObject,
    ExpectedArray,
    ExpectedString,
    ExpectedBool,
    MissingField,
    WrongParamCount,
    BadData,
    BadDataLength,
    BadQuantity,
    BadNumber,
    UnknownStatus,
    UnsupportedVersion,
    WithdrawalsNotEmpty,
    VersionedHashesNotEmpty,
    ExecutionRequestsNotEmpty,
    BlobsBundleNotEmpty,
    ExecutionRequests,
    Payload(payload::Error),
}

impl From<payload::Error> for Error {
    fn from(error: payload::Error) -> Error {
        Error::Payload(error)
    }
}
