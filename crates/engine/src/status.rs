use crate::error::Error;
use crate::field;
use json::Kind;
use json::Value;
use json::Writer;

pub const UNKNOWN_PAYLOAD: i32 = -38001;
pub const INVALID_FORKCHOICE_STATE: i32 = -38002;
pub const INVALID_PAYLOAD_ATTRIBUTES: i32 = -38003;
pub const TOO_LARGE_REQUEST: i32 = -38004;
pub const UNSUPPORTED_FORK: i32 = -38005;
pub const TOO_DEEP_REORG: i32 = -38006;

pub fn message_for(code: i32) -> &'static [u8] {
    if code == UNKNOWN_PAYLOAD {
        return b"Unknown payload";
    }
    if code == INVALID_FORKCHOICE_STATE {
        return b"Invalid forkchoice state";
    }
    if code == INVALID_PAYLOAD_ATTRIBUTES {
        return b"Invalid payload attributes";
    }
    if code == TOO_LARGE_REQUEST {
        return b"Too large request";
    }
    if code == UNSUPPORTED_FORK {
        return b"Unsupported fork";
    }
    if code == TOO_DEEP_REORG {
        return b"Too deep reorg";
    }
    b"Server error"
}

pub const CAPABILITIES: [&[u8]; 7] = [
    b"engine_forkchoiceUpdatedV3",
    b"engine_getClientVersionV1",
    b"engine_getPayloadV3",
    b"engine_getPayloadV4",
    b"engine_getPayloadV5",
    b"engine_newPayloadV3",
    b"engine_newPayloadV4",
];

pub const ETHEREUM_CAPABILITIES: [&[u8]; 16] = [
    b"engine_forkchoiceUpdatedV3",
    b"engine_forkchoiceUpdatedV4",
    b"engine_getBlobsV1",
    b"engine_getBlobsV2",
    b"engine_getBlobsV3",
    b"engine_getBlobsV4",
    b"engine_getClientVersionV1",
    b"engine_getPayloadBodiesByHashV1",
    b"engine_getPayloadBodiesByHashV2",
    b"engine_getPayloadBodiesByRangeV1",
    b"engine_getPayloadBodiesByRangeV2",
    b"engine_getPayloadV4",
    b"engine_getPayloadV5",
    b"engine_getPayloadV6",
    b"engine_newPayloadV4",
    b"engine_newPayloadV5",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Valid,
    Invalid,
    Syncing,
    Accepted,
}

impl Status {
    pub fn name(self) -> &'static [u8] {
        match self {
            Status::Valid => b"VALID",
            Status::Invalid => b"INVALID",
            Status::Syncing => b"SYNCING",
            Status::Accepted => b"ACCEPTED",
        }
    }

    pub fn from_value(value: Value) -> Option<Status> {
        if value.str_equals(b"VALID") {
            return Some(Status::Valid);
        }
        if value.str_equals(b"INVALID") {
            return Some(Status::Invalid);
        }
        if value.str_equals(b"SYNCING") {
            return Some(Status::Syncing);
        }
        if value.str_equals(b"ACCEPTED") {
            return Some(Status::Accepted);
        }
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PayloadStatus<'a> {
    pub status: Status,
    pub latest_valid_hash: Option<[u8; 32]>,
    pub validation_error: Option<&'a [u8]>,
}

#[derive(Clone, Copy)]
pub struct DecodedPayloadStatus<'a> {
    pub status: Status,
    pub latest_valid_hash: Option<[u8; 32]>,
    pub validation_error: Option<Value<'a>>,
}

pub fn write_payload_status(writer: &mut Writer, status: &PayloadStatus) {
    writer.begin_object();
    writer.key(b"status");
    writer.string(status.status.name());
    writer.key(b"latestValidHash");
    match status.latest_valid_hash {
        Some(hash) => writer.hex_bytes(hash.as_slice()),
        None => writer.null(),
    }
    writer.key(b"validationError");
    match status.validation_error {
        Some(message) => writer.string(message),
        None => writer.null(),
    }
    writer.end_object();
}

pub fn decode_payload_status<'a>(value: Value<'a>) -> Result<DecodedPayloadStatus<'a>, Error> {
    field::object(value)?;
    let status = match Status::from_value(field::member(value, b"status")?) {
        Some(status) => status,
        None => return Err(Error::UnknownStatus),
    };
    let latest_valid_hash = match field::optional(value, b"latestValidHash") {
        Some(hash) => Some(field::fixed::<32>(hash)?),
        None => None,
    };
    let validation_error = match field::optional(value, b"validationError") {
        Some(message) => {
            if message.kind() != Kind::String {
                return Err(Error::ExpectedString);
            }
            Some(message)
        }
        None => None,
    };
    Ok(DecodedPayloadStatus { status, latest_valid_hash, validation_error })
}

pub fn write_forkchoice_updated_result(writer: &mut Writer, status: &PayloadStatus, payload_id: Option<[u8; 8]>) {
    writer.begin_object();
    writer.key(b"payloadStatus");
    write_payload_status(writer, status);
    writer.key(b"payloadId");
    match payload_id {
        Some(id) => writer.hex_bytes(id.as_slice()),
        None => writer.null(),
    }
    writer.end_object();
}

pub fn decode_forkchoice_updated_result<'a>(value: Value<'a>) -> Result<(DecodedPayloadStatus<'a>, Option<[u8; 8]>), Error> {
    field::object(value)?;
    let status = decode_payload_status(field::member(value, b"payloadStatus")?)?;
    let payload_id = match field::optional(value, b"payloadId") {
        Some(id) => Some(field::fixed::<8>(id)?),
        None => None,
    };
    Ok((status, payload_id))
}

pub fn decode_exchange_capabilities(params: Value) -> Result<usize, Error> {
    let params = field::params(params, 1, 1)?;
    let list = field::element(params, 0)?;
    if list.kind() != Kind::Array {
        return Err(Error::ExpectedArray);
    }
    let mut cursor = list.iter_array();
    loop {
        match cursor.next() {
            Some(item) => {
                if item.kind() != Kind::String {
                    return Err(Error::ExpectedString);
                }
            }
            None => break,
        }
    }
    Ok(list.len())
}

fn write_names(writer: &mut Writer, names: &[&[u8]]) {
    writer.begin_array();
    let mut index: usize = 0;
    while index < names.len() {
        writer.string(names[index]);
        index += 1;
    }
    writer.end_array();
}

pub fn write_capabilities(writer: &mut Writer) {
    write_names(writer, CAPABILITIES.as_slice());
}

pub fn write_ethereum_capabilities(writer: &mut Writer) {
    write_names(writer, ETHEREUM_CAPABILITIES.as_slice());
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClientVersion<'a> {
    pub code: &'a [u8],
    pub name: &'a [u8],
    pub version: &'a [u8],
    pub commit: [u8; 4],
}

pub fn decode_client_version<'a>(params: Value<'a>) -> Result<ClientVersion<'a>, Error> {
    let params = field::params(params, 1, 1)?;
    let value = field::element(params, 0)?;
    field::object(value)?;
    Ok(ClientVersion {
        code: field::text(field::member(value, b"code")?)?,
        name: field::text(field::member(value, b"name")?)?,
        version: field::text(field::member(value, b"version")?)?,
        commit: field::fixed::<4>(field::member(value, b"commit")?)?,
    })
}

pub fn write_client_versions(writer: &mut Writer, version: &ClientVersion) {
    writer.begin_array();
    writer.begin_object();
    writer.key(b"code");
    writer.string(version.code);
    writer.key(b"name");
    writer.string(version.name);
    writer.key(b"version");
    writer.string(version.version);
    writer.key(b"commit");
    writer.hex_bytes(version.commit.as_slice());
    writer.end_object();
    writer.end_array();
}
