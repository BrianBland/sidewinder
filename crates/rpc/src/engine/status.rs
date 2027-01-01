use json::Writer;

pub const CAPABILITIES: &[u8] = b"[\"engine_forkchoiceUpdatedV3\",\"engine_getClientVersionV1\",\"engine_getPayloadV3\",\"engine_getPayloadV4\",\"engine_getPayloadV5\",\"engine_newPayloadV3\",\"engine_newPayloadV4\"]";

pub const ETHEREUM_CAPABILITIES: &[u8] = b"[\"engine_forkchoiceUpdatedV3\",\"engine_forkchoiceUpdatedV4\",\"engine_getBlobsV1\",\"engine_getBlobsV2\",\"engine_getBlobsV3\",\"engine_getBlobsV4\",\"engine_getClientVersionV1\",\"engine_getPayloadBodiesByHashV1\",\"engine_getPayloadBodiesByHashV2\",\"engine_getPayloadBodiesByRangeV1\",\"engine_getPayloadBodiesByRangeV2\",\"engine_newPayloadV4\",\"engine_newPayloadV5\"]";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Valid,
    Invalid,
    Syncing,
    Accepted,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PayloadStatus {
    pub status: Status,
    pub latest_valid_hash: Option<[u8; 32]>,
    pub validation_error: Option<String>,
}

pub fn write_status(writer: &mut Writer, told: &PayloadStatus) {
    writer.begin_object();
    writer.key(b"status");
    writer.string(match told.status {
        Status::Valid => b"VALID".as_slice(),
        Status::Invalid => b"INVALID",
        Status::Syncing => b"SYNCING",
        Status::Accepted => b"ACCEPTED",
    });
    writer.key(b"latestValidHash");
    match &told.latest_valid_hash {
        Some(hash) => writer.hex_bytes(hash.as_slice()),
        None => writer.null(),
    }
    writer.key(b"validationError");
    match &told.validation_error {
        Some(message) => writer.string(message.as_bytes()),
        None => writer.null(),
    }
    writer.end_object();
}
