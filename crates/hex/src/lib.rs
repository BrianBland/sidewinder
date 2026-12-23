mod codec;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use codec::{
    Error,
    QUANTITY_U64_MAX_LENGTH,
    decode,
    decode_into,
    decode_into_array,
    decode_quantity_u64,
    decode_to_slice,
    encode_into,
    encode_prefixed,
    encode_quantity_u64,
    encode_quantity_u64_to_array,
    encode_to_slice,
    has_prefix,
    strip_prefix,
};
