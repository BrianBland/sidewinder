mod decode;
mod encode;

pub use decode::decode_exact;
pub use decode::decode_header;
pub use decode::decode_prefix;
pub use decode::Error;
pub use decode::Header;
pub use decode::ListCursor;
pub use decode::Rlp;
pub use encode::begin_list;
pub use encode::encode_be_trimmed;
pub use encode::encode_bool;
pub use encode::encode_bytes;
pub use encode::encode_list_header;
pub use encode::encode_u64;
pub use encode::encoded_len_be_trimmed;
pub use encode::encoded_len_bytes;
pub use encode::encoded_len_list;
pub use encode::encoded_len_list_header;
pub use encode::encoded_len_string_of_len;
pub use encode::encoded_len_u64;
pub use encode::end_list;
pub use encode::Encoder;
pub use encode::ListMarker;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
