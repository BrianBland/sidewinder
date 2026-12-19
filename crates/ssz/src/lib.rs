mod decode;
mod encode;
mod merkle;

pub use decode::fixed;
pub use decode::fixed_item_count;
pub use decode::offset;
pub use decode::slice;
pub use decode::uint256_be;
pub use decode::uint64;
pub use decode::variable_parts;
pub use decode::Error;
pub use decode::Span;
pub use decode::VariableList;
pub use decode::OFFSET_BYTES;
pub use encode::put_offset;
pub use encode::put_uint256_be;
pub use encode::put_uint64;
pub use encode::put_variable_list;
pub use merkle::chunk_count;
pub use merkle::merkleize;
pub use merkle::mix_in_length;
pub use merkle::pack_bytes;
pub use merkle::root_of_byte_list;
pub use merkle::root_of_byte_vector;
pub use merkle::root_of_list;
pub use merkle::root_of_uint256_be;
pub use merkle::root_of_uint64;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
