pub const BYTES_PER_BLOB: usize = 131072;
pub const BLOB_ENCODING_VERSION: u8 = 0;
pub const BLOB_ENCODING_ROUNDS: usize = 1024;
pub const BLOB_MAX_DATA_SIZE: usize = (4 * 31 + 3) * BLOB_ENCODING_ROUNDS - 4;
pub const BLOB_VERSION_OFFSET: usize = 1;
pub const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlobError {
    InvalidBlobLength,
    InvalidFieldElement(usize),
    InvalidEncodingVersion(u8),
    InvalidLength(usize),
    NonZeroPadding(usize),
}

fn decode_field_element(blob: &[u8], output: &mut [u8], output_position: usize, input_position: usize) -> Result<u8, BlobError> {
    let high = blob[input_position];
    if high & 0b1100_0000 != 0 {
        return Err(BlobError::InvalidFieldElement(input_position));
    }
    let mut index = 0;
    while index < 31 {
        output[output_position + index] = blob[input_position + 1 + index];
        index += 1;
    }
    Ok(high)
}

fn reassemble(output: &mut [u8], output_position: usize, encoded: &[u8; 4]) -> usize {
    let position = output_position - 1;
    let x = (encoded[0] & 0b0011_1111) | ((encoded[1] & 0b0011_0000) << 2);
    let y = (encoded[1] & 0b0000_1111) | ((encoded[3] & 0b0000_1111) << 4);
    let z = (encoded[2] & 0b0011_1111) | ((encoded[3] & 0b0011_0000) << 2);
    output[position - 32] = z;
    output[position - 64] = y;
    output[position - 96] = x;
    position
}

pub fn decode_blob(blob: &[u8]) -> Result<Vec<u8>, BlobError> {
    if blob.len() != BYTES_PER_BLOB {
        return Err(BlobError::InvalidBlobLength);
    }
    let version = blob[BLOB_VERSION_OFFSET];
    if version != BLOB_ENCODING_VERSION {
        return Err(BlobError::InvalidEncodingVersion(version));
    }
    let length = ((blob[2] as usize) << 16) | ((blob[3] as usize) << 8) | (blob[4] as usize);
    if length > BLOB_MAX_DATA_SIZE {
        return Err(BlobError::InvalidLength(length));
    }
    let mut output: Vec<u8> = Vec::new();
    output.resize(BLOB_MAX_DATA_SIZE, 0u8);
    let mut index = 0;
    while index < 27 {
        output[index] = blob[5 + index];
        index += 1;
    }
    let mut output_position = 28usize;
    let mut input_position = 32usize;
    let mut encoded = [0u8; 4];
    encoded[0] = blob[0];
    let mut element = 1;
    while element < 4 {
        encoded[element] = decode_field_element(blob, output.as_mut_slice(), output_position, input_position)?;
        output_position += 32;
        input_position += 32;
        element += 1;
    }
    output_position = reassemble(output.as_mut_slice(), output_position, &encoded);
    let mut round = 1;
    while round < BLOB_ENCODING_ROUNDS {
        if output_position >= length {
            break;
        }
        element = 0;
        while element < 4 {
            encoded[element] = decode_field_element(blob, output.as_mut_slice(), output_position, input_position)?;
            output_position += 32;
            input_position += 32;
            element += 1;
        }
        output_position = reassemble(output.as_mut_slice(), output_position, &encoded);
        round += 1;
    }
    index = length;
    while index < BLOB_MAX_DATA_SIZE {
        if output[index] != 0 {
            return Err(BlobError::NonZeroPadding(index));
        }
        index += 1;
    }
    index = input_position;
    while index < BYTES_PER_BLOB {
        if blob[index] != 0 {
            return Err(BlobError::NonZeroPadding(index));
        }
        index += 1;
    }
    output.truncate(length);
    Ok(output)
}

pub fn commitment_matches_versioned_hash(commitment: &[u8; 48], versioned_hash: &[u8; 32]) -> bool {
    if versioned_hash[0] != VERSIONED_HASH_VERSION_KZG {
        return false;
    }
    let computed = kzg::kzg_to_versioned_hash(commitment);
    let mut index = 0;
    while index < 32 {
        if computed[index] != versioned_hash[index] {
            return false;
        }
        index += 1;
    }
    true
}
