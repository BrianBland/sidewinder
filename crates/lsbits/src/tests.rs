use crate::reverse;
use crate::BitReader;
use crate::Truncated;

#[test]
fn fields_come_out_low_bits_first_across_refills_and_the_end_is_reported() {
    let input: Vec<u8> = (0..23u32).map(|index| (index * 37 + 11) as u8).collect();
    let bit = |at: usize| u32::from(input[at / 8] >> (at % 8) & 1);
    let mut reader = BitReader::new(&input, 0);
    let mut at = 0usize;
    for width in [1u32, 7, 13, 24, 3, 32, 32, 32, 16, 24] {
        let expected = (0..width).fold(0u32, |value, index| value | bit(at + index as usize) << index);
        assert!(reader.take(width) == Ok(expected));
        at += width as usize;
    }
    assert!(at == 184);
    assert!(reader.take(1) == Err(Truncated));
    assert!(reverse(0b0000_1101, 5) == 0b10110);
}
