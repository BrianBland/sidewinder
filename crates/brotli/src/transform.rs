use crate::dictionary::DICTIONARY_LONG_WORDS;
use crate::dictionary::DICTIONARY_SHORT_WORDS;
use crate::tables::DICTIONARY_LONG_WORDS_START;
use crate::tables::DICTIONARY_LONG_WORD_LENGTH;
use crate::tables::DICTIONARY_OFFSETS;
use crate::tables::PREFIX_SUFFIX;
use crate::tables::PREFIX_SUFFIX_OFFSETS;
use crate::tables::TRANSFORMS;
use crate::tables::TRANSFORM_OMIT_FIRST_1;
use crate::tables::TRANSFORM_OMIT_FIRST_9;
use crate::tables::TRANSFORM_OMIT_LAST_9;
use crate::tables::TRANSFORM_UPPERCASE_ALL;
use crate::tables::TRANSFORM_UPPERCASE_FIRST;

pub const MAX_TRANSFORMED_LENGTH: usize = 64;

fn append_affix(affix: usize, out: &mut [u8; MAX_TRANSFORMED_LENGTH], start: usize) -> usize {
    let offset = PREFIX_SUFFIX_OFFSETS[affix] as usize;
    let length = PREFIX_SUFFIX[offset] as usize;
    let mut index = 0;
    while index < length {
        out[start + index] = PREFIX_SUFFIX[offset + 1 + index];
        index += 1;
    }
    start + length
}

fn uppercase(out: &mut [u8; MAX_TRANSFORMED_LENGTH], at: usize, end: usize) -> usize {
    let first = out[at];
    if first < 0xC0 {
        if first >= 97 && first <= 122 {
            out[at] = first ^ 32;
        }
        return 1;
    }
    if first < 0xE0 {
        if at + 1 < end {
            out[at + 1] ^= 32;
        }
        return 2;
    }
    if at + 2 < end {
        out[at + 2] ^= 5;
    }
    3
}

pub fn transformed_word(
    length: usize,
    index: usize,
    transform: usize,
    out: &mut [u8; MAX_TRANSFORMED_LENGTH],
) -> usize {
    let prefix = TRANSFORMS[transform * 3] as usize;
    let kind = TRANSFORMS[transform * 3 + 1];
    let suffix = TRANSFORMS[transform * 3 + 2] as usize;
    let mut source = (DICTIONARY_OFFSETS[length] as usize) + index * length;
    let mut kept = length;
    if kind <= TRANSFORM_OMIT_LAST_9 {
        let omitted = kind as usize;
        kept = if omitted < kept { kept - omitted } else { 0 };
    } else if kind >= TRANSFORM_OMIT_FIRST_1 && kind <= TRANSFORM_OMIT_FIRST_9 {
        let omitted = ((kind - TRANSFORM_OMIT_FIRST_1) as usize) + 1;
        if omitted < kept {
            source += omitted;
            kept -= omitted;
        } else {
            kept = 0;
        }
    }
    let word_start = append_affix(prefix, out, 0);
    let word_end = word_start + kept;
    let mut at = word_start;
    if length < DICTIONARY_LONG_WORD_LENGTH {
        while at < word_end {
            out[at] = DICTIONARY_SHORT_WORDS[source + (at - word_start)];
            at += 1;
        }
    } else {
        source -= DICTIONARY_LONG_WORDS_START;
        while at < word_end {
            out[at] = DICTIONARY_LONG_WORDS[source + (at - word_start)];
            at += 1;
        }
    }
    if kind == TRANSFORM_UPPERCASE_FIRST {
        if kept > 0 {
            uppercase(out, word_start, word_end);
        }
    } else if kind == TRANSFORM_UPPERCASE_ALL {
        at = word_start;
        while at < word_end {
            at += uppercase(out, at, word_end);
        }
    }
    append_affix(suffix, out, word_end)
}
