use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::halt;
use crate::run::{now_ns, unix_seconds};

const STATUS_EVERY_NS: u64 = 5_000_000_000;

enum Voice {
    Lines,
    Words,
}

static VOICE: OnceLock<Voice> = OnceLock::new();

pub fn speak_in_lines() {
    let _ = VOICE.set(Voice::Lines);
}

fn voice() -> &'static Voice {
    VOICE.get_or_init(|| match std::env::var("SW_LOG_LINES").as_deref() {
        Ok("1") => Voice::Lines,
        Err(_) if cfg!(engine_fixtures) => Voice::Lines,
        Ok(_) | Err(_) => Voice::Words,
    })
}

fn words(line: &str) -> String {
    let now = unix_seconds();
    let (kind, text) = line.split_once('\t').unwrap_or(("", line));
    let mark = if kind == "E" { "error: " } else { "" };
    format!("{:02}:{:02}:{:02}  {}{}", now / 3600 % 24, now / 60 % 60, now % 60, mark, text.replace('\t', " "))
}

pub fn figures(out: &mut impl std::io::Write, line: &str) {
    match voice() {
        Voice::Lines => halt::write_line(out, &format!("{}\n", line)),
        Voice::Words => {}
    }
}

pub fn news(line: &str) {
    match voice() {
        Voice::Lines => halt::write_line(&mut std::io::stdout(), &format!("{}\n", line)),
        Voice::Words => halt::write_line(&mut std::io::stdout(), &format!("{}\n", words(line))),
    }
}

pub fn alarm(line: &str) {
    match voice() {
        Voice::Lines => halt::write_to_all(&format!("{}\n", line)),
        Voice::Words => halt::write_to_error(&format!("{}\n", words(line))),
    }
}

pub fn status(text: impl FnOnce() -> String) {
    static SHOWN_AT: AtomicU64 = AtomicU64::new(0);
    match voice() {
        Voice::Lines => {}
        Voice::Words => {
            let now = now_ns();
            if now >= SHOWN_AT.load(Ordering::Relaxed) + STATUS_EVERY_NS {
                SHOWN_AT.store(now, Ordering::Relaxed);
                news(&format!("I\t{}", text()));
            }
        }
    }
}

pub fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{grouped, words};

    #[test]
    fn numbers_are_grouped_by_thousands() {
        assert_eq!([0, 999, 1000, 74_123_456].map(grouped), ["0", "999", "1,000", "74,123,456"]);
    }

    #[test]
    fn a_line_reads_as_words_after_the_time() {
        assert_eq!(&words("I\trpc\tlistening\t127.0.0.1:8545")[8..], "  rpc listening 127.0.0.1:8545");
        assert_eq!(&words("E\tstopped\tthe disk is full")[8..], "  error: stopped the disk is full");
    }
}
