import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clauses

GIVEN = r'''#![dialect(Rust)]
use std::marker::Model;
ghost { from native.List use get_elem? as item_at };

pub struct Even {
    n: u8,
    ghost even: { n % 2 ≡ 0 },
}

impl Model for Even {
    ghost Value = { ℕ };
    ghost Even = { λ n. n };
}

/* ensures { this is a comment } */
#[inline(always)]
#[total]
pub fn small<'a>(items: &'a [u8], limit: u8) -> Vec<u8>
    requires few { length items.now < 2 ^ 8 }
    ensures { result ≡ (λ x. { x }) (specs.below limit items.now) -- a brace } in a comment
    }
    spec {
        λ run. partial (λ call items limit. panics_only_if (bounds-panic call ⊎ (limit ≡ 0))) requires run ensures
    }
{
    struct Seen { spec: u8 }
    let spec = Seen { spec: limit };
    if limit != spec.spec {
        return Vec::new();
    }
    let mut kept = Vec::new();
    let (left, quote) = ('{', "ensures { \" }");
    prove! { true ≡ true };
    for &x in items {
        if x < limit && left != '\'' && !quote.is_empty() { kept.push(x); }
    }
    kept
}

#[never_panics]
pub fn half(even: &Even) -> u8 { even.n / 2 }

pub fn two() -> Even { Even { n: 2 } }

fn hidden(n: u8) -> u8 panics_only_if { n ≡ 255 } ensures { result ≡ n + 1 } { n + 1 }
'''


def put(path, text):
    with open(path, "w", encoding="utf-8") as out:
        out.write(text)


class Clauses(unittest.TestCase):
    def test_what_is_left_compiles_and_runs_as_before(self):
        plain = clauses.strip(GIVEN)
        with tempfile.TemporaryDirectory() as folder:
            source, binary = os.path.join(folder, "main.rs"), os.path.join(folder, "main")
            main = 'fn main() { assert_eq!(small(&[1, 9, 3], 5), vec![1, 3]); assert_eq!(half(&two()) + hidden(1), 3); println!("ran"); }'
            put(source, plain + main)
            subprocess.run(["rustc", "--edition", "2024", "-o", binary, source], check=True)
            self.assertEqual(subprocess.run([binary], capture_output=True, text=True).stdout, "ran\n")

    def test_every_token_that_stays_keeps_its_place(self):
        plain = clauses.strip(GIVEN)
        self.assertEqual(len(plain), len(GIVEN))
        for before, after in zip(GIVEN, plain):
            self.assertTrue(after == before or (after == " " and before != "\n"))
        self.assertIn('"ensures { \\" }"', plain)
        self.assertIn("/* ensures { this is a comment } */", plain)
        self.assertIn("#[inline(always)]", plain)

    def test_a_file_without_contracts_is_left_alone(self):
        for crate in ("rlp", "u256", "hex"):
            folder = os.path.join(clauses.CRATES, crate, "src")
            for name in os.listdir(folder):
                if name.endswith(".rs"):
                    source = clauses.read(os.path.join(folder, name))
                    self.assertEqual(clauses.strip(source), source)

    def test_what_the_tool_does_not_know_is_refused(self):
        for source in ("fn f() ensures* { raw } {}", "fn f() ensures { { } {}", "struct S { ghost odd }"):
            with self.assertRaises(clauses.Refused):
                clauses.strip(source)

    def test_a_tree_with_contracts_is_copied_and_kept_up_to_date(self):
        with tempfile.TemporaryDirectory() as folder:
            source = os.path.join(folder, "crates", "a", "src")
            os.makedirs(os.path.join(source, "deep"))
            for name, text in (("lib.rs", "mod deep; mod old;"), ("old.rs", ""), ("deep/mod.rs", "mod inner;"), ("deep/inner.rt", "#[total] fn f() {}")):
                put(os.path.join(source, name), text)
            crates, work = os.path.join(folder, "crates"), os.path.join(folder, "work")
            lib = clauses.root("a", work, crates)
            self.assertNotEqual(os.path.realpath(os.path.dirname(lib)), os.path.realpath(source))
            inner = os.path.join(os.path.dirname(lib), "deep", "inner.rs")
            self.assertEqual(clauses.read(inner).strip(), "fn f() {}")
            before = os.stat(inner).st_mtime_ns
            clauses.root("a", work, crates)
            self.assertEqual(os.stat(inner).st_mtime_ns, before)
            os.unlink(os.path.join(source, "old.rs"))
            put(os.path.join(source, "deep", "inner.rt"), "#[total] fn g() {}")
            clauses.root("a", work, crates)
            self.assertFalse(os.path.lexists(os.path.join(os.path.dirname(lib), "old.rs")))
            self.assertEqual(clauses.read(inner).strip(), "fn g() {}")
            os.rename(os.path.join(source, "deep", "inner.rt"), os.path.join(source, "deep", "inner.rs"))
            self.assertEqual(clauses.root("a", work, crates), os.path.join(source, "lib.rs"))

    def test_functions_are_counted_with_their_contracts(self):
        counted = [(name, public, stated) for name, public, stated, _ in clauses.functions(GIVEN)]
        self.assertEqual(counted, [("small", True, True), ("half", True, False), ("two", True, False), ("hidden", False, True)])

    def test_wide_panics_catches_top_and_true_and_ignores_named(self):
        sample = (
            "fn a() panics_only_if { ⊤ } {}\n"
            "fn b() panics_only_if { True } {}\n"
            "fn c() panics_only_if { (⊤) } {}\n"
            "fn d() panics_only_if { specs.Unmarked } {}\n"
            "fn e() panics_only_if { bounds-panic ⊎ specs.Unmarked } {}\n"
        )
        self.assertEqual(clauses.wide_panics(sample), [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
