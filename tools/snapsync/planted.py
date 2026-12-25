import argparse
import os
import shutil
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.environ.get("SW_REPO_ROOT", os.path.dirname(os.path.dirname(here)))

BUGS = [
    ("range.rs", "    if at % 2 == 0 { byte >> 4 } else { byte & 0x0f }", "    if at % 2 == 1 { byte >> 4 } else { byte & 0x0f }"),
    ("range.rs", "(differ.leading_zeros() / 4) as usize", "(differ.leading_zeros() / 8) as usize"),
    ("range.rs", "            return left[index] < right[index];", "            return left[index] > right[index];"),
    ("range.rs", "    if common >= depth {\n        return 0;", "    if common > depth {\n        return 0;"),
    ("range.rs", "    if nibble(key, common) < nibble(target, common) { -1 } else { 1 }", "    if nibble(key, common) < nibble(target, common) { 1 } else { -1 }"),
    ("range.rs", "target, depth) <= 0 { low = middle + 1 }", "target, depth) < 0 { low = middle + 1 }"),
    ("range.rs", "            if first != self.covered {", "            if false && first != self.covered {"),
    ("range.rs", "            self.covered = end;", "            self.covered = first;"),
    ("range.rs", "                if depth + rest.len() != 64 {", "                if false && depth + rest.len() != 64 {"),
    ("range.rs", "order_of_path(rest, &self.origin, depth) < 0;", "order_of_path(rest, &self.origin, depth) <= 0;"),
    ("range.rs", "order_of_path(rest, &self.last, depth) > 0;", "order_of_path(rest, &self.last, depth) >= 0;"),
    ("range.rs", "                if left_order < 0 || right_order > 0 {", "                if left_order < 0 || right_order < 0 {"),
    ("range.rs", "                if value.len() != 0 || depth >= 64 {", "                if false && value.len() != 0 {"),
    ("range.rs", "let slot = if left && position < left_nibble {", "let slot = if left && position <= left_nibble {"),
    ("range.rs", "} else if right && position > right_nibble {", "} else if right && position >= right_nibble {"),
    ("range.rs", "                        if !reference.is_empty() {\n                            self.more = true;", "                        if reference.is_empty() {\n                            self.more = true;"),
    ("range.rs", "        if self.covered != count {\n            return Err(Error::Stray);", "        if false && self.covered != count {\n            return Err(Error::Stray);"),
    ("range.rs", "                if &hash == root {\n                    let (head, tail)", "                if true {\n                    let (head, tail)"),
    ("range.rs", "        if proof.len() > MAX_PROOF_NODES {", "        if false && proof.len() > MAX_PROOF_NODES {"),
    ("range.rs", "if task.depth as usize <= cut { cut } else { NO_CELLS };", "if (task.depth as usize) < cut { cut } else { NO_CELLS };"),
    ("range.rs", "self.fork[index - 1] + 1 > hang {\n                    hang = self.fork[index - 1] + 1;", "self.fork[index - 1] + 1 > hang {\n                    hang = self.fork[index - 1];"),
    ("range.rs", "(byte & 0x0f) | (value << 4)", "(byte & 0x0f) | value"),
    ("range.rs", "            return if path[index] < theirs { -1 } else { 1 };", "            return if path[index] < theirs { 1 } else { -1 };"),
    ("range.rs", "        let theirs = nibble(key, depth + index);", "        let theirs = nibble(key, index);"),
    ("range.rs", "        if before(&leaves.keys[0], origin) {", "        if false && before(&leaves.keys[0], origin) {"),
    ("range.rs", "            if leaves.value(index).len() == 0 {", "            if false && leaves.value(index).len() == 0 {"),
    ("range.rs", "&& !before(&leaves.keys[index], &leaves.keys[index + 1]) {", "&& before(&leaves.keys[index + 1], &leaves.keys[index]) {"),
    ("range.rs", "            return if root == &EMPTY_ROOT { Ok(()) } else { Err(Error::Root) };", "            return Ok(());"),
    ("range.rs", "                if &hash == root {\n                    return Ok(());", "                if true {\n                    return Ok(());"),
    ("work.rs", "        if at == hashes.len() {\n            return Err(Verdict::Lie(Error::Root));", "        if at == hashes.len() {\n            at = 0;"),
    ("work.rs", "        if decoded.hash != wanted || ", "        if "),
    ("work.rs", "        if keccak256(raw) != wanted[lists.len()] {", "        if false && keccak256(raw) != wanted[lists.len()] {"),
    ("stream.rs", "        if out[index] != 0xff {\n            out[index] += 1;\n            return Some(out);", "        if out[index] != 0xff {\n            out[index] += 2;\n            return Some(out);"),
    ("stream.rs", "    let mut finished = kept < leaves.len() || !more || leaves.len() == 0;", "    let mut finished = kept < leaves.len() || leaves.len() == 0;"),
    ("sync.rs", "        engine.least_head = resume.reached;", "        engine.least_head = 0;"),
    ("sync.rs", "                self.codes.insert(hash, CODE_ORDERED);", "                self.codes.insert(hash, CODE_STORED);"),
    ("import/arena.rs", "        self.slots.fetch_max(run.slot + run.count, Ordering::SeqCst);", "        "),
    ("import/arena.rs", "                self.live.store(run.first + step, (run.slot + step) as u32);\n            }\n            step += 1;\n        }\n        self.slots", "                self.live.store(run.first + step, (run.slot) as u32);\n            }\n            step += 1;\n        }\n        self.slots"),
    ("import/sync.rs", "        let _alone = held(&self.settling)?;\n", ""),
    ("import/sync.rs", "        if runs.len() == 0 {\n            return Ok(());", "        if runs.len() < 3 {\n            return Ok(());"),
    ("import/sync.rs", "    page::seal(buffer);\n    pages.write(id, buffer)?;\n    Ok(true)", "    page::seal(buffer);\n    Ok(true)"),
    ("import/sync.rs", "            push_u32(&mut body, runs[index].slot as u32);", "            push_u32(&mut body, runs[index].slot as u32 + 1);"),
    ("import/arena.rs", "                    if last.first + last.count == first && last.slot + last.count == slot {", "                    if last.first + last.count == first {"),
    ("import/sync.rs", "            if kind == REC_RUNS {\n                read_runs(&mut reader, &mut runs).ok_or(Error::Manifest)?;", "            if kind == REC_RUNS {\n                runs.clear();\n                read_runs(&mut reader, &mut runs).ok_or(Error::Manifest)?;"),
    ("import/sync.rs", "                state.larges[large].closed = true;\n            }\n            large += 1;", "            }\n            large += 1;"),
    ("import/finish.rs", "        let total = (CODE_HEADER + code.len() + 7) & !7;", "        let total = (CODE_HEADER + code.len() + 3) & !3;"),
    ("import/finish.rs", "            Ok(()) => Ok(CodeLog { fd, len: durable_len, scratch: Vec::new() }),", "            Ok(()) => Ok(CodeLog { fd, len: 0, scratch: Vec::new() }),"),
    ("import/sync.rs", "            if high > state.reached {", "            if false && high > state.reached {"),
    ("import/sync.rs", "            if pivot > state.reached {", "            if false && pivot > state.reached {"),
    ("import/sync.rs", "        if expected != root {\n            return Err(Error::Root(root));\n        }\n        Ok(root)", "        Ok(root)"),
    ("import/sync.rs", "        from_coil(Store::index_code(self.prefix.as_slice()))?;\n", ""),
]


def needs(rustc, crate):
    out = []
    listed = False
    for line in open(os.path.join(rustc, crate, "Cargo.toml")).read().splitlines():
        if line.startswith("["):
            listed = line == "[dependencies]"
        elif listed and " = " in line:
            out.append(line.split(" = ")[0])
    return out


def write_workspace(work, rustc, crate):
    os.makedirs(work, exist_ok=True)
    lines = ["[package]", f'name = "{crate}"', 'version = "0.0.0"', 'edition = "2024"', "", "[lib]", f'path = "{os.path.join(work, "src", "lib.rs")}"', "", "[dependencies]"]
    for dep in needs(rustc, crate):
        lines.append(f'{dep} = {{ path = "{os.path.join(rustc, dep)}" }}')
    lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"', "", "[workspace]", "", "[profile.release]", "debug = 0", ""]
    open(os.path.join(work, "Cargo.toml"), "w").write("\n".join(lines))


def tests(work, log):
    env = dict(os.environ)
    env["RUSTFLAGS"] = "-C target-cpu=native -A warnings"
    built = subprocess.run(["cargo", "test", "-q", "--release", "--lib", "--no-run"], cwd=work, env=env, stdout=log, stderr=log)
    if built.returncode != 0:
        return "unbuilt"
    try:
        ran = subprocess.run(["cargo", "test", "-q", "--release", "--lib"], cwd=work, env=env, stdout=log, stderr=log, timeout=600)
    except subprocess.TimeoutExpired:
        return "caught"
    return "passed" if ran.returncode == 0 else "caught"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rustc", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--only", type=int, default=-1)
    args = parser.parse_args()
    rustc = os.path.abspath(args.rustc)
    log_path = os.path.join(os.path.abspath(args.work), "planted.log")
    os.makedirs(os.path.abspath(args.work), exist_ok=True)
    log = open(log_path, "w")
    counts = {"caught": 0, "passed": 0, "unbuilt": 0}
    ready = set()
    for number, (place, old, new) in enumerate(BUGS):
        if args.only >= 0 and number != args.only:
            continue
        crate, name = place.split("/") if "/" in place else ("snap", place)
        source = os.path.join(root, "crates", crate, "src")
        work = os.path.join(os.path.abspath(args.work), crate)
        copy = os.path.join(work, "src")
        if crate not in ready:
            write_workspace(work, rustc, crate)
            shutil.rmtree(copy, ignore_errors=True)
            shutil.copytree(source, copy)
            if tests(work, log) != "passed":
                sys.exit(f"planted: the tests of {crate} do not pass before any bug is planted")
            ready.add(crate)
        path = os.path.join(copy, name)
        text = open(os.path.join(source, name)).read()
        if text.count(old) != 1:
            sys.exit(f"planted: bug {number} does not name one place in {place}")
        open(path, "w").write(text.replace(old, new))
        log.write(f"\n== bug {number} in {place}\n")
        log.flush()
        result = tests(work, log)
        open(path, "w").write(text)
        counts[result] += 1
        print(f"{number}\t{place}\t{result}\t{old.strip().splitlines()[0][:70]}", flush=True)
    print(f"planted {sum(counts.values())} caught {counts['caught']} missed {counts['passed']} unbuilt {counts['unbuilt']}")
    if counts["passed"] or counts["unbuilt"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
