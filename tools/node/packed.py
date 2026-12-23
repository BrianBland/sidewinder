import json
import os

MANIFEST = ("bin", "release.json")
V3_FLAGS = ("cx16", "lahf_lm", "popcnt", "pni", "sse4_1", "sse4_2", "ssse3", "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "xsave", "aes")
V4_FLAGS = ("avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl")
WIDE_FLAGS = ("avx512ifma", "avx512vbmi", "avx512_vbmi2", "adx", "sha_ni", "vaes")
LADDER = (("x86-64-v3", V3_FLAGS), ("x86-64-v4", V4_FLAGS), ("x86-64-v4-wide", WIDE_FLAGS))
LEVELS = tuple(name for name, _ in LADDER)
RUSTC = {
    "x86-64-v3": ("x86-64-v3", "-C target-feature=+aes"),
    "x86-64-v4": ("x86-64-v4", "-C target-feature=+aes"),
    "x86-64-v4-wide": ("x86-64-v4", "-C target-feature=+avx512ifma,+avx512vbmi,+avx512vbmi2,+adx,+sha,+aes,+vaes"),
}
SOURCE_HINT = "clone the repository and run ./sidewinder there, which builds the node for this machine"


def manifest(root):
    try:
        with open(os.path.join(root, *MANIFEST)) as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) and found.get("binaries") else None


def has_sources(root):
    return os.path.isdir(os.path.join(root, "crates")) and os.path.exists(os.path.join(root, "tools", "node", "driver.rs"))


def version(text):
    parts = []
    for piece in str(text).split(".")[:2]:
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    return tuple(parts) if len(parts) == 2 else None


def libc_version():
    try:
        text = os.confstr("CS_GNU_LIBC_VERSION")
    except (ValueError, OSError):
        return None
    words = (text or "").split()
    return version(words[1]) if len(words) == 2 and words[0] == "glibc" else None


def level_of(flags):
    level, missing = None, []
    for name, needed in LADDER:
        missing = [flag for flag in needed if flag not in flags]
        if missing:
            break
        level = name
    return level, missing


def choose(root, release, flags, libc):
    commit = release.get("commit", "unknown")
    if flags:
        level, missing = level_of(flags)
    else:
        level, missing = LEVELS[0], []
    if level is None:
        return {"refusal": "this CPU has no %s, and the packed binaries need all of x86-64-v3 and AES, which CPUs have had since about 2015; for an older one, %s" % (", ".join(missing), SOURCE_HINT)}
    held = [name for name in LEVELS[:LEVELS.index(level) + 1] if name in release["binaries"]]
    if not held:
        return {"refusal": "this release holds no binary that a CPU of level %s can run; %s" % (level, SOURCE_HINT)}
    wanted, level = level, held[-1]
    entry = release["binaries"][level]
    needed = version(entry.get("glibc", release.get("glibc", "")))
    if libc is None:
        return {"refusal": "this system does not use glibc, and the packed binaries are linked against glibc %s; %s" % (entry.get("glibc", "?"), SOURCE_HINT)}
    if needed is not None and libc < needed:
        return {"refusal": "this system has glibc %d.%d and the packed binaries need %d.%d or newer, so they cannot start here; use a newer distribution, or %s" % (libc + needed + (SOURCE_HINT,))}
    path = os.path.join(root, *entry["path"].split("/"))
    if not os.access(path, os.X_OK):
        return {"refusal": "the packed binary %s is missing or not executable; unpack the release again" % path}
    if not flags:
        why = "the CPU's features could not be read, so the plainest build is used"
    elif level != wanted:
        why = "this release holds no %s build" % wanted
    elif missing:
        why = "this CPU has no %s" % ", ".join(missing[:3])
    else:
        why = "this CPU has everything the widest build uses"
    return {"path": path, "level": level, "commit": commit, "why": why, "glibc": "%d.%d" % libc, "needs": entry.get("glibc", "?")}
