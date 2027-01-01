import os
import re

here = os.path.dirname(os.path.abspath(__file__))
source = open(os.path.join(here, "..", "..", "elnet", "src", "vectors.rs")).read()
headers = [bytes.fromhex(text) for text in re.findall(r'header: b"([0-9a-f]+)"', source)]
lines = ['pub const SOURCE: &str = "consecutive Base mainnet headers, taken from the elnet vectors";', "", "pub const HEADERS: &[&[u8]] = &["]
for header in headers:
    lines.append('    b"%s",' % "".join("\\x%02x" % byte for byte in header))
lines.append("];")
open(os.path.join(here, "..", "src", "tests", "rule_vectors.rs"), "w").write("\n".join(lines) + "\n")
