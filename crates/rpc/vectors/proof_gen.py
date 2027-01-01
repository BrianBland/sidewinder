import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
CAPTURE = os.path.join(REPO, "fixtures", "large", "execution-apis", "eth_getProof")
OUTPUT = os.path.join(HERE, "..", "src", "tests", "proof_vectors.rs")
SOURCE = "ethereum/execution-apis tests/eth_getProof/*.io, answers recorded there from Geth"


def literal(text):
    return json.dumps(text)


def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else CAPTURE
    answers = []
    refusals = []
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".io"):
            continue
        with open(os.path.join(folder, name)) as file:
            lines = file.read().splitlines()
        asked = next(line[3:] for line in lines if line.startswith(">> "))
        told = next(line[3:] for line in lines if line.startswith("<< "))
        decoded = json.loads(told)
        if "error" in decoded:
            refusals.append((asked, decoded["error"]["code"]))
            continue
        head = '{"jsonrpc":"2.0","id":1,"result":'
        assert told.startswith(head) and told.endswith("}"), name
        answers.append((asked, told[len(head):-1]))
    assert len(answers) >= 11 and len(refusals) >= 2
    with open(OUTPUT, "w") as out:
        out.write("pub const SOURCE: &str = %s;\n\n" % literal(SOURCE))
        out.write("pub const ANSWERS: &[(&str, &str)] = &[\n")
        for asked, told in answers:
            out.write("    (\n        %s,\n        %s,\n    ),\n" % (literal(asked), literal(told)))
        out.write("];\n\npub const REFUSALS: &[(&str, i32)] = &[\n")
        for asked, code in refusals:
            out.write("    (%s, %d),\n" % (literal(asked), code))
        out.write("];\n")
    print("%d answers, %d refusals" % (len(answers), len(refusals)))


main()
