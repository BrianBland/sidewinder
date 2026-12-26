import random
import sys
import urllib.parse


def literal(data):
    return 'b"%s"' % "".join("\\x%02x" % byte for byte in data)


def main():
    chance = random.Random(20261226)
    plain = b"abcXYZ019_-.~,"
    queries = [b"", b"&", b"a", b"a=", b"=b", b"a=b", b"a=b&&c=d&", b"id=1,2,3&status=active", b"a=b=c", b"a+b=c+d", b"%41=%7a%7A", b"topics=head%2Cblock"]
    for _ in range(120):
        parts = []
        for _ in range(chance.randrange(0, 6)):
            words = []
            for _ in range(chance.randrange(1, 3)):
                word = b""
                for _ in range(chance.randrange(0, 9)):
                    kind = chance.randrange(0, 10)
                    if kind == 0:
                        word += b"+"
                    elif kind < 3:
                        word += b"%%%s" % (("%02x" if chance.randrange(2) else "%02X") % chance.randrange(256)).encode()
                    else:
                        word += bytes([chance.choice(plain)])
                words.append(word)
            parts.append(b"=".join(words))
        queries.append(b"&".join(parts))
    out = ["pub const QUERIES: &[(&[u8], &[(&[u8], &[u8])])] = &["]
    for query in queries:
        pairs = urllib.parse.parse_qsl(query.decode("latin-1"), keep_blank_values=True, encoding="latin-1", errors="strict")
        out.append("    (%s, &[%s])," % (literal(query), ", ".join("(%s, %s)" % (literal(name.encode("latin-1")), literal(value.encode("latin-1"))) for name, value in pairs)))
    out += ["];", ""]
    sys.stdout.write("\n".join(out))


main()
