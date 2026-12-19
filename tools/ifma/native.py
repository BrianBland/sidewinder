import random, subprocess, sys
sys.path.insert(0, sys.argv[1])
import gen
rng = random.Random(7)
lines = []; cases = []
for n in range(3000):
    A = [gen.random_fe(rng, (n + j) % 3) for j in range(8)]
    B = [gen.random_fe(rng, (n + j + 1) % 3) for j in range(8)]
    cases.append((A, B))
    lines.append("1 " + " ".join("%x" % A[j][i] for i in range(5) for j in range(8)) + " " + " ".join("%x" % B[j][i] for i in range(5) for j in range(8)))
out = subprocess.run([sys.argv[2], "x"], input="\n".join(lines) + "\n", capture_output=True, text=True).stdout.split("\n")
bad = 0
for (A, B), line in zip(cases, out):
    v = [int(t, 16) for t in line.split()]
    for j in range(8):
        m = [v[i * 8 + j] for i in range(5)]; q = [v[40 + i * 8 + j] for i in range(5)]
        if not gen.tight(m) or gen.value(m) % gen.P != gen.value(A[j]) * gen.value(B[j]) % gen.P: bad += 1
        if not gen.tight(q) or gen.value(q) % gen.P != gen.value(A[j]) ** 2 % gen.P: bad += 1
print("native vs bigint: %d lane-results, %d bad" % (len(cases) * 16, bad))
