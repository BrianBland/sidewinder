from pathlib import Path
from random import Random

maximum = 2**64 - 1
memory = [0, 1, 22, 23, 32, 2**28, 2**32 - 1, 2**32, maximum]
lengths = [0, 1, 31, 32, 33, maximum - 31, maximum - 30, maximum]

lines = ["pub const MEMORY: &[(u64, u128)] = &["]
for words in memory:
    lines.append(f"    ({words}, {3 * words + words**2 // 512}),")
lines += ["];", "", "pub const LENGTHS: &[(u64, u64)] = &["]
for size in lengths:
    lines.append(f"    ({size}, {-(-size // 32)}),")
lines += ["];", ""]
lines.append("pub const INTRINSIC: &[(u64, u64, u64, u64)] = &[")
for index, price in enumerate([2400, 1900, 25000]):
    last = (maximum - 21000) // price
    for count in [last, last + 1, maximum]:
        sizes = [0, 0, 0]
        sizes[index] = count
        gas = min(maximum, 21000 + price * count)
        lines.append(f"    ({sizes[0]}, {sizes[1]}, {sizes[2]}, {gas}),")
lines += ["];", ""]

draw = Random(8037)


class OutOfGas(Exception):
    pass


class Ledger:
    def __init__(self, gas, state):
        self.gas, self.entry, self.left, self.spilled = gas, state, state, 0

    def charge(self, amount):
        if self.left + self.gas < amount:
            raise OutOfGas
        taken = min(self.left, amount)
        self.left -= taken
        self.gas -= amount - taken
        self.spilled += amount - taken

    def credit(self, amount):
        returned = min(self.spilled, amount)
        self.spilled -= returned
        self.gas += returned
        self.left += amount - returned

    def restore(self):
        self.gas += self.spilled
        self.left, self.spilled = self.entry, 0

    def absorb(self, child, succeeded):
        self.gas += child.gas
        self.left += child.left
        self.spilled += child.spilled
        if succeeded:
            returned = min(self.spilled, self.left)
            self.spilled -= returned
            self.gas += returned
            self.left -= returned

    def row(self):
        return f"({self.gas}, {self.left}, {self.entry}, {self.spilled})"


lines.append("pub const METERS: &[(u64, u64, &[(u8, u64)], &[(u64, u64, u64, u64)])] = &[")
for _ in range(60):
    gas, state = draw.choice([0, 1, 5000, draw.randrange(400000)]), draw.choice([0, 1, 183600, draw.randrange(400000)])
    ledger, steps, rows = Ledger(gas, state), [], []
    for _ in range(draw.randrange(1, 9)):
        kind = draw.randrange(4)
        amount = draw.choice([0, 1, 97920, 183600, draw.randrange(200000), ledger.gas + ledger.left, ledger.gas + ledger.left + 1])
        if kind == 0:
            try:
                ledger.charge(amount)
            except OutOfGas:
                kind = 4
        elif kind == 1:
            ledger.credit(amount)
        elif kind == 2:
            ledger.restore()
        else:
            child = Ledger(amount // 3, ledger.left)
            ledger.left = 0
            try:
                child.charge(amount)
            except OutOfGas:
                pass
            succeeded = amount % 2 == 0
            if not succeeded:
                child.restore()
            ledger.absorb(child, succeeded)
        steps.append(f"({kind}, {amount})")
        rows.append(ledger.row())
    lines.append(f"    ({gas}, {state}, &[{', '.join(steps)}], &[{', '.join(rows)}]),")
lines += ["];", ""]

lines.append("pub const TOLLS: &[(u8, u8, u8, bool, u64, u64, u64, u64, i64)] = &[")
for original in range(3):
    for current in range(3):
        for new in range(3):
            for cold in (False, True):
                access, write, state, credit, counter = 2100 if cold else 100, 0, 0, 0, 0
                if original == current and current != new:
                    write = 10000
                    if original == 0:
                        state = 64 * 1530
                if current != new:
                    if original != 0 and current != 0 and new == 0:
                        counter += 11616
                    if original != 0 and current == 0:
                        counter -= 11616
                    if original == new:
                        counter += 10000
                        if original == 0:
                            credit = 64 * 1530
                row = (original, current, new, str(cold).lower(), access, write, state, credit, counter)
                lines.append(f"    ({', '.join(map(str, row))}),")
lines += ["];", ""]

lines.append("pub const AMSTERDAM_INTRINSIC: &[(&[u8], bool, bool, bool, u64, u64, u64, u64, u64)] = &[")
shapes = [(False, False, False), (False, False, True), (False, True, False), (False, True, True), (True, False, False), (True, False, True)]
for create, to_self, value in shapes:
    for size in (0, 1, 32, 33, 70):
        data = bytes(draw.choice([0, draw.randrange(256)]) for _ in range(size))
        addresses, slots, authorizations = (draw.choice([0, 1, draw.randrange(50)]) for _ in range(3))
        recipient = 12000 if create else 0 if to_self else 3000 + 6000 * value
        shared = 12000 + recipient + 16 * (4 * 20 * addresses + 4 * 32 * slots)
        tokens = data.count(0) + 4 * (len(data) - data.count(0))
        standard = shared + 4 * tokens + 2900 * addresses + 2000 * slots + 7816 * authorizations
        if create:
            standard += 2 * -(-size // 32)
        floor = shared + 16 * 4 * size
        text = ", ".join(map(str, data))
        flags = ", ".join(str(flag).lower() for flag in (create, to_self, value))
        lines.append(f"    (&[{text}], {flags}, {addresses}, {slots}, {authorizations}, {standard}, {floor}),")
lines += ["];", ""]

lines.append("pub const SPLITS: &[(u64, u64, u64, u64)] = &[")
for limit, standard in [(21000, 21000), (2**24, 21000), (2**24 + 1, 21000), (2**32 - 1, 15000), (2**24, 2**24), (2**25, 2**24), (20000, 21000)]:
    left = max(0, limit - standard)
    execution = min(max(0, 2**24 - standard), left)
    lines.append(f"    ({limit}, {standard}, {execution}, {left - execution}),")
lines += ["];", ""]

lines.append("pub const BILLS: &[(u64, u64, u64, u64, i64, i64, u64, u64, u64)] = &[")
for _ in range(80):
    limit = draw.randrange(21000, 2000000)
    spent = draw.randrange(limit + 1)
    state_left = draw.randrange(limit - spent + 1)
    gas_left = limit - spent - state_left
    state_used = draw.choice([0, -draw.randrange(200000), draw.randrange(spent + 1)])
    counter = draw.choice([0, -5, draw.randrange(spent + 1), spent // 5, spent // 5 + 1])
    floor = draw.choice([0, limit, draw.randrange(limit)])
    charged = max(spent - min(spent // 5, max(0, counter)), floor)
    state = max(0, state_used)
    row = (limit, floor, gas_left, state_left, state_used, counter, charged, max(spent - state, floor), state)
    lines.append(f"    ({', '.join(map(str, row))}),")
lines += ["];", ""]
(Path(__file__).resolve().parents[1] / "src/vectors.rs").write_text("\n".join(lines))
