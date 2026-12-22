import argparse
import array
import os
import sqlite3
import struct
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA = os.environ.get("SW_RETH_DATA") or sys.exit("set SW_RETH_DATA to the data directory of a synced Base reth node")
STATIC = os.path.join(DATA, "static_files")
DEFAULT_OUT = os.path.join(ROOT, "fixtures", "large", "overlay.sqlite")
BLOCKS_PER_FILE = 500000
CHUNK_BLOCKS = 2000


def segment_path(kind, block):
    base = block // BLOCKS_PER_FILE * BLOCKS_PER_FILE
    return os.path.join(STATIC, "static_file_%s_%d_%d" % (kind, base, base + BLOCKS_PER_FILE - 1)), base


def segment_block_count(kind, block):
    path, _ = segment_path(kind, block)
    if not os.path.exists(path + ".csoff"):
        return 0
    return os.path.getsize(path + ".csoff") // 16


def last_block(kind, start):
    block = start
    tip = None
    while True:
        count = segment_block_count(kind, block)
        if count == 0:
            return tip
        base = block // BLOCKS_PER_FILE * BLOCKS_PER_FILE
        tip = base + count - 1
        if count < BLOCKS_PER_FILE:
            return tip
        block = base + BLOCKS_PER_FILE


def block_rows(kind, first, last):
    block = first
    while block <= last:
        path, base = segment_path(kind, block)
        end = min(last, base + BLOCKS_PER_FILE - 1, block + CHUNK_BLOCKS - 1)
        with open(path + ".csoff", "rb") as handle:
            handle.seek((block - base) * 16)
            table = handle.read((end - block + 1) * 16)
        ranges = [struct.unpack_from("<QQ", table, index * 16) for index in range(end - block + 1)]
        first_row = ranges[0][0]
        row_count = ranges[-1][0] + ranges[-1][1] - first_row
        with open(path + ".off", "rb") as handle:
            width = handle.read(1)[0]
            assert width == 8
            handle.seek(1 + first_row * 8)
            offsets = array.array("Q")
            offsets.frombytes(handle.read((row_count + 1) * 8))
        with open(path, "rb") as handle:
            handle.seek(offsets[0])
            data = handle.read(offsets[-1] - offsets[0])
        origin = offsets[0]
        for index, (row, count) in enumerate(ranges):
            at = row - first_row
            yield block + index, [data[offsets[at + item] - origin:offsets[at + item + 1] - origin]
                                  for item in range(count)]
        block = end + 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--first", type=int, required=True)
    parser.add_argument("--window-end", type=int, required=True)
    parser.add_argument("--out", default=DEFAULT_OUT)
    arguments = parser.parse_args()
    tip = min(last_block("account-change-sets", arguments.first), last_block("storage-change-sets", arguments.first))
    temporary = arguments.out + ".building"
    if os.path.exists(temporary):
        os.remove(temporary)
    db = sqlite3.connect(temporary)
    db.execute("PRAGMA journal_mode=OFF")
    db.execute("PRAGMA synchronous=OFF")
    db.execute("CREATE TABLE meta(name TEXT PRIMARY KEY, value INTEGER)")
    db.execute("CREATE TABLE storage_window(address BLOB, slot BLOB, block INTEGER, value BLOB, "
               "PRIMARY KEY(address, slot, block)) WITHOUT ROWID")
    db.execute("CREATE TABLE storage_after(address BLOB, slot BLOB, value BLOB, PRIMARY KEY(address, slot)) "
               "WITHOUT ROWID")
    db.execute("CREATE TABLE account_window(address BLOB, block INTEGER, value BLOB, PRIMARY KEY(address, block)) "
               "WITHOUT ROWID")
    db.execute("CREATE TABLE account_after(address BLOB, value BLOB, PRIMARY KEY(address)) WITHOUT ROWID")
    db.executemany("INSERT INTO meta VALUES(?, ?)",
                   [("first", arguments.first), ("window_end", arguments.window_end), ("tip", tip)])
    started = time.time()
    for block, rows in block_rows("account-change-sets", arguments.first, arguments.window_end):
        db.executemany("INSERT INTO account_window VALUES(?, ?, ?)", [(row[:20], block, row[20:]) for row in rows])
    for block, rows in block_rows("storage-change-sets", arguments.first, arguments.window_end):
        db.executemany("INSERT INTO storage_window VALUES(?, ?, ?, ?)",
                       [(row[:20], row[20:52], block, row[52:]) for row in rows])
    db.commit()
    for block, rows in block_rows("account-change-sets", arguments.window_end + 1, tip):
        db.executemany("INSERT OR IGNORE INTO account_after VALUES(?, ?)", [(row[:20], row[20:]) for row in rows])
    db.commit()
    sys.stderr.write("accounts done %.0fs\n" % (time.time() - started))
    for block, rows in block_rows("storage-change-sets", arguments.window_end + 1, tip):
        db.executemany("INSERT OR IGNORE INTO storage_after VALUES(?, ?, ?)",
                       [(row[:20], row[20:52], row[52:]) for row in rows])
        if block % 20000 == 0:
            db.commit()
            sys.stderr.write("storage block %d %.0fs\n" % (block, time.time() - started))
    db.commit()
    db.close()
    os.replace(temporary, arguments.out)
    print("overlay %s first=%d window_end=%d tip=%d" % (arguments.out, arguments.first, arguments.window_end, tip))


if __name__ == "__main__":
    main()
