"""Summarize repeated local DNS benchmark runs from two Go benchmark logs."""

import re
import statistics
import sys
from pathlib import Path

ROW = re.compile(r"^BenchmarkLocalDNS/(?P<name>[\w-]+)-\d+\s+\d+\s+(?P<ns>\d+) ns/op.*?(?P<bytes>\d+) B/op\s+(?P<allocs>\d+) allocs/op$")


def read(path):
    result = {}
    raw = Path(path).read_bytes()
    content = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8")
    for line in content.splitlines():
        match = ROW.match(line)
        if match:
            name = match["name"]
            result.setdefault(name, []).append(tuple(int(match[key]) for key in ("ns", "bytes", "allocs")))
    if not result:
        raise SystemExit(f"No benchmark rows in {path}")
    return result


def mean(rows, index):
    return statistics.mean(row[index] for row in rows)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: python compare_dns_benchmarks.py BEFORE.txt AFTER.txt")
    before, after = read(sys.argv[1]), read(sys.argv[2])
    print("| Scenario | Runs | Before µs/op | After µs/op | Change | Before B/op | After B/op |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for name in sorted(before.keys() & after.keys()):
        old, new = before[name], after[name]
        old_ns, new_ns = mean(old, 0), mean(new, 0)
        print(f"| {name} | {len(old)}/{len(new)} | {old_ns / 1000:.1f} | {new_ns / 1000:.1f} | {(new_ns / old_ns - 1) * 100:+.1f}% | {mean(old, 1):.0f} | {mean(new, 1):.0f} |")
