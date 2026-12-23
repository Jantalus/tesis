#!/usr/bin/env python3
"""Inspect a single focused control run; offsets are relative to destination."""
import json
from pathlib import Path
import re
import struct
import sys

run = Path(sys.argv[1])
tool = sys.argv[2]
output = (run / "stdout.txt").read_text(errors="replace")
match = re.search(r"mode=(?:known|zlib) .*?capacity=(\d+).*?address=(0x[0-9a-f]+)", output)
if not match:
    raise SystemExit("missing target address in program output")
capacity = int(match.group(1))
base = int(match.group(2), 16)
events = []
if tool == "tracerpin":
    pattern = re.compile(r"^\[W\](?:\[\d+\])*(0x[0-9a-f]+)\s+(.*)$")
    for line in (run / "trace").read_text().splitlines():
        m = pattern.match(line)
        if m and base - 32 <= int(m[1], 16) < base + capacity + 32:
            events.append({"offset": int(m[1], 16) - base, "value": m[2]})
elif tool == "frida_values":
    for line in output.splitlines():
        if not line.startswith('{'):
            continue
        event = json.loads(line)
        if event.get("operation") == "write":
            events.append({"offset": int(event["address"], 16) - base, "size": event["size"], "bytes_after": event["bytes_after"]})
elif tool == "lackey":
    with (run / "trace").open() as stream:
        for line in stream:
            fields = line.split()
            if len(fields) < 2 or fields[0] not in ("S", "M"):
                continue
            try:
                address, size = fields[1].split(",", 1)
                address, size = int(address, 16), int(size)
            except ValueError:
                continue
            if address < base + capacity + 32 and address + size > base - 32:
                events.append({"offset": address - base, "size": size})
elif tool == "dynamorio":
    trace = next((run / "processed").glob("*.trace"))
    with trace.open("rb") as stream:
        for raw in iter(lambda: stream.read(12), b""):
            if len(raw) != 12:
                raise SystemExit("incomplete DynamoRIO trace record")
            operation, size, address = struct.unpack("<HHQ", raw)
            if operation == 1 and address < base + capacity + 32 and address + size > base - 32:
                events.append({"offset": address - base, "size": size})
else:
    raise SystemExit("tool must be tracerpin, frida_values, lackey, or dynamorio")
print(json.dumps({"tool": tool, "target": hex(base), "writes": events}, indent=2))
