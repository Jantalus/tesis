#!/usr/bin/env python3
"""Compare buffer writes from TracerPIN and the Frida zlib diagnostic."""
import json
from pathlib import Path
import re
import sys

tracer_run, frida_output = Path(sys.argv[1]), Path(sys.argv[2])
output = (tracer_run / "stdout.txt").read_text()
match = re.search(r"mode=zlib .*?capacity=(\d+).*?address=(0x[0-9a-f]+)", output)
if not match:
    raise SystemExit("missing TracerPIN destination address")
capacity, tracer_base = int(match[1]), int(match[2], 16)
writes = []
for line in (tracer_run / "trace").read_text().splitlines():
    match = re.match(r"^\[W\](?:\[\d+\])*(0x[0-9a-f]+)\s+(.+)$", line)
    if not match:
        continue
    offset = int(match[1], 16) - tracer_base
    if not 0 <= offset < capacity:
        continue
    value = match[2].strip()
    if value.startswith("0x"):
        number = value[2:]
        value = int(number, 16).to_bytes(len(number) // 2, "little").hex()
    else:
        value = value.replace(" ", "")
    writes.append({"offset": offset, "size": len(value) // 2, "bytes": value})

frida_text = frida_output.read_text()
match = re.search(r"mode=zlib .*?address=(0x[0-9a-f]+)", frida_text)
if not match or "COMPRESS2_LEAVE" not in frida_text:
    raise SystemExit("Frida output lacks target address or completed call marker")
base = int(match[1], 16)
observed = []
for line in frida_text.splitlines():
    if not line.startswith("{"):
        continue
    event = json.loads(line)
    if event["operation"] == "write":
        offset = int(event["address"], 16) - base
        if 0 <= offset < capacity:
            observed.append({"offset": offset, "size": event["size"], "bytes": event["bytes_after"]})

print(json.dumps({"tracer_count": len(writes), "frida_count": len(observed),
                  "identical_ordered_writes": writes == observed,
                  "tracer": writes, "frida": observed}, indent=2))
if not writes or not observed or writes != observed:
    raise SystemExit(1)
