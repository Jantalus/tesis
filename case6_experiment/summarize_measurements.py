#!/usr/bin/env python3
"""Summarize run metadata; nonzero exit statuses are excluded from medians."""
import json
from pathlib import Path
import re
import statistics
import sys

root = Path(sys.argv[1]).expanduser()
for scenario in sorted(p for p in root.iterdir() if p.is_dir() and p.name != "build"):
    for tool in sorted(p for p in scenario.iterdir() if p.is_dir()):
        measurements = []
        errors = []
        values = []
        guards = []
        sizes = []
        for run in sorted(tool.glob("run-*")):
            path = run / "measurement.json"
            if not path.exists():
                errors.append(run.name + ":unfinished")
                continue
            data = json.loads(path.read_text())
            if data["exit_code"] != 0:
                errors.append(run.name + ":exit=" + str(data["exit_code"]))
                continue
            output = (run / "stdout.txt").read_text(errors="replace")
            guard = re.search(r"\bbefore=(\d+) after=(\d+)", output)
            guards.append(guard.groups() if guard else None)
            if tool.name == "frida_values":
                values.append(output.count('"bytes_after"'))
            elif tool.name == "frida_monitor":
                values.append(len(re.findall(r"^ACCESS ", output, re.M)))
            elif tool.name == "tracerpin":
                trace = run / "trace"
                values.append(len(trace.read_text().splitlines()) if trace.exists() else None)
            measurements.append(data)
            sizes.append(sum(p.stat().st_size for p in run.rglob('*') if p.is_file() and p.name not in {"command.json", "measurement.json"}))
        seconds = [x["seconds"] for x in measurements]
        rss = [x["max_rss_kib"] for x in measurements]
        print(json.dumps({"scenario": scenario.name, "tool": tool.name, "successful_exits": len(measurements), "errors": errors, "median_seconds": statistics.median(seconds) if seconds else None, "range_seconds": [min(seconds), max(seconds)] if seconds else None, "median_waited_process_rss_kib": statistics.median(rss) if rss else None, "median_output_bytes": statistics.median(sizes) if sizes else None, "events_or_callbacks": values, "guards_before_after": guards}))
