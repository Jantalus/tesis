#!/usr/bin/env python3
"""Run repeatable case-6 measurements; keep all artifacts outside the checkout."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "case6_experiment"
OUT = Path(sys.argv[1]).expanduser().resolve()
PIN = Path(os.environ["PIN_ROOT"])
DR = Path(os.environ["DYNAMORIO_ROOT"])
VAL = Path(os.environ["VALGRIND_BIN"])
if OUT == ROOT or ROOT in OUT.parents:
    raise SystemExit("Choose an output directory outside the repository")
OUT.mkdir(parents=True, exist_ok=False)
env = os.environ.copy()
env["PATH"] = str(Path.home() / ".local/bin") + ":" + env["PATH"]
env["VALGRIND_LIB"] = str(VAL.parents[1] / "libexec/valgrind")

def run(command, folder, extra=None):
    folder.mkdir(parents=True, exist_ok=False)
    run_env = env.copy()
    run_env.update(extra or {})
    (folder / "command.json").write_text(json.dumps({"argv": list(map(str, command)), "environment": extra or {}}, indent=2) + "\n")
    start = time.monotonic()
    with (folder / "stdout.txt").open("wb") as out, (folder / "stderr.txt").open("wb") as err:
        proc = subprocess.Popen(list(map(str, command)), stdout=out, stderr=err, cwd=folder, env=run_env, start_new_session=True)
        def terminate():
            import signal
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        timer = threading.Timer(180, terminate)
        timer.start()
        _, status, usage = os.wait4(proc.pid, 0)
        timer.cancel()
        code = os.waitstatus_to_exitcode(status)
        proc.returncode = code
    data = {"exit_code": code, "seconds": round(time.monotonic() - start, 4), "max_rss_kib": usage.ru_maxrss, "user_seconds": usage.ru_utime, "system_seconds": usage.ru_stime}
    (folder / "measurement.json").write_text(json.dumps(data, indent=2) + "\n")
    print(folder.relative_to(OUT), json.dumps(data), flush=True)
    return code

sources = [HERE / name for name in ("study.cpp", "frida_monitor.js", "frida_value_trace.js", "run_measurements.py")]
sources.append(ROOT / "TracerPIN_modified/obj-intel64/Tracer.so")
missing = [str(path) for path in sources if not path.is_file()]
if missing:
    raise SystemExit("Missing required files: " + ", ".join(missing))

def version(command):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, env=env, check=False)
    return {"exit_code": result.returncode, "output": result.stdout.strip()}

metadata = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(), "git_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True), "uname": list(os.uname()), "cpu_affinity": sorted(os.sched_getaffinity(0)), "pin_root": str(PIN), "dynamorio_root": str(DR), "valgrind": str(VAL), "repetitions": 5, "warmups": 1,
            "sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources},
            "versions": {"compiler": version(["g++", "--version"]), "frida": version(["frida", "--version"]), "valgrind": version([str(VAL), "--version"]), "dynamorio": version([str(DR / "bin64/drrun"), "-version"])}}
(OUT / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
binary = OUT / "study"
cmd = ["g++", "-O0", "-g", "-gdwarf-4", "-fno-omit-frame-pointer", "-rdynamic", str(HERE / "study.cpp"), "-lz", "-o", str(binary)]
if run(cmd, OUT / "build"):
    raise SystemExit("Build failed; inspect build/stderr.txt")
tracer = ROOT / "TracerPIN_modified/Tracer"
failures = []
for scenario, mode, capacity, input_size, options in [("known", "known", 64, 16, {}), ("known-guard-violation", "known", 64, 16, {"STUDY_BAD": "1"}), ("zlib", "zlib", 8192, 4096, {})]:
    settings = {"STUDY_MODE": mode, "STUDY_CAPACITY": str(capacity), "STUDY_INPUT": str(input_size)}
    settings["STUDY_MONITOR_GUARDS"] = "1"
    settings.update(options)
    for tool in ("native", "tracerpin", "frida_monitor", "frida_values", "lackey", "dynamorio"):
        for repetition in range(6):
            label = "warmup" if repetition == 0 else f"run-{repetition:02d}"
            folder = OUT / scenario / tool / label
            trace = folder / "trace"
            if tool == "native": cmd = [binary]
            elif tool == "tracerpin": cmd = [tracer, "-fname", "run_" + mode, "-vname", "compressed", "-interior", "1", "-interior-size", "0", "-excl", "0", "-o", trace, "--", binary]
            elif tool.startswith("frida_"): cmd = ["frida", "-q", "-t", "inf", "--exit-on-error", "-f", binary, "-l", HERE / ("frida_monitor.js" if tool == "frida_monitor" else "frida_value_trace.js")]
            elif tool == "lackey": cmd = [VAL, "--tool=lackey", "--trace-mem=yes", "--log-file=" + str(trace), binary]
            else: cmd = [DR / "bin64/drrun", "-t", "drmemtrace", "-offline", "-outdir", folder, "--", binary]
            if run(cmd, folder, settings):
                failures.append(str(folder.relative_to(OUT)))
if failures:
    raise SystemExit("Failed runs: " + ", ".join(failures))
