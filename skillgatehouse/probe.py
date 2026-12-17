"""Hard per-file time limit where no timer signal exists (Windows, or a scan outside the main thread).

A regular expression or parser stuck inside C code cannot be interrupted from Python. A separate process can be
stopped, though. So a probe process analyses each file first, with the same code and options, and reports when it
starts and finishes a file. The scan itself only analyses a file after the probe finished it in time. If the probe
needs longer than the per-file limit, it is stopped, the file is reported as not analysed (LIM-010), and a new probe
continues with the next file. The analysis that counts stays in the main process, so its results do not depend on
how the probe works.

The probe is this file, started as a script with the same Python in isolated mode (-I: no PYTHONPATH, no user site,
no current folder on the import path) and without a shell. It imports only this package, reads only the files the
scan lists, and executes nothing from them. Requests come as JSON on stdin; progress goes to stdout, one line each.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from typing import Any, List, Optional, Tuple

STARTUP_SECONDS = 60.0  # starting Python and importing the scanner; generous for slow machines
_OPTION_FIELDS = ("excludes", "ioc_files", "default_iocs", "scan_git_internals", "read_credential_named")


def _options_to_json(options) -> dict:
    import dataclasses
    d = {k: getattr(options, k) for k in _OPTION_FIELDS}
    d["limits"] = dataclasses.asdict(options.limits)
    return d


def worker_main() -> int:
    """The probe process: read the request, analyse the files in order, report progress."""
    from .model import Limits
    from .scanner import ScanOptions, ScanResult, Scanner
    out = sys.stdout.buffer

    def say(line: str):
        out.write(line.encode("ascii") + b"\n")
        out.flush()

    req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    opts = ScanOptions(limits=Limits(**req["options"].pop("limits")), hard_limit="off", **req["options"])
    sc = Scanner(opts)
    res = ScanResult(target=req["root"], started=time.time())
    sc._init_state(res)
    sc._deadline = float("inf")  # the main process keeps the overall limit; the probe only measures
    entries = []
    for abspath, rel in req["entries"]:
        try:
            entries.append((abspath, rel, os.lstat(abspath)))
        except OSError:
            entries.append((abspath, rel, None))
    sc._prepare([e for e in entries if e[2] is not None])
    say("ready")
    for i in range(req["start"], len(entries)):
        abspath, rel, st = entries[i]
        say("start %d" % i)
        if st is not None:
            try:
                sc._scan_file(abspath, rel, st)
            except Exception:  # the main process reports analysis errors itself
                pass
        res.findings.clear()  # the probe's results are not used; keep its memory flat
        res.files.clear()
        say("done %d" % i)
    return 0


class Probe:
    """Runs the probe process and answers, file by file, whether it finished in time."""

    def __init__(self, options, root: str, entries: List[Tuple[str, str, Any]], per_file_seconds: float):
        self.request = {"options": _options_to_json(options), "root": root, "entries": [(a, r) for a, r, _ in entries]}
        self.n = len(entries)
        self.per_file = per_file_seconds
        self.proc: Optional[subprocess.Popen] = None
        self.lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self.available = True
        self.restarts = 0
        self._spawn(0)

    def _spawn(self, start: int) -> None:
        self.close()
        self.ready = False
        self.current: Optional[int] = None
        self.current_since = 0.0
        self.done_upto = start - 1
        self.spawned_at = time.monotonic()
        if start >= self.n:
            return
        script = os.path.abspath(__file__)
        if script.endswith((".pyc", ".pyo")):
            script = script[:-1]
        # The working folder is this package's parent, never the scanned folder, and -I keeps it off the path anyway.
        # CREATE_NO_WINDOW (Windows only): without it, a scan from a program without a console, such as an MCP host, would
        # open a console window per scan. The process is not detached: it is stopped when the scan ends.
        self.proc = subprocess.Popen([sys.executable, "-I", "-B", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, close_fds=True, cwd=os.path.dirname(os.path.dirname(script)),
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.lines = queue.Queue()
        threading.Thread(target=self._reader, args=(self.proc.stdout, self.lines), daemon=True).start()
        data = json.dumps(dict(self.request, start=start)).encode("utf-8")
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.close()
        except OSError:
            pass  # the process already ended; the reader reports it

    @staticmethod
    def _reader(stream, lines: "queue.Queue[Optional[str]]") -> None:
        try:
            for raw in stream:
                lines.put(raw.decode("ascii", "replace").strip())
        except (OSError, ValueError):
            pass
        lines.put(None)  # the process ended

    def close(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                pass
            for s in (self.proc.stdout, self.proc.stdin):
                try:
                    if s is not None:
                        s.close()
                except OSError:
                    pass
            self.proc = None

    def check(self, i: int, deadline: float) -> str:
        """Wait until the probe has finished file i. Returns "ok", "timeout" (stopped after the per-file limit),
        "crashed" (the probe ended on this file), "deadline" (the overall limit came first) or "unavailable" (no probe
        could be started; the scan goes on with the checks between files only)."""
        if not self.available:
            return "unavailable"
        while self.done_upto < i:
            now = time.monotonic()
            if now >= deadline:
                return "deadline"
            if self.proc is None:
                self._spawn(i)
                continue
            if self.ready and self.current == i and now - self.current_since > self.per_file:
                self._spawn(i + 1)
                return "timeout"
            if not self.ready and now - self.spawned_at > STARTUP_SECONDS:
                self.available = False
                self.close()
                return "unavailable"
            limit = self.current_since + self.per_file if (self.ready and self.current == i) else now + 0.5
            try:
                line = self.lines.get(timeout=max(0.01, min(0.5, limit - now, deadline - now)))
            except queue.Empty:
                continue
            if line is None:  # the probe ended
                if not self.ready:
                    self.available = False
                    self.close()
                    return "unavailable"
                if self.current == i:
                    self._spawn(i + 1)
                    return "crashed"
                self.restarts += 1  # ended between two files: start again at the file we wait for, but not endlessly
                self._spawn(i + 1 if self.restarts > 3 else i)
                if self.restarts > 3:
                    return "crashed"
                continue
            if line == "ready":
                self.ready = True
            elif line.startswith("start "):
                self.current, self.current_since = int(line[6:]), time.monotonic()
            elif line.startswith("done "):
                self.done_upto = int(line[5:])
        return "ok"


if __name__ == "__main__":
    # Started as a script by Probe: make only this package importable (python -I left the script folder out).
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from skillgatehouse.probe import worker_main as _main
    sys.exit(_main())
