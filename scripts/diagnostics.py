"""Bounded observations of owned processes; never reads process argv/env."""
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import processes


_PROBE_RESULTS = {None: 0, "probe_timeout": 1, "probe_failed": 2,
                  "probe_unavailable": 3, "probe_invalid_response": 4,
                  "capture_incomplete": 5, "cleanup_incomplete": 6}


class ProbeTrace:
    """Bounded numeric evidence. Parent and helper clocks have separate origins."""
    def __init__(self):
        self.origin = time.monotonic_ns()
        self.sequence = 0
        self.rounds = []
        self.failed_round = None
        self.evicted_rounds = 0
        self.dropped = 0
        self.invalid = 0

    def begin(self):
        self.sequence += 1
        self._round(self.sequence)
        return self.sequence

    def _round(self, ident):
        for item in self.rounds:
            if item["round_id"] == ident:
                return item
        if len(self.rounds) == 8:
            victim = next(item for item in self.rounds if item["round_id"] != self.failed_round)
            self.rounds.remove(victim)
            self.evicted_rounds += 1
        item = {"round_id": ident, "records": [], "dropped": 0}
        self.rounds.append(item)
        return item

    def add(self, round_id, attempt, side, phase, elapsed_us=None, timeout_us=0,
            remaining_us=0, records_count=0, stdout_bytes=0, stderr_bytes=0, result=0):
        row = {"v": 1, "round_id": round_id, "attempt": attempt, "side": side,
               "phase": phase, "elapsed_us": max(0, (time.monotonic_ns() - self.origin) // 1000) if elapsed_us is None else elapsed_us,
               "timeout_us": timeout_us, "remaining_us": remaining_us,
               "records_count": records_count, "stdout_bytes": stdout_bytes,
               "stderr_bytes": stderr_bytes, "result": result}
        if (any(type(value) is not int or not 0 <= value < 2**63 for value in row.values())
                or side not in (0, 1) or not 0 <= attempt <= 3 or not 1 <= phase <= 11):
            self.invalid += 1
            return
        item = self._round(round_id)
        if len(item["records"]) >= 96 or sum(record["attempt"] == attempt for record in item["records"]) >= 32:
            item["dropped"] += 1
            self.dropped += 1
            return
        item["records"].append(row)

    def failed(self, round_id):
        self.failed_round = round_id

    def snapshot(self):
        return {"v": 1, "evicted_rounds": self.evicted_rounds, "dropped": self.dropped,
                "invalid": self.invalid, "failed_round": self.failed_round,
                "rounds": [{"round_id": item["round_id"], "dropped": item["dropped"],
                            "records": [dict(row) for row in item["records"]]} for item in self.rounds]}


def _byte_count(value):
    return len(value if isinstance(value, bytes) else (value or "").encode("utf-8", errors="replace"))


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def safe_name(value):
    name = str(value).replace("\\", "/").rsplit("/", 1)[-1]
    if re.search(r"(?i)bearer|sk-|secret|token|password|credential|key=|-----begin", name):
        return "[REDACTED]"
    return "".join(c for c in name if c.isprintable())[:64]


def process_name(pid):
    if os.name == "nt":
        kernel = processes._windows()
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            raise PermissionError()
        try:
            kernel.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
            size = ctypes.c_uint32(32768)
            buffer = ctypes.create_unicode_buffer(size.value)
            if not kernel.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
                raise OSError()
            return safe_name(buffer.value)
        finally:
            kernel.CloseHandle(handle)
    if Path("/proc").is_dir():
        return safe_name((Path("/proc") / str(pid) / "comm").read_text())
    result = subprocess.run(["ps", "-p", str(pid), "-o", "comm="], capture_output=True, text=True, timeout=1, check=False)
    if result.returncode:
        raise OSError()
    return safe_name(result.stdout.strip())


def observe(pid, expected):
    row = {"pid": pid, "created": expected, "observed_at": timestamp(), "name": "unknown", "state": "unknown", "error": None}
    try:
        current = processes.identity(pid)
        if current is None or (expected is not None and current != expected):
            row.update(state="exited", exit_observed_at=row["observed_at"])
            if current is not None:
                row["error"] = "pid_reused"
        else:
            row.update(created=current, state="alive")
            try:
                row["name"] = process_name(pid)
            except (OSError, subprocess.SubprocessError):
                row["name_error"] = "name_unavailable"
    except (OSError, subprocess.SubprocessError) as failure:
        if isinstance(failure,PermissionError) and expected is not None:
            try:
                still_same=processes.alive(pid,expected)
            except (OSError,subprocess.SubprocessError):
                pass
            else:
                if not still_same:
                    row.update(state="exited",exit_observed_at=row["observed_at"],error="recorded_identity_absent_or_reused")
                    return row
        row["error"] = "identity_unavailable"
        if isinstance(getattr(failure,"errno",None),int):
            row["error_code"]=failure.errno
    return row


def terminate(pid, expected):
    if expected is None:
        return
    if os.name == "nt":
        kernel = processes._windows()
        handle = kernel.OpenProcess(0x1000 | 1, False, pid)
        if not handle:
            return
        try:
            times = [ctypes.c_uint64() for _ in range(4)]
            if kernel.GetProcessTimes(handle, *[ctypes.byref(item) for item in times]) and expected == "win32:" + str(times[0].value):
                kernel.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
                kernel.TerminateProcess(handle, 1)
        finally:
            kernel.CloseHandle(handle)
    elif hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        descriptor = os.pidfd_open(pid)
        try:
            if processes.identity(pid) == expected:
                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        finally:
            os.close(descriptor)
    elif processes.identity(pid) == expected:
        os.kill(pid, signal.SIGKILL)


def _probe():
    data = json.load(sys.stdin)
    records = {int(pid): created for pid, created in data["records"].items()}
    original = dict(records)
    root, error = data.get("root"), None
    origin = time.monotonic_ns()
    trace_records, trace_bytes = 0, 0
    trace_enabled = (data.get("trace") is True
                     and type(data.get("round_id")) is int and 0 <= data["round_id"] < 2**63
                     and type(data.get("attempt")) is int and 0 <= data["attempt"] <= 3)
    def phase(number):
        nonlocal trace_records, trace_bytes
        if trace_enabled:
            row = {"v": 1, "round_id": data["round_id"], "attempt": data["attempt"],
                   "phase": number, "elapsed_us": max(0, (time.monotonic_ns() - origin) // 1000),
                   "records_count": len(records)}
            encoded = json.dumps({"probe_trace": row})
            size = len(encoded.encode("utf-8")) + 1
            if trace_records < 16 and trace_bytes + size <= 4096:
                print(encoded, flush=True)
                trace_records += 1
                trace_bytes += size
    phase(1)
    phase(2)
    processes._identity_pid_snapshot = set(processes._parents())
    phase(3)
    if root is not None:
        phase(4)
        # root is a newly spawned Popen owned by this harness invocation, so a
        # reused numeric PID must acquire its current creation identity.
        row = observe(int(root), None)
        print(json.dumps({"observation": row}), flush=True)
        if row["created"] is not None:
            records[int(root)] = row["created"]
        phase(5)
    phase(6)
    try:
        if data["mode"] == "capture":
            processes.capture_descendants(root, records)
        elif data["mode"] == "cleanup":
            for pid, expected in records.items():
                try:
                    terminate(pid, expected)
                except (OSError, subprocess.SubprocessError):
                    error = "cleanup_incomplete"
    except (OSError, subprocess.SubprocessError):
        error = "capture_incomplete"
    phase(7)
    phase(8)
    try:
        parents = processes._parents()
    except (OSError, subprocess.SubprocessError):
        parents = {}
    phase(9)
    phase(10)
    for pid, expected in records.items():
        if pid in original and original[pid] != expected:
            print(json.dumps({"observation": observe(pid, original[pid])}), flush=True)
        row = observe(pid, expected)
        row["parent_pid"] = parents.get(pid)
        print(json.dumps({"observation": row}), flush=True)
    print(json.dumps({"records": records, "error": error}), flush=True)
    phase(11)


def bounded_probe(records, root=None, mode="capture", timeout=1.0, trace=None, round_id=0, attempt=0, remaining_us=0):
    if not 0 < timeout <= 1:
        raise ValueError("invalid probe timeout")
    error, output, stderr_bytes = None, "", 0
    request = {"records": records, "root": root, "mode": mode}
    if trace is not None:
        request.update(trace=True, round_id=round_id, attempt=attempt)
    def parent_phase(number):
        if trace is not None:
            trace.add(round_id, attempt, 0, number, timeout_us=int(timeout * 1_000_000),
                      remaining_us=remaining_us, records_count=len(records),
                      stdout_bytes=_byte_count(output), stderr_bytes=stderr_bytes,
                      result=_PROBE_RESULTS.get(error, 7))
    parent_phase(1)
    try:
        result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--probe"], input=json.dumps(request), capture_output=True, text=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0, check=False)
        output = result.stdout
        stderr_bytes = _byte_count(result.stderr)
        if result.returncode:
            error = "probe_failed"
        parent_phase(2)
    except subprocess.TimeoutExpired as failure:
        output, error = failure.stdout or "", "probe_timeout"
        stderr_bytes = _byte_count(failure.stderr)
        parent_phase(3)
    except OSError:
        error = "probe_unavailable"
        parent_phase(4)
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    observations, updated = [], dict(records)
    helper_records, helper_bytes = 0, 0
    for line in output.splitlines():
        try:
            item = json.loads(line)
            if trace is not None and "probe_trace" in item:
                helper_records += 1
                helper_bytes += _byte_count(line) + 1
                row = item["probe_trace"]
                keys = {"v", "round_id", "attempt", "phase", "elapsed_us", "records_count"}
                valid = (set(item) == {"probe_trace"} and isinstance(row, dict) and set(row) == keys
                         and all(type(value) is int and 0 <= value < 2**63 for value in row.values())
                         and row["v"] == 1 and row["round_id"] == round_id and row["attempt"] == attempt
                         and 1 <= row["phase"] <= 11)
                if not valid:
                    trace.invalid += 1
                elif helper_records > 16 or helper_bytes > 4096:
                    trace.dropped += 1
                else:
                    trace.add(round_id, attempt, 1, row["phase"], elapsed_us=row["elapsed_us"], records_count=row["records_count"])
            if "observation" in item:
                row = item["observation"]
                if not isinstance(row["pid"], int) or row["state"] not in ("alive", "exited", "unknown"):
                    raise ValueError()
                row["name"] = safe_name(row.get("name", "unknown"))
                allowed = ("pid", "parent_pid", "created", "observed_at", "name", "state", "error", "error_code", "name_error", "exit_observed_at")
                observations.append({key: row[key] for key in allowed if key in row})
                if row["pid"] not in updated and row["state"] == "alive" and row.get("created"):
                    updated[row["pid"]] = row["created"]
            if "records" in item:
                updated.update({int(pid): created for pid, created in item["records"].items()})
                error = error or item.get("error")
        except (ValueError, KeyError, TypeError):
            error = error or "probe_invalid_response"
    seen = {row["pid"] for row in observations}
    if root is not None and root not in seen:
        updated.setdefault(root, None)
    for pid, expected in updated.items():
        if pid not in seen:
            observations.append({"pid": pid, "created": expected, "observed_at": timestamp(), "name": "unknown", "state": "unknown", "error": error or "not_observed"})
    parent_phase(5)
    return updated, observations, error


class ProcessDiagnostics:
    def __init__(self, trace=None):
        self.history = []
        self.trace = trace

    def capture(self, root, records):
        deadline = time.monotonic() + 5
        error = None
        round_id = self.trace.begin() if self.trace is not None else 0
        if self.trace is not None:
            self.trace.add(round_id, 0, 0, 10, records_count=len(records), remaining_us=5_000_000)
        for attempt in range(1, 4):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            options = {"timeout": min(1, remaining)}
            if self.trace is not None:
                options.update(trace=self.trace, round_id=round_id, attempt=attempt, remaining_us=max(0, int(remaining * 1_000_000)))
            updated, observations, error = bounded_probe(records, root, **options)
            records.update(updated)
            self.history.extend(observations)
            if not error and all(row["state"] != "unknown" for row in observations):
                if self.trace is not None:
                    self.trace.add(round_id, 0, 0, 11, records_count=len(records))
                return observations
        if self.trace is not None:
            self.trace.add(round_id, 0, 0, 11, records_count=len(records), result=_PROBE_RESULTS.get(error, 7) or 7)
            self.trace.failed(round_id)
        raise RuntimeError(error or "process_state_unknown")

    def save(self, path, records, reason):
        started = time.monotonic()
        if self.trace is None:
            updated, observations, error = bounded_probe(records)
        else:
            round_id = self.trace.begin()
            updated, observations, error = bounded_probe(records, trace=self.trace, round_id=round_id, attempt=1)
        self.history.extend(observations)
        payload = {"version": 1, "reason": reason, "observed_at": timestamp(), "probe_error": error, "probe_seconds": time.monotonic() - started, "observations": self.history, "known_records": updated}
        if self.trace is not None:
            payload["probe_trace"] = self.trace.snapshot()
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=True, indent=2), encoding="utf-8")
        os.replace(temporary, path)


if __name__ == "__main__":
    if sys.argv[1:] != ["--probe"]:
        raise SystemExit(2)
    _probe()
