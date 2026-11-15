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
    processes._identity_pid_snapshot = set(processes._parents())
    if root is not None:
        # root is a newly spawned Popen owned by this harness invocation, so a
        # reused numeric PID must acquire its current creation identity.
        row = observe(int(root), None)
        print(json.dumps({"observation": row}), flush=True)
        if row["created"] is not None:
            records[int(root)] = row["created"]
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
    try:
        parents = processes._parents()
    except (OSError, subprocess.SubprocessError):
        parents = {}
    for pid, expected in records.items():
        if pid in original and original[pid] != expected:
            print(json.dumps({"observation": observe(pid, original[pid])}), flush=True)
        row = observe(pid, expected)
        row["parent_pid"] = parents.get(pid)
        print(json.dumps({"observation": row}), flush=True)
    print(json.dumps({"records": records, "error": error}), flush=True)


def bounded_probe(records, root=None, mode="capture", timeout=1.0):
    if not 0 < timeout <= 1:
        raise ValueError("invalid probe timeout")
    error, output = None, ""
    try:
        result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--probe"], input=json.dumps({"records": records, "root": root, "mode": mode}), capture_output=True, text=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0, check=False)
        output = result.stdout
        if result.returncode:
            error = "probe_failed"
    except subprocess.TimeoutExpired as failure:
        output, error = failure.stdout or "", "probe_timeout"
    except OSError:
        error = "probe_unavailable"
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    observations, updated = [], dict(records)
    for line in output.splitlines():
        try:
            item = json.loads(line)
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
    return updated, observations, error


class ProcessDiagnostics:
    def __init__(self):
        self.history = []

    def capture(self, root, records):
        deadline = time.monotonic() + 5
        for _ in range(3):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            updated, observations, error = bounded_probe(records, root, timeout=min(1, remaining))
            records.update(updated)
            self.history.extend(observations)
            if not error and all(row["state"] != "unknown" for row in observations):
                return observations
        raise RuntimeError(error or "process_state_unknown")

    def save(self, path, records, reason):
        started = time.monotonic()
        updated, observations, error = bounded_probe(records)
        self.history.extend(observations)
        payload = {"version": 1, "reason": reason, "observed_at": timestamp(), "probe_error": error, "probe_seconds": time.monotonic() - started, "observations": self.history, "known_records": updated}
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=True, indent=2), encoding="utf-8")
        os.replace(temporary, path)


if __name__ == "__main__":
    if sys.argv[1:] != ["--probe"]:
        raise SystemExit(2)
    _probe()
