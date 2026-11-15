"""Observe owned process trees without reading command lines or environments."""
import ctypes
import os
from pathlib import Path
import subprocess
import time

# Only the isolated diagnostics worker sets this once for one bounded sample.
# Absence checks for ERROR_INVALID_PARAMETER can share its PID inventory;
# access-denied and other API failures still require fresh evidence or unknown.
_identity_pid_snapshot = None


def _windows():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel.WaitForSingleObject.restype = ctypes.c_uint32
    kernel.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.c_void_p] * 4
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    return kernel


def identity(pid):
    """Creation identity prevents an unrelated reused PID being called a leak."""
    if os.name == "nt":
        kernel = _windows()
        for attempt in range(6):
            handle = kernel.OpenProcess(0x1000 | 0x100000, False, pid)
            if handle:
                break
            error = ctypes.get_last_error()
            if error != 5:
                # Only a corroborated invalid-PID result proves absence. Resource
                # exhaustion and all other API failures leave identity unknown.
                if error == 87:
                    inventory = _identity_pid_snapshot if _identity_pid_snapshot is not None else _parents()
                    if pid not in inventory:
                        return None
                    # It may have exited after this sample's inventory. Refresh
                    # only this race, not every already-absent historical PID.
                    if _identity_pid_snapshot is not None and pid not in _parents():
                        return None
                raise OSError(error, "process identity unavailable")
            # A snapshot candidate can exit before OpenProcess. Do not turn
            # denied access into an exit: confirm absence in a fresh snapshot.
            if pid not in _parents():
                return None
            if attempt == 5:
                raise PermissionError(5, "process identity unavailable")
            time.sleep(0.02)
        try:
            # Exit code 259 is also a legal application result. Only the
            # process object's signal state distinguishes completion reliably.
            state = kernel.WaitForSingleObject(handle, 0)
            if state == 0:
                return None
            if state != 258:
                raise OSError(f"cannot read process completion state: PID {pid}")
            times = [ctypes.c_uint64() for _ in range(4)]
            if not kernel.GetProcessTimes(handle, *[ctypes.byref(item) for item in times]):
                raise OSError("cannot read process creation time")
            return "win32:" + str(times[0].value)
        finally:
            kernel.CloseHandle(handle)
    stat = Path("/proc") / str(pid) / "stat"
    if Path("/proc").is_dir():
        try:
            return "proc:" + stat.read_bytes().rsplit(b")", 1)[1].split()[19].decode("ascii")
        except (FileNotFoundError, ProcessLookupError):
            return None
    result = subprocess.run(["ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True, check=False, timeout=1)
    if result.returncode == 0 and result.stdout.strip():
        return "ps:" + result.stdout.strip()
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return None
    raise OSError("process identity unavailable")


def _windows_cim_birth(pid):
    """Read only creation time when a protected process rejects OpenProcess."""
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        return None
    shell = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    query = ("$ErrorActionPreference='Stop';"
             f"$p=Get-CimInstance Win32_Process -Filter 'ProcessId = {int(pid)}' -Property CreationDate;"
             "if($null -ne $p){$p.CreationDate.ToFileTimeUtc()}")
    try:
        result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", query],
                                capture_output=True, text=True, timeout=1,
                                creationflags=subprocess.CREATE_NO_WINDOW, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = result.stdout.strip()
    return int(value) if result.returncode == 0 and value.isdecimal() else None


def alive(pid, expected=None):
    try:
        current = identity(pid)
    except PermissionError:
        if os.name == "nt" and expected is not None and expected.startswith("win32:"):
            birth = _windows_cim_birth(pid)
            # CIM timestamps have microsecond precision; near matches remain
            # unknown. A different generation is not the recorded process.
            if birth is not None and abs(birth - int(expected.split(":", 1)[1])) > 10:
                return False
        raise
    return current is not None and (expected is None or current == expected)


def _parents():
    if os.name == "nt":
        class Entry(ctypes.Structure):
            _fields_ = [("size", ctypes.c_uint32), ("usage", ctypes.c_uint32),
                        ("pid", ctypes.c_uint32), ("heap", ctypes.c_size_t),
                        ("module", ctypes.c_uint32), ("threads", ctypes.c_uint32),
                        ("parent", ctypes.c_uint32), ("priority", ctypes.c_int32),
                        ("flags", ctypes.c_uint32), ("name", ctypes.c_wchar * 260)]
        kernel = _windows()
        kernel.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        kernel.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        kernel.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(Entry)]
        kernel.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(Entry)]
        handle = kernel.CreateToolhelp32Snapshot(2, 0)
        if handle == ctypes.c_void_p(-1).value:
            raise OSError("cannot observe process tree")
        entry = Entry()
        entry.size = ctypes.sizeof(entry)
        result = {}
        try:
            more = kernel.Process32FirstW(handle, ctypes.byref(entry))
            while more:
                result[entry.pid] = entry.parent
                more = kernel.Process32NextW(handle, ctypes.byref(entry))
        finally:
            kernel.CloseHandle(handle)
        return result
    if Path("/proc").is_dir():
        result = {}
        for directory in Path("/proc").iterdir():
            if directory.name.isdigit():
                try:
                    fields = (directory / "stat").read_bytes().rsplit(b")", 1)[1].split()
                    result[int(directory.name)] = int(fields[1])
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    continue
        return result
    rows = subprocess.check_output(["ps", "-axo", "pid=,ppid="], text=True, timeout=1)
    return {int(pid): int(parent) for pid, parent in (line.split() for line in rows.splitlines() if line.strip())}


def capture_descendants(root_pid, records):
    parents = _parents()
    known = {pid: created for pid, created in records.items() if alive(pid, created)}
    if root_pid is not None:
        created = identity(root_pid)
        if created is not None:
            known[root_pid] = created
    while True:
        children = {}
        for pid, parent in parents.items():
            if parent not in known or pid in known or not alive(parent, known[parent]):
                continue
            try:
                created = identity(pid)
            except PermissionError:
                if os.name == "nt" and known[parent].startswith("win32:"):
                    birth = _windows_cim_birth(pid)
                    if birth is not None and birth + 10 < int(known[parent].split(":", 1)[1]):
                        # Old protected orphan: its numeric parent PID was
                        # reused. Never ignore an unreadable genuine child.
                        continue
                raise
            if created is None:
                continue
            # Windows preserves the original numeric parent PID after exit.
            # Reject older orphan processes attached to a reused parent number.
            if created.split(":", 1)[0] == known[parent].split(":", 1)[0] and created.startswith(("win32:", "proc:")):
                if int(created.split(":", 1)[1]) < int(known[parent].split(":", 1)[1]):
                    continue
            children[pid] = created
        if not children:
            break
        known.update(children)
        records.update(children)


def remaining(records):
    return sorted(pid for pid, created in records.items() if alive(pid, created))
