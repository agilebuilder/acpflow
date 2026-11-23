"""Offline, data-only fixed guest image assembly; never executes archive content.

The explicit recipe and every source asset are trusted deployment inputs. This
helper produces an initramfs/manifest, never a qualification or execution permit.
It does not install packages, execute hooks, fetch URLs or copy host HOME files.
"""
import argparse
import gzip
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
import stat
import struct
import tarfile

LIMIT = 1024 * 1024 * 1024

def require(ok):
    if not ok:
        raise ValueError("invalid fixed image input")

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def reject_float(_):
    raise ValueError("integer metadata required")

def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()

def name(value):
    require(isinstance(value, str) and "\0" not in value and not value.startswith("/"))
    p = PurePosixPath(value)
    require(".." not in p.parts)
    return str(p).removeprefix("./")

def path(value):
    require(isinstance(value, str) and value.startswith("/") and not value.startswith("//") and "\0" not in value and len(value) <= 4096)
    require(value == "/" or all(p and p not in (".", "..") for p in value[1:].split("/")))
    return value[1:]

def elf(data, static=False):
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", data, 18)[0] == 183)
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(size == 56 and 0 < count <= 256 and offset + size * count <= len(data))
    for i in range(count):
        kind, flags, position, _, _, length, _, _ = struct.unpack_from("<IIQQQQQQ", data, offset + i * size)
        require(position + length <= len(data))
        if static:
            require(kind != 3)
        if static and kind == 1:
            require(flags & 3 != 3)

# Same reserved-name/prefix policy as the guest and Engine; independently
# checked across all three implementations. Only names, never values.
FORBIDDEN_ENV = {
    'ALLUSERSPROFILE',
    'APPDATA',
    'BASHOPTS',
    'BASH_ENV',
    'CDPATH',
    'COMSPEC',
    'ENV',
    'HOME',
    'HOMEDRIVE',
    'HOMEPATH',
    'HOMESHARE',
    'IFS',
    'JAVA_TOOL_OPTIONS',
    'JDK_JAVA_OPTIONS',
    'LOCALAPPDATA',
    'LOGNAME',
    'NODE_EXTRA_CA_CERTS',
    'NODE_ICU_DATA',
    'NODE_OPTIONS',
    'NODE_PATH',
    'NODE_REPL_HISTORY',
    'NODE_TLS_REJECT_UNAUTHORIZED',
    'NODE_V8_COVERAGE',
    'OLDPWD',
    'PATH',
    'PATHEXT',
    'PERL5LIB',
    'PERL5OPT',
    'PROGRAMDATA',
    'PROMPT',
    'PS1',
    'PS2',
    'PS4',
    'PSMODULEPATH',
    'PWD',
    'PYTHONBREAKPOINT',
    'PYTHONEXECUTABLE',
    'PYTHONHOME',
    'PYTHONINSPECT',
    'PYTHONIOENCODING',
    'PYTHONPATH',
    'PYTHONPLATLIBDIR',
    'PYTHONPYCACHEPREFIX',
    'PYTHONSTARTUP',
    'PYTHONUSERBASE',
    'PYTHONWARNINGS',
    'RUBYLIB',
    'RUBYOPT',
    'SHELL',
    'SHELLOPTS',
    'SYSTEMDRIVE',
    'SYSTEMROOT',
    'TEMP',
    'TMP',
    'USER',
    'USERNAME',
    'USERPROFILE',
    'WINDIR',
    '_JAVA_OPTIONS',
}
FORBIDDEN_PREFIXES = ('LD_', 'DYLD_', 'GIT_', 'SSH_', 'DOTNET_', 'COMPLUS_')

def valid_env(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Z_][A-Z0-9_]{0,127}", value) is not None and value not in FORBIDDEN_ENV and not value.startswith(FORBIDDEN_PREFIXES)

def assemble(recipe_file, output):
    require(not output.exists() and not output.is_symlink())
    raw = recipe_file.read_bytes()
    require(len(raw) <= 1024 * 1024)
    recipe = json.loads(raw, object_pairs_hook=unique, parse_float=reject_float, parse_constant=reject_float)
    require(set(recipe) == {"format", "base_rootfs", "bootstrap", "archives", "materialize", "command", "args", "allowed_env", "network"})
    require(recipe["format"] == "acpflow.vm-image-recipe/v1" and recipe["network"] in ("none", "user"))
    require(isinstance(recipe["args"], list) and len(recipe["args"]) <= 256 and all(isinstance(a, str) and "\0" not in a and len(a) <= 65536 for a in recipe["args"]))
    command = path(recipe["command"])
    env = recipe["allowed_env"]
    require(isinstance(env, list) and 1 <= len(env) <= 64 and all(valid_env(s) for s in env) and env == sorted(set(env)))
    require(isinstance(recipe["archives"], list) and len(recipe["archives"]) <= 64)
    require(isinstance(recipe["materialize"], list) and len(recipe["materialize"]) <= 256)
    handles = []
    sources = []
    entries = {}
    total = 0

    def asset(item):
        require(isinstance(item, dict) and set(item) == {"path", "bytes", "sha256"})
        require(type(item["bytes"]) is int and 0 < item["bytes"] <= LIMIT)
        require(isinstance(item["sha256"], str) and len(item["sha256"]) == 64 and all(c in "0123456789abcdef" for c in item["sha256"]))
        p = Path(item["path"])
        require(p.is_absolute() and not p.is_symlink())
        f = os.fdopen(os.open(p, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)), "rb")
        handles.append((p, f, os.fstat(f.fileno())))
        meta = handles[-1][2]
        require(stat.S_ISREG(meta.st_mode) and meta.st_size == item["bytes"])
        h = hashlib.sha256()
        while block := f.read(1024 * 1024):
            h.update(block)
        require(h.hexdigest() == item["sha256"])
        f.seek(0)
        sources.append(item)
        return f

    def insert(key, item):
        nonlocal total
        if key in (".", ""):
            return
        require(key != "TRAILER!!!")
        require(key not in entries or entries[key] == item or stat.S_ISDIR(entries[key][0]) and stat.S_ISDIR(item[0]))
        if key not in entries:
            total += len(item[1])
            require(total <= LIMIT and len(entries) < 65536)
            entries[key] = item

    def archive(item, prefix="", apk=False):
        f = asset(item)
        with tarfile.open(fileobj=f, mode="r:*", ignore_zeros=apk) as t:
            seen = set()
            for m in t:
                key = name(m.name)
                if apk and (key.startswith(".SIGN.") or key == ".PKGINFO" or key.startswith(".pre-") or key.startswith(".post-")):
                    continue
                require(key not in seen)
                seen.add(key)
                key = name(str(PurePosixPath(prefix) / key)) if prefix else key
                require(m.size <= LIMIT)
                if m.isdir():
                    entry = (stat.S_IFDIR | (m.mode & 0o1777), b"", 0, 0)
                elif m.isfile():
                    body = t.extractfile(m).read()
                    require(len(body) == m.size)
                    entry = (stat.S_IFREG | (m.mode & 0o755), body, 0, 0)
                elif m.issym():
                    require("\0" not in m.linkname)
                    entry = (stat.S_IFLNK | 0o777, m.linkname.encode(), 0, 0)
                elif m.islnk():
                    target = name(m.linkname)
                    target = name(str(PurePosixPath(prefix) / target)) if prefix else target
                    require(target in entries and stat.S_ISREG(entries[target][0]))
                    entry = entries[target]
                else:
                    raise ValueError("unexpected image archive entry")
                insert(key, entry)

    def resolve(key):
        seen = set()
        while True:
            require(key not in seen and key in entries)
            seen.add(key)
            entry = entries[key]
            if not stat.S_ISLNK(entry[0]):
                require(stat.S_ISREG(entry[0]))
                return entry
            target = entry[1].decode()
            parts = [] if target.startswith("/") else list(PurePosixPath(key).parent.parts)
            for part in PurePosixPath(target).parts:
                if part in ("/", "."):
                    continue
                if part == "..":
                    require(bool(parts))
                    parts.pop()
                else:
                    parts.append(part)
            key = "/".join(parts)

    try:
        archive(recipe["base_rootfs"])
        for spec in recipe["archives"]:
            require(set(spec) == {"asset", "prefix", "kind"} and spec["kind"] in ("tar", "apk"))
            prefix = name(spec["prefix"]) if spec["prefix"] else ""
            archive(spec["asset"], prefix, spec["kind"] == "apk")
        bootstrap = asset(recipe["bootstrap"]).read()
        elf(bootstrap, static=True)
        entries["init"] = (stat.S_IFREG | 0o755, bootstrap, 0, 0)
        for absolute in recipe["materialize"]:
            key = path(absolute)
            entries[key] = resolve(key)
        require(command in entries and stat.S_ISREG(entries[command][0]) and entries[command][0] & 0o111)
        elf(entries[command][1])
        # Fixed public guest configuration; never read the builder's host files.
        fixed = {
            "etc/acpflow-guest/image-mode": b"linux-aarch64/initramfs-v1\n",
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:agent:/workspace:/bin/sh\n",
            "etc/group": b"root:x:0:\nagent:x:1000:\n",
            "etc/resolv.conf": b"nameserver 10.0.2.3\n",
        }
        for key, body in fixed.items():
            entries[key] = (stat.S_IFREG | 0o644, body, 0, 0)
        entries["dev/console"] = (stat.S_IFCHR | 0o600, b"", 5, 1)
        entries["dev/null"] = (stat.S_IFCHR | 0o666, b"", 1, 3)
        entries["dev/zero"] = (stat.S_IFCHR | 0o666, b"", 1, 5)
        require("workspace" not in entries)  # PID1 creates fresh scratch itself.
        # Every parent of a regular asset must be an actual private image dir.
        for key in list(entries):
            for parent in reversed(PurePosixPath(key).parents):
                n = str(parent)
                if n == ".":
                    continue
                if n not in entries:
                    entries[n] = (stat.S_IFDIR | 0o755, b"", 0, 0)
                require(stat.S_ISDIR(entries[n][0]))
                if stat.S_ISREG(entries[key][0]):
                    mode, body, major, minor = entries[n]
                    entries[n] = (mode & ~0o022, body, major, minor)
        require("etc/acpflow-guest/manifest.json" not in entries)
        def public_asset(key, item):
            return {"path": "/" + key, "bytes": len(item[1]), "sha256": hashlib.sha256(item[1]).hexdigest(), "executable": bool(item[0] & 0o111)}
        manifest = {
            "format": "acpflow.vm-guest-manifest/v1", "guest_abi": "linux-aarch64", "protocol": "agent-guest-v1",
            "bootstrap": public_asset("init", entries["init"]), "command": recipe["command"], "args": recipe["args"],
            "allowed_env": env, "network": recipe["network"],
            "files": [public_asset(k, v) for k, v in sorted(entries.items()) if stat.S_ISREG(v[0]) and k != "init"],
        }
        data = canonical(manifest)
        require(len(data) <= 1024 * 1024)
        entries["etc/acpflow-guest/manifest.json"] = (stat.S_IFREG | 0o644, data, 0, 0)
        for p, f, original in handles:
            current = os.stat(p, follow_symlinks=False)
            require((current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) == (original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns))
            require(os.fstat(f.fileno()).st_size == original.st_size)
        output.mkdir(mode=0o700)
        (output / "manifest.json").write_bytes(data)
        image = output / "guest-initramfs.cpio.gz"
        with image.open("xb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as stream:
            position = 0
            def emit(body):
                nonlocal position
                stream.write(body)
                position += len(body)
            def put(inode, key, item):
                mode, body, major, minor = item
                encoded = key.encode() + b"\0"
                fields = [inode, mode, 0, 0, 1, 0, len(body), 0, 0, major, minor, len(encoded), 0]
                emit(b"070701" + b"".join(("%08x" % n).encode() for n in fields))
                emit(encoded)
                emit(b"\0" * (-position % 4))
                emit(body)
                emit(b"\0" * (-position % 4))
            for i, (key, item) in enumerate(sorted(entries.items()), 1):
                put(i, key, item)
            put(len(entries) + 1, "TRAILER!!!", (0, b"", 0, 0))
            emit(b"\0" * (-position % 512))
        report = {"scope": "offline assembly only; no VM/Runtime execution or qualification", "source_assets": sources,
                  "manifest_sha256": hashlib.sha256(data).hexdigest(), "bootstrap_sha256": hashlib.sha256(bootstrap).hexdigest(),
                  "image_bytes": image.stat().st_size, "entries": len(entries)}
        h = hashlib.sha256()
        with image.open("rb") as f:
            while block := f.read(1024 * 1024):
                h.update(block)
        report["image_sha256"] = h.hexdigest()
        (output / "assembly.json").write_bytes(canonical(report) + b"\n")
        return report
    finally:
        for _, handle, _ in handles:
            handle.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recipe", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(assemble(args.recipe, args.out)))
