"""Public source boundary and crate inventory gate; Python standard library only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


# Exact, independently reviewed inventory backfills for unpublished checkpoints.
# Content/mode/path scans still inspect every original object; no refs are removed.
CHECKPOINT_INVENTORY_BACKFILLS = {
    "d1c3b7933518fc6102001a45b961b8c2472cf290": {
        "tree": "8f4cc264da269ff462bb2dea97cca6263e06495d",
        "inventory_blob": "952fd87a3f61cf8f65ee088a664c586a5a3f230d",
        "inventory_sha256": "68b7ed7cb24cb2277f76799ac5ab2e4cd0f34e4f548d4d4af798809a716ef472",
        "additions": {
            "tests/support/m3_cleanup_code_proof_independent.rs": {
                "mode": "100644",
                "blob": "bdb391ae932516d375ad2282f66e5bf2659892c3",
                "bytes": 26579,
                "sha256": "8e4d3ed039ba87cced131d2f13f2c72156f4df9fd771b05faa73f743586abaaf"
            }
        }
    },
    "dd7792b22101796a861de9d9b299544ccf0eaa28": {
        "tree": "0f1d1272d1068d6a1465acf9a02c6c8b963df0c1",
        "inventory_blob": "b8ad0734a8405522ad74d5241d7c6a6c2d2886d9",
        "inventory_sha256": "87044f40f36bf72849c89676b270019d1d6eebf6780a66d78bca122b7b689975",
        "additions": {
            "tests/support/m3_cleanup_code_proof_independent.rs": {
                "mode": "100644",
                "blob": "bdb391ae932516d375ad2282f66e5bf2659892c3",
                "bytes": 26579,
                "sha256": "8e4d3ed039ba87cced131d2f13f2c72156f4df9fd771b05faa73f743586abaaf"
            },
            "tests/support/m3_combined_code_stop_independent.rs": {
                "mode": "100644",
                "blob": "dab340c7c8680b2fc4045ef6268b014d75bbf621",
                "bytes": 10532,
                "sha256": "0fea0a8f7767bfb12bd0386588da4f70ba77de9385e7119f9da8438828a10d64"
            }
        }
    },
    "5c5eb8fc83c8f18a7000408c8eef49d08b9311f4": {
        "tree": "bd02ff90b9e2a22cfebd288f3e69ad04926533c6",
        "inventory_blob": "b8ad0734a8405522ad74d5241d7c6a6c2d2886d9",
        "inventory_sha256": "87044f40f36bf72849c89676b270019d1d6eebf6780a66d78bca122b7b689975",
        "additions": {
            "tests/support/m3_cleanup_code_proof_independent.rs": {
                "mode": "100644",
                "blob": "bdb391ae932516d375ad2282f66e5bf2659892c3",
                "bytes": 26579,
                "sha256": "8e4d3ed039ba87cced131d2f13f2c72156f4df9fd771b05faa73f743586abaaf"
            },
            "tests/support/m3_combined_code_stop_independent.rs": {
                "mode": "100644",
                "blob": "dab340c7c8680b2fc4045ef6268b014d75bbf621",
                "bytes": 10532,
                "sha256": "0fea0a8f7767bfb12bd0386588da4f70ba77de9385e7119f9da8438828a10d64"
            }
        }
    },
    "9bca956e20c65503b1b8682ceca081ab22429a8f": {
        "tree": "75a4d738708f6a8f8e1db854c47833ee7dd16563",
        "inventory_blob": "b8ad0734a8405522ad74d5241d7c6a6c2d2886d9",
        "inventory_sha256": "87044f40f36bf72849c89676b270019d1d6eebf6780a66d78bca122b7b689975",
        "additions": {
            "tests/support/m3_cleanup_code_proof_independent.rs": {
                "mode": "100644",
                "blob": "bdb391ae932516d375ad2282f66e5bf2659892c3",
                "bytes": 26579,
                "sha256": "8e4d3ed039ba87cced131d2f13f2c72156f4df9fd771b05faa73f743586abaaf"
            },
            "tests/support/m3_combined_code_stop_independent.rs": {
                "mode": "100644",
                "blob": "dab340c7c8680b2fc4045ef6268b014d75bbf621",
                "bytes": 10532,
                "sha256": "0fea0a8f7767bfb12bd0386588da4f70ba77de9385e7119f9da8438828a10d64"
            }
        }
    }
}


def checkpoint_inventory_additions(commit, tree, inventory_blob, inventory_raw, entries, read_blob):
    """Return exact reviewed additions, or None on a mismatched pinned identity."""
    pin = CHECKPOINT_INVENTORY_BACKFILLS[commit]
    if (tree != pin["tree"] or inventory_blob != pin["inventory_blob"]
            or hashlib.sha256(inventory_raw).hexdigest() != pin["inventory_sha256"]):
        return None
    additions = set()
    for name, expected in pin["additions"].items():
        if entries.get(name) != (expected["mode"], "blob", expected["blob"]):
            return None
        data = read_blob(expected["blob"])
        if len(data) != expected["bytes"] or hashlib.sha256(data).hexdigest() != expected["sha256"]:
            return None
        additions.add(name)
    return additions


def command(*args):
    return subprocess.check_output(args, cwd=Path(__file__).resolve().parents[1])


def check():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-crate", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "scripts/public-files.json").read_text(encoding="utf-8"))
    files = command("git", "ls-files", "--cached", "--others", "--exclude-standard", "-z").decode().split("\0")
    files = sorted(set(p for p in files if p))
    errors = []
    allowed = set(policy["files"])
    private_prefixes = ("docs/" + "archive/", "docs/" + "verify/", "ee/")
    if set(files) != allowed:
        errors.append({"inventory_missing": sorted(allowed-set(files)), "inventory_extra": sorted(set(files)-allowed)})
    rules = {
        "local-state": re.compile(r"\.local[/\\]"),
        "private-machine-path": re.compile(r"(?i)\b[A-Z]:[/\\](?:Products|Users)[/\\]"),
        "credential": re.compile(r"(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|sk-(?:ant-)?[A-Za-z0-9_-]{24,})"),
        "private-key": re.compile(r"^\s*-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", re.MULTILINE),
        "private-link": re.compile(r"\]\((?:\.\./){2,}docs/"),
        "internal-report": re.compile(r"m2-phase-[0-9][A-Za-z0-9_.-]*\.md"),
        "private-record-reference": re.compile(r"(?:docs/(?:verification[-]archive|archive|verify)|experiments|verification[-]archive)[/\\]"),
        "internal-closure-report": re.compile(r"closure[-]assessment[A-Za-z0-9_.-]*[.]md"),
    }
    exemptions = {(x["path"], x["rule"], x["line_sha256"]) for x in policy.get("synthetic_exemptions", [])}
    # Public history is part of the boundary: deleting a secret in a later commit is insufficient.
    commits = command("git", "rev-list", "--all").decode().splitlines()
    # These already-published imports predate the inventory file. Pin the
    # complete tree as well as the commit; all other history scans still apply.
    legacy_inventory_trees = {
        "91ff16db4ae6664cef497169ccfae26984394c12": "c4eefc320b5bf99f0139489e141e078f0afb965d",
        "a70593464ad7b15ed32d94b61b5aabea61c88c4f": "ddce11b934a024878d3b74569e3c36092b95f76a",
        "1b3a4edd76b7b568ce404c8adab7ffcceb6cf438": "7de0674d78333a76e7f7fa19d896eb992201b62e",
    }
    seen = set()
    for commit in commits:
        message = command("git", "show", "-s", "--format=%an%n%ae%n%cn%n%ce%n%B", commit).decode()
        for label, rule in rules.items():
            if rule.search(message):
                errors.append({"commit": commit, "rule": label})
        tree = command("git", "ls-tree", "-rz", commit).decode().split("\0")
        history_files = set()
        history_policy = None
        history_policy_blob = None
        history_policy_raw = None
        history_entries = {}
        for entry in tree:
            if not entry:
                continue
            info, name = entry.split("\t", 1)
            mode, kind, blob = info.split()
            history_files.add(name)
            history_entries[name] = (mode, kind, blob)
            for label, rule in rules.items():
                if rule.search(name):
                    errors.append({"commit": commit, "path": name, "rule": label})
            if name == "scripts/public-files.json" and kind == "blob":
                try:
                    history_policy_blob = blob
                    history_policy_raw = command("git", "cat-file", "blob", blob)
                    history_policy = json.loads(history_policy_raw)
                except (ValueError, UnicodeDecodeError):
                    errors.append({"commit": commit, "invalid_history_inventory": True})
            if mode not in ("100644", "100755") or name.startswith(private_prefixes):
                errors.append({"commit": commit, "invalid_history_path": name})
            if blob in seen or kind != "blob":
                continue
            seen.add(blob)
            data = command("git", "cat-file", "blob", blob)
            for line in data.decode("utf-8").splitlines():
                for label, rule in rules.items():
                    key = (name, label, hashlib.sha256(line.encode()).hexdigest())
                    if rule.search(line) and key not in exemptions:
                        errors.append({"commit": commit, "path": name, "rule": label})
        if not isinstance(history_policy, dict) or not isinstance(history_policy.get("files"), list):
            actual_tree = command("git", "rev-parse", commit + "^{tree}").decode().strip()
            if history_policy is not None or legacy_inventory_trees.get(commit) != actual_tree:
                errors.append({"commit": commit, "missing_history_inventory": True})
        else:
            effective = set(history_policy["files"])
            if commit in CHECKPOINT_INVENTORY_BACKFILLS:
                additions = checkpoint_inventory_additions(
                    commit, command("git", "rev-parse", commit + "^{tree}").decode().strip(),
                    history_policy_blob, history_policy_raw, history_entries,
                    lambda oid: command("git", "cat-file", "blob", oid))
                if additions is None:
                    errors.append({"commit": commit, "invalid_checkpoint_inventory_backfill": True})
                else:
                    effective.update(additions)
            if history_files != effective:
                errors.append({"commit": commit, "history_inventory_missing": sorted(effective-history_files),
                               "history_inventory_extra": sorted(history_files-effective)})
    manifest = []
    for name in files:
        path = root / name
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()) or not path.is_file() or not path.resolve().is_relative_to(root):
            errors.append({"invalid_file": name})
            continue
        if name.startswith(private_prefixes) or name in (".env",):
            errors.append({"private_boundary": name})
        data = path.read_bytes()
        manifest.append({"path": name, "sha256": hashlib.sha256(data).hexdigest()})
        try:
            lines = data.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            errors.append({"non_text_file": name})
            continue
        for number, line in enumerate(lines, 1):
            for label, rule in rules.items():
                if rule.search(line):
                    key = (name, label, hashlib.sha256(line.encode()).hexdigest())
                    if key not in exemptions:
                        # Report locations only, never potentially secret content.
                        errors.append({"path": name, "line": number, "rule": label})
        if path.suffix == ".md":
            for link in re.findall(r"\]\(([^)\s]+)(?:\s+[^)]*)?\)", data.decode("utf-8")):
                if ":" in link or link.startswith("#"):
                    continue
                target = (path.parent / link.split("#")[0]).resolve()
                if not target.is_relative_to(root) or not target.exists():
                    errors.append({"path": name, "broken_link": link})
    crate = []
    if not args.skip_crate:
        crate = [p.replace("\\", "/") for p in command("cargo", "package", "--list", "--locked", "--allow-dirty").decode().splitlines()]
        for name in crate:
            if name not in allowed and name not in ("Cargo.toml.orig", ".cargo_vcs_info.json"):
                errors.append({"unreviewed_crate_file": name})
        metadata = json.loads(command("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))
        package = next(p for p in metadata["packages"] if p["name"] == "acpflow")
        if (package["publish"] != [] or package["repository"] != "https://github.com/agilebuilder/acpflow"
                or package["homepage"] != package["repository"] or package["license"] != "Apache-2.0"):
            errors.append({"invalid_package_metadata": True})
    print(json.dumps({"source_files": len(files), "history_commits": len(commits), "history_blobs": len(seen), "crate_files": len(crate), "errors": errors,
                      "manifest_sha256": hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()}, indent=2))
    raise SystemExit(1 if errors else 0)


if __name__ == "__main__":
    check()
