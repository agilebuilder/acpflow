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
    },
    "cf5938febfa896577ea543346f706b5e91e5b31b": {
        "tree": "ea33cebbbe6193df1934ff7ac21d83369e1c393e",
        "inventory_blob": "4d3b139f68263c5f15f7c1457c3d68cbe02f9eef",
        "inventory_sha256": "e501fb0c4b79eae62097538d64dec8fd5d93ad56a1fe51344b82ef84673ab746",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "a394ef0eeaa31743b4cec2b40bdbf023ba7ff50d": {
        "tree": "38f610f4148c34c466a24cf0d1760f8e813d75b5",
        "inventory_blob": "14bed7545283e36d75484fe8944dbd73856d83f0",
        "inventory_sha256": "2d500abdf1fb389be1553b1431a1127a2b8050bb5e9e247c17fb32dcf464a484",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "476829f43ab4ce693abd43a4f5b38344162fb7ff": {
        "tree": "d31e706846ebb1a5366b98dfd76c3240d533f4b0",
        "inventory_blob": "14bed7545283e36d75484fe8944dbd73856d83f0",
        "inventory_sha256": "2d500abdf1fb389be1553b1431a1127a2b8050bb5e9e247c17fb32dcf464a484",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "28f278a92a75b98d0fb581dadfcd67658eb38813": {
        "tree": "d8dd97cd84a527b5c7919e54e7ab3186b95ed9ff",
        "inventory_blob": "14bed7545283e36d75484fe8944dbd73856d83f0",
        "inventory_sha256": "2d500abdf1fb389be1553b1431a1127a2b8050bb5e9e247c17fb32dcf464a484",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "28467ac2fda5343aa8e6039d61a78bd77c2bb604": {
        "tree": "02fd7f351d2f6a2604905423c91cf876d485c5a2",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "1ac8250c5a7056cad1d77da0f77b920dcfa6342b": {
        "tree": "417995f8f89b37c2b7293aae0c3d8db698c196f3",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "8aebbbb4a7fc48516e2c2f49078785952abf3d53": {
        "tree": "0bd46d7fcbebb71727212aa4a9515562fdbbb214",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "1e2f60483e7ccf08311801026fad05948e944534": {
        "tree": "2253caa8be504a7fb4f14daed956e2a81f7b5ec9",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "53ee1b70c31ad0c14cde263ba341015bc133a922": {
        "tree": "68cee78998a39578148ea67140dea4355b2de56f",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "b94359e403d1d247f1dc10147a654b884bcc9edc": {
        "tree": "b170bc0f911aec903000d3938a310a2db82e913e",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "bf20bfce4db9a321fa45db11b7c03099d12ab9eb": {
        "tree": "b05e890feedcb38e8e870394d3571e00e038a10c",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "60a4e8ac61d052668131ca694a6c59a947d78590": {
        "tree": "904b1f3d572392f273e370f75c72b39d35783246",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "7ebc104fa43696a5b1dcf920b20f2f3160850f2c": {
        "tree": "3dc95eb8ec0b27b186b78c29eb3929dcc549486f",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "4782471b425a29687b7d39211be4bf7036ab0764": {
        "tree": "64a1ceaa6e59629fb07d5c5e67571d5e2d430914",
        "inventory_blob": "dd90af6313781662bf11b49ccde827e118612fe1",
        "inventory_sha256": "6c9cf95da291fe7b106376d1092c035d2bd129247d7968bad6ec2f167633a37b",
        "additions": {
            "src/agent_process/macos_files_independent_tests.rs": {
                "mode": "100644",
                "blob": "236c07d42436aba15b3b748a2d608806f098bf71",
                "bytes": 3526,
                "sha256": "8b4a840b1235b0c041f11d544eed1afc6e05bd72c45c09c0d6bc61a0b16064f3"
            }
        }
    },
    "fc01ba17666fbe8fc451e550fbeb836cee776c7c": {
        "tree": "4a66a6b0596548d0778cf49b233b682a351b8bab",
        "inventory_blob": "852b3d91725b3a28a4690750daa074dc463fb7df",
        "inventory_sha256": "6896b726ccfac05bd8fd2fd74ed9a41927020ff52a81652271431d46b2566022",
        "additions": {
            "src/metering_population_checks.rs": {
                "mode": "100644",
                "blob": "e1204cd1313f76ce447baad37b732161588d6017",
                "bytes": 3420,
                "sha256": "f1cab112855da49df15c02e36f04bdd4897c2e2d7f6fec3899eef10e870a5b03"
            }
        }
    },
    "f2d7efafe4c37cacb0be0c05e14f5ef429dce890": {
        "tree": "9d330d3b8e2fc6a5bf849d6459d7575cb209c70e",
        "inventory_blob": "ad499686e9c781a8080fae5b8902585f5ec85b52",
        "inventory_sha256": "798dc2dd63e49e19b653aaa01b05f7dad5a26fbfb53a47b9a7c1d92fada32ef1",
        "additions": {
            "tests/macos_system_exec.rs": {
                "mode": "100644",
                "blob": "90937621ab4e88d7588db6f8af4e88f5cbc70947",
                "bytes": 666,
                "sha256": "c5b9ae640ff22f90158f78cd4a0ae822e73966fd9df2aa3dc4a38a241f63c1bc"
            }
        }
    },
    "e96a9b2cab837af226d6fa4a6f83f6189798a006": {
        "tree": "180222c299c4788e63d1a5ecd963c04965395698",
        "inventory_blob": "ad499686e9c781a8080fae5b8902585f5ec85b52",
        "inventory_sha256": "798dc2dd63e49e19b653aaa01b05f7dad5a26fbfb53a47b9a7c1d92fada32ef1",
        "additions": {
            "tests/macos_system_exec.rs": {
                "mode": "100644",
                "blob": "90937621ab4e88d7588db6f8af4e88f5cbc70947",
                "bytes": 666,
                "sha256": "c5b9ae640ff22f90158f78cd4a0ae822e73966fd9df2aa3dc4a38a241f63c1bc"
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
