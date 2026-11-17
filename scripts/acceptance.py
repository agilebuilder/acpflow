#!/usr/bin/env python3
"""Real-runtime M1 acceptance. Python standard library only; no protocol code."""
import argparse
from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import time
from diagnostics import ProcessDiagnostics, ProbeTrace, bounded_probe


class Acceptance:
    def __init__(self, args):
        if not __debug__:
            raise ValueError("Python optimization disables acceptance checks; run without -O/-OO and PYTHONOPTIMIZE")
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise ValueError("--timeout must be finite and greater than zero")
        self.args = args
        source_binary = args.binary.resolve(strict=True)
        runtime = args.runtimes.resolve(strict=True)
        self.root = args.out.resolve()
        self.root.mkdir(parents=True, exist_ok=False)
        (self.root / "bin").mkdir()
        self.binary = self.root / "bin" / source_binary.name
        shutil.copy2(source_binary, self.binary)
        self.binary_hash = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.source = Path(__file__).resolve().parents[1] / "examples" / "scenario-a"
        self.definition = self.root / "definition"
        shutil.copytree(self.source, self.definition)
        shutil.copyfile(runtime, self.definition / "runtimes.yaml")
        self.db = self.root / "state.db"
        self.cases = []
        self.owned = {}
        self.diagnostics = ProcessDiagnostics(trace=ProbeTrace())
        (self.root / "logs").mkdir()

    def events(self, ident):
        with closing(sqlite3.connect(self.db, timeout=10)) as db:
            rows = db.execute("SELECT seq,event_id,prev_hash,hash,kind,payload,node_instance_id FROM event_log WHERE flow_instance_id=? ORDER BY seq", (ident,)).fetchall()
        return [{"seq": r[0], "event_id": r[1], "prev_hash": r[2], "hash": r[3], "kind": r[4], "payload": json.loads(r[5]), "node": r[6]} for r in rows]

    def command(self, ident, ready=True):
        work = self.root / "work" / ident
        shutil.copytree(self.source / "workspace", work)
        return [str(self.binary), "run", str(self.definition / "flow.yaml"), "--input", str(self.definition / ("input-ready.json" if ready else "input-reject.json")), "--db", str(self.db), "--id", ident, "--workspace", str(work), "--events", str(self.root / "events.jsonl"), "--output", str(self.root / (ident + "-output.json"))]

    def run(self, command, label, pause=None):
        env = os.environ.copy()
        env.pop("ACPFLOW_TEST_PAUSE", None)
        env.pop("ACPFLOW_TEST_MARKER", None)
        marker = self.root / (label + ".paused")
        if pause:
            env.update(ACPFLOW_TEST_PAUSE=pause, ACPFLOW_TEST_MARKER=str(marker))
        log = (self.root / "logs" / (label + ".jsonl")).open("w", encoding="utf-8")
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env)
        ident = command[command.index("--id") + 1] if "--id" in command else label
        records = self.owned.setdefault(ident, {})
        deadline = time.monotonic() + self.args.timeout
        try:
            if pause:
                while not marker.exists():
                    self.diagnostics.capture(process.pid, records)
                    if process.poll() is not None:
                        raise AssertionError("engine exited before fault boundary: " + label)
                    if time.monotonic() >= deadline:
                        raise TimeoutError("fault marker not reached; use a test-hooks binary")
                    time.sleep(0.02)
                return process, log
            while process.poll() is None:
                self.diagnostics.capture(process.pid, records)
                if time.monotonic() >= deadline:
                    raise TimeoutError("engine timed out: " + label)
                time.sleep(0.05)
            code = process.wait(timeout=10)
            assert code == 0, f"engine exit {code}; see logs/{label}.jsonl"
        except BaseException:
            self.failure_snapshot("execution_failed")
            try:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                print("engine_cleanup_incomplete", file=sys.stderr, flush=True)
            bounded_probe(records, mode="cleanup")
            self.failure_snapshot("cleanup_observed", after_cleanup=True)
            log.close()
            raise
        log.close()

    def reaped(self, ident):
        pids = sorted({e["payload"]["pid"] for e in self.events(ident) if e["kind"] == "process_spawned"})
        records = self.owned.setdefault(ident, {})
        deadline = time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                observations = self.diagnostics.capture(None, records)
                live = sorted({row["pid"] for row in observations if row["state"] == "alive"})
                if any(pid not in records for pid in pids):
                    raise RuntimeError("agent_identity_not_observed")
                if not live:
                    return pids
                time.sleep(0.1)
            raise AssertionError(f"owned Agent/descendant PIDs still alive: {live}")
        except BaseException:
            self.failure_snapshot("reaping_failed")
            bounded_probe(records, mode="cleanup")
            self.failure_snapshot("cleanup_observed", after_cleanup=True)
            raise

    def failure_snapshot(self, reason, after_cleanup=False):
        records = {}
        for owned in self.owned.values():
            records.update(owned)
        path = self.root / "timeout" / ("cleanup-snapshot.json" if after_cleanup else "process-snapshot.json")
        if path.exists() and not after_cleanup:
            return  # Preserve the first observation made before cleanup.
        try:
            self.diagnostics.save(path, records, reason)
        except (OSError, ValueError, RuntimeError):
            # Fixed diagnostic only; never include OS error text or mask the original failure.
            print("process_snapshot_write_failed", file=sys.stderr, flush=True)

    def check(self, ident, ready, strict_demo=True):
        requested_ready = ready
        with closing(sqlite3.connect(self.db)) as db:
            status, = db.execute("SELECT status FROM flow_instances WHERE id=?", (ident,)).fetchone()
            rows = db.execute("SELECT node_id,status,attempt,output_envelope FROM node_instances WHERE flow_instance_id=?", (ident,)).fetchall()
            sessions = dict(db.execute("SELECT node_id,resume_token FROM node_instances WHERE flow_instance_id=? AND resume_token IS NOT NULL", (ident,)).fetchall())
        assert status == "succeeded"
        attempts = {node: attempt for node, state, attempt, output in rows}
        envelopes = {node: json.loads(output) for node, state, attempt, output in rows if state == "succeeded" and attempt >= 1}
        assert len(envelopes) == len(rows)
        if strict_demo:
            assert all(attempt == 1 for attempt in attempts.values())
        checked = envelopes["check"]["structured"]
        fallback = envelopes["check"]["structured_provenance"] != "json_final"
        if strict_demo:
            assert isinstance(checked, dict) and not fallback, "a fallback is not a real verdict demonstration"
            assert (checked["verdict"] == "ready" and checked["conditions_met"] is True) == ready
            if not ready:
                assert checked["verdict"] in ("rejected", "needs_info") and checked["conditions_met"] is False
        else:
            if fallback:
                assert checked is None
            else:
                assert isinstance(checked, dict)
            ready = not fallback and checked["verdict"] == "ready" and checked["conditions_met"] is True and envelopes["check"]["stop_reason"] == "end_turn"
        assert {r[0] for r in rows} == ({"check", "route", "dev"} if ready else {"check", "route"})
        assert envelopes["route"]["structured"]["edge"] == ("develop" if ready else "reject")
        assert envelopes["route"]["structured"]["fallback"] == fallback
        events = self.events(ident)
        for node in envelopes:
            assert sum(e["kind"] == "NodeStart" and e["node"] == ident + ":" + node for e in events) == attempts[node]
            assert sum(e["kind"] == "NodeComplete" and e["node"] == ident + ":" + node for e in events) == 1
        usage = {}
        for node in ("check", "dev") if ready else ("check",):
            values = envelopes[node]["usage"]
            fields = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
            scoped = [e for e in events if e["node"] == ident + ":" + node and e["payload"].get("attempt") == attempts[node]]
            turns = {e["payload"]["turn_id"]: dict.fromkeys(fields) for e in scoped if e["kind"] == "prompt_dispatch"}
            final_reports = []
            for event in scoped:
                payload = event["payload"]
                if event["kind"] == "usage_update" and payload.get("source") in ("prompt_response", "interrupted_prompt"):
                    turns[payload["turn_id"]] = payload["usage"]
                    if payload["source"] == "prompt_response":
                        final_reports.append(payload["usage"])
            assert turns and final_reports, "real Agent must report a completed prompt"
            assert all(isinstance(final_reports[-1][field], int) and final_reports[-1][field] >= 0 for field in fields)
            expected = {field: sum(turn[field] for turn in turns.values()) if all(isinstance(turn[field], int) and turn[field] >= 0 for turn in turns.values()) else None for field in fields}
            assert values == expected, "envelope must accumulate real turns and retain unknown interrupted usage"
            usage[node] = values
        if ready:
            assert sessions["check"] != sessions["dev"], "two roles must use distinct ACP sessions"
            assert (self.root / "work" / ident / "greeting.txt").read_bytes() == b"Hello, ACPFlow!\n"
            assert (self.root / "work" / ident / "dev.done").read_text(encoding="utf-8").strip() == "completed"
            assert any(e["kind"] == "session_update" and e["payload"].get("update", {}).get("sessionUpdate") in ("tool_call", "tool_call_update") for e in events)
        self.run([str(self.binary), "status", "--db", str(self.db), "--id", ident], ident + "-verify")
        pids = self.reaped(ident)
        case = {"id": ident, "status": status, "input_ready": requested_ready, "verdict": checked["verdict"] if isinstance(checked, dict) else None, "conditions_met": checked["conditions_met"] if isinstance(checked, dict) else None, "extraction_fallback": fallback, "stop_reason": envelopes["check"]["stop_reason"], "route": envelopes["route"]["structured"]["edge"], "attempts": attempts, "usage": usage, "events": len(events), "agent_pids": pids, "alive_agent_pids": [], "observed_process_tree": [{"pid": pid, "created": created} for pid, created in sorted(self.owned[ident].items())], "alive_owned_descendant_pids": [], "chain_and_snapshots_verified_by_cli": True}
        self.cases.append(case)
        self.finish()
        print(json.dumps({"id": ident, "route": case["route"], "agent_pids_reaped": len(pids)}), flush=True)
        return case

    def scenario(self):
        for ident, ready in (("approved", True), ("rejected", False)):
            self.run(self.command(ident, ready), ident)
            self.check(ident, ready)

    def recovery(self):
        for ident, boundary in (("during-agent", "agent-update:dev"), ("after-gate", "gate-complete:route")):
            process, log = self.run(self.command(ident), ident + "-before", boundary)
            before = [e["event_id"] for e in self.events(ident) if e["kind"] == "NodeComplete"]
            try:
                if os.name == "nt":
                    process.kill()
                else:
                    os.kill(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
            finally:
                log.close()
            self.reaped(ident)
            changed = [self.definition / "flow.yaml", self.definition / "runtimes.yaml", self.definition / "schemas" / "check.json"]
            originals = {path: path.read_bytes() for path in changed}
            try:
                for path in changed:
                    path.write_text("invalid changed source", encoding="utf-8")
                self.run([str(self.binary), "resume", "--db", str(self.db), "--id", ident, "--events", str(self.root / "events.jsonl"), "--output", str(self.root / (ident + "-output.json"))], ident + "-resume")
            finally:
                for path, original in originals.items():
                    path.write_bytes(original)
            case = self.check(ident, True)
            after = [e["event_id"] for e in self.events(ident) if e["kind"] == "NodeComplete"]
            assert all(after.count(event) == 1 for event in before)
            case.update(kill_method="TerminateProcess" if os.name == "nt" else "SIGKILL", boundary=boundary, completed_before_kill=before, completed_events_after=after, definition_runtime_schema_changed_while_stopped=True)
            self.finish()

    def stability(self):
        assert self.args.count > 0
        for index in range(self.args.count):
            ident, ready = f"stable-{index:03d}", index % 2 == 0
            self.run(self.command(ident, ready), ident)
            self.check(ident, ready, strict_demo=False)

    def finish(self, complete=False):
        summary = {"mode": self.args.mode, "complete": complete, "count": len(self.cases), "binary_sha256": self.binary_hash, "cases": self.cases, "alive_agent_pids": []}
        (self.root / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("scenario", "recovery", "stability"))
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--runtimes", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new dedicated evidence directory")
    parser.add_argument("--timeout", type=float, default=240)
    parser.add_argument("--count", type=int, default=100)
    args = parser.parse_args()
    if args.count <= 0:
        parser.error("--count must be greater than zero")
    try:
        acceptance = Acceptance(args)
    except ValueError as error:
        parser.error(str(error))
    try:
        getattr(acceptance, args.mode)()
        acceptance.finish(complete=True)
    except BaseException:
        acceptance.failure_snapshot("acceptance_failed")
        try:
            acceptance.finish(complete=False)
        except OSError:
            print("partial_summary_write_failed", file=sys.stderr, flush=True)
        records = {}
        for owned in acceptance.owned.values():
            records.update(owned)
        bounded_probe(records, mode="cleanup")
        acceptance.failure_snapshot("cleanup_observed", after_cleanup=True)
        raise


if __name__ == "__main__":
    main()
