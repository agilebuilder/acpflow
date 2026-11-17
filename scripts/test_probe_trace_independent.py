"""Independent F4 numeric-trace checks; all process observations are synthetic."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

_DUT = Path(os.environ.get("ACPFLOW_PROBE_DUT_DIR", Path(__file__).parent))
_spec = importlib.util.spec_from_file_location("independent_f4_trace_dut", _DUT / "diagnostics.py")
d = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(d)
_SENTINEL = "PRIVATE_OBSERVATION_SENTINEL_4826"
_RECORDS = {411: "win32:701"}

def observation(state="exited"):
    return {"pid":411,"created":"win32:701","observed_at":"fixed","name":"worker.exe","state":state,"error":None}

def response(*prefix, state="exited"):
    return "\n".join(json.dumps(x) for x in [*prefix,{"observation":observation(state)},{"records":{"411":"win32:701"},"error":None}])+"\n"

def phase(round_base, attempt=1, **changed):
    row={"v":1,"round_id":round_base,"attempt":attempt,"phase":1,"elapsed_us":9_000_007,"records_count":1}
    row.update(changed)
    return {"probe_trace":row}

class Clock:
    def __init__(self): self.value=20.0
    def monotonic(self): return self.value
    def monotonic_ns(self): return int(self.value*1_000_000_000)
    def advance(self, amount): self.value+=amount

class IndependentProbeTrace(unittest.TestCase):
    def traced_probe(self, output, error=None, rc=0, timeout=.625):
        trace=d.ProbeTrace(); ident=trace.begin()
        result=SimpleNamespace(returncode=rc,stdout=output,stderr=_SENTINEL)
        with mock.patch.object(d.subprocess,"run",side_effect=error,return_value=result) as run, mock.patch.object(d,"timestamp",return_value="fixed"):
            value=d.bounded_probe(dict(_RECORDS),root=411,timeout=timeout,trace=trace,round_id=ident,attempt=1,remaining_us=2_000_000)
        return value,trace.snapshot(),run.call_args

    def test_trace_is_observational_for_run_outcomes(self):
        cases=[(None,0,response()),(None,5,response()),(OSError(_SENTINEL),0,""),(subprocess.TimeoutExpired("own-helper",.625,output=response().encode(),stderr=_SENTINEL.encode()),0,"")]
        for failure,code,output in cases:
            with self.subTest(kind=type(failure).__name__,code=code):
                result=SimpleNamespace(returncode=code,stdout=output,stderr=_SENTINEL)
                with mock.patch.object(d.subprocess,"run",side_effect=failure,return_value=result), mock.patch.object(d,"timestamp",return_value="fixed"):
                    plain=d.bounded_probe(dict(_RECORDS),root=411,timeout=.625)
                value,trace,call=self.traced_probe(output,failure,code)
                self.assertEqual(value,plain)
                options=call.kwargs; self.assertEqual(options["timeout"],.625)
                self.assertTrue(options["capture_output"] and options["text"])
                self.assertFalse(options["check"])
                self.assertEqual(options["creationflags"],subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0)
                request=json.loads(options["input"]);self.assertEqual(request["records"],{"411":"win32:701"})
                self.assertEqual((request["root"],request["mode"],request["trace"],request["round_id"],request["attempt"]),(411,"capture",True,1,1))
                self.assertNotIn(_SENTINEL,json.dumps(trace))
                self.assertTrue(all(r["timeout_us"]==625000 and r["remaining_us"]==2_000_000 for r in trace["rounds"][0]["records"]))
                self.assertEqual([r["phase"] for r in trace["rounds"][0]["records"]],[1,3 if isinstance(failure,subprocess.TimeoutExpired) else 4 if isinstance(failure,OSError) else 2,5])

    def test_parent_total_call_and_helper_elapsed_have_separate_origins(self):
        clock=Clock()
        with mock.patch.object(d.time,"monotonic",clock.monotonic),mock.patch.object(d.time,"monotonic_ns",clock.monotonic_ns):
            trace=d.ProbeTrace(); ident=trace.begin()
            def run(*_args,**_kwargs):
                clock.advance(.125)
                return SimpleNamespace(returncode=0,stdout=response(phase(ident)),stderr="")
            with mock.patch.object(d.subprocess,"run",side_effect=run):
                d.bounded_probe(dict(_RECORDS),trace=trace,round_id=ident,attempt=1)
        rows=trace.snapshot()["rounds"][0]["records"]
        self.assertEqual([(r["phase"],r["elapsed_us"]) for r in rows if r["side"]==0],[(1,0),(2,125000),(5,125000)])
        self.assertEqual([r["elapsed_us"] for r in rows if r["side"]==1],[9_000_007])

    def test_partial_timeout_keeps_valid_machine_phase_without_stderr(self):
        payload=response(phase(1))+"{truncated"
        failure=subprocess.TimeoutExpired("own-helper",.5,output=payload.encode(),stderr=(_SENTINEL+" argv env").encode())
        value,trace,_=self.traced_probe("",failure,timeout=.5)
        self.assertEqual(value[2],"probe_timeout")
        self.assertEqual(value[1],[observation()])
        self.assertEqual([r["elapsed_us"] for r in trace["rounds"][0]["records"] if r["side"]==1],[9_000_007])
        self.assertNotIn(_SENTINEL,json.dumps(trace))
        parent=[r for r in trace["rounds"][0]["records"] if r["side"]==0 and r["phase"]==3][0]
        self.assertGreater(parent["stderr_bytes"],0);self.assertEqual(parent["result"],1)

    def test_helper_numeric_schema_rejects_booleans_wrong_ids_and_extra_text(self):
        bad=[{"elapsed_us":True},{"records_count":-1},{"elapsed_us":2**63},{"phase":12},{"attempt":2},{"round_id":77},{"v":2},{"elapsed_us":_SENTINEL},{"argv":_SENTINEL}]
        for changes in bad:
            with self.subTest(changes=list(changes)):
                value,trace,_=self.traced_probe(response(phase(1,**changes)))
                self.assertIsNone(value[2]);self.assertEqual(value[1],[observation()])
                self.assertEqual(trace["invalid"],1);self.assertFalse(any(r["side"]==1 for r in trace["rounds"][0]["records"]))
                self.assertNotIn(_SENTINEL,json.dumps(trace))

    def test_helper_count_and_wire_byte_limits_discard_excess_evidence(self):
        for output,expected in [(response(*[phase(1) for _ in range(17)]),16),(json.dumps(phase(1))+" "*4096+"\n"+response(),0)]:
            value,trace,_=self.traced_probe(output)
            self.assertEqual(value[1],[observation()]);self.assertIsNone(value[2])
            self.assertEqual(sum(r["side"]==1 for r in trace["rounds"][0]["records"]),expected)
            self.assertGreaterEqual(trace["dropped"],1)

    def test_round_and_attempt_caps_include_the_pinned_failed_round(self):
        trace=d.ProbeTrace(); failed=trace.begin()
        for attempt in range(1,4):
            for _ in range(40):trace.add(failed,attempt,0,1)
        trace.failed(failed)
        for _ in range(12):
            ident=trace.begin()
            for attempt in range(1,4):
                for _ in range(40):trace.add(ident,attempt,0,1)
        snap=trace.snapshot();self.assertEqual(len(snap["rounds"]),8);self.assertEqual(snap["evicted_rounds"],5)
        self.assertIn(failed,[r["round_id"] for r in snap["rounds"]]);self.assertEqual(snap["failed_round"],failed)
        self.assertEqual(sum(len(r["records"]) for r in snap["rounds"]),768)
        self.assertTrue(all(len(r["records"])==96 for r in snap["rounds"]))
        for group in snap["rounds"]:
            self.assertTrue(all(sum(r["attempt"]==a for r in group["records"])==32 for a in (1,2,3)))
        snap["rounds"][0]["records"][0]["phase"]=999
        self.assertNotEqual(trace.snapshot()["rounds"][0]["records"][0]["phase"],999)

    def test_invalid_public_numeric_record_never_carries_free_text(self):
        trace=d.ProbeTrace(); ident=trace.begin()
        for kwargs in [{"elapsed_us":True},{"stdout_bytes":-1},{"result":_SENTINEL},{"stderr_bytes":2**63}]:trace.add(ident,1,0,1,**kwargs)
        self.assertEqual(trace.snapshot()["invalid"],4);self.assertEqual(trace.snapshot()["rounds"][0]["records"],[])
        self.assertNotIn(_SENTINEL,json.dumps(trace.snapshot()))

    def test_retry_keeps_unknown_history_and_stops_at_original_three(self):
        trace=d.ProbeTrace(); diagnostic=d.ProcessDiagnostics(trace=trace);clock=Clock();calls=[]
        def run(*_args,**kwargs):
            calls.append(kwargs);clock.advance(.25)
            raise subprocess.TimeoutExpired("own-helper",kwargs["timeout"],stderr=_SENTINEL.encode())
        with mock.patch.object(d.time,"monotonic",clock.monotonic),mock.patch.object(d.subprocess,"run",side_effect=run),mock.patch.object(d,"timestamp",return_value="fixed"):
            with self.assertRaisesRegex(RuntimeError,"^probe_timeout$"):diagnostic.capture(None,dict(_RECORDS))
        self.assertEqual(len(calls),3);self.assertEqual([c["timeout"] for c in calls],[1,1,1]);self.assertEqual(len(diagnostic.history),3)
        self.assertTrue(all(r["state"]=="unknown" and r["error"]=="probe_timeout" for r in diagnostic.history))
        self.assertEqual(trace.snapshot()["failed_round"],1)

    def test_round_remaining_shrinks_without_granting_an_extra_attempt(self):
        diagnostic=d.ProcessDiagnostics(trace=d.ProbeTrace());clock=Clock();calls=[]
        def run(*_args,**kwargs):
            calls.append(kwargs["timeout"]);clock.advance(4.6 if len(calls)==1 else .5)
            raise subprocess.TimeoutExpired("own-helper",kwargs["timeout"])
        with mock.patch.object(d.time,"monotonic",clock.monotonic),mock.patch.object(d.subprocess,"run",side_effect=run):
            with self.assertRaisesRegex(RuntimeError,"^probe_timeout$"):diagnostic.capture(None,dict(_RECORDS))
        self.assertEqual(len(calls),2);self.assertEqual(calls[0],1);self.assertAlmostEqual(calls[1],.4)

    def test_no_attempt_budget_boundary_is_unknown_not_unboundlocal(self):
        for traced in (False,True):
            diag=d.ProcessDiagnostics(trace=d.ProbeTrace() if traced else None)
            with mock.patch.object(d.time,"monotonic",side_effect=[0.0,6.0]),mock.patch.object(d.subprocess,"run") as run:
                with self.assertRaisesRegex(RuntimeError,"^process_state_unknown$"):diag.capture(None,dict(_RECORDS))
            run.assert_not_called();self.assertEqual(diag.history,[])

    def test_recovered_unknown_and_failed_round_survive_later_saves(self):
        trace=d.ProbeTrace();diag=d.ProcessDiagnostics(trace=trace)
        unknown=observation("unknown");unknown["error"]="probe_timeout"
        with mock.patch.object(d,"bounded_probe",return_value=(dict(_RECORDS),[unknown],"probe_timeout")):
            with self.assertRaisesRegex(RuntimeError,"^probe_timeout$"):diag.capture(None,dict(_RECORDS))
        failed=trace.snapshot()["failed_round"]
        with mock.patch.object(d,"bounded_probe",return_value=(dict(_RECORDS),[observation()],None)):
            for _ in range(12):diag.capture(None,dict(_RECORDS))
            with tempfile.TemporaryDirectory() as directory:
                path=Path(directory)/"snapshot.json";diag.save(path,dict(_RECORDS),"fixed_failure")
                payload=json.loads(path.read_bytes())
        snap=payload["probe_trace"];self.assertEqual(snap["failed_round"],failed);self.assertEqual(len(snap["rounds"]),8)
        self.assertIn(failed,[r["round_id"] for r in snap["rounds"]]);self.assertEqual(sum(r["state"]=="unknown" for r in payload["observations"]),3)
        self.assertNotIn(_SENTINEL,json.dumps(payload))

    def test_trace_save_keeps_observation_projection_and_discards_private_extras(self):
        row=observation();row.update(name="api_key="+_SENTINEL,argv=[_SENTINEL],env={"PRIVATE":_SENTINEL},source=_SENTINEL,path=_SENTINEL)
        body="\n".join(json.dumps(item) for item in [phase(1),{"observation":row},{"records":{"411":"win32:701"},"error":None},{"unexpected":_SENTINEL}])+"\n"
        trace=d.ProbeTrace();diag=d.ProcessDiagnostics(trace=trace)
        result=SimpleNamespace(returncode=0,stdout=body,stderr=_SENTINEL)
        with mock.patch.object(d.subprocess,"run",return_value=result):
            with tempfile.TemporaryDirectory() as directory:
                path=Path(directory)/"snapshot.json";diag.save(path,dict(_RECORDS),"fixed_failure");payload=json.loads(path.read_bytes())
        encoded=json.dumps(payload);self.assertNotIn(_SENTINEL,encoded)
        self.assertEqual(payload["observations"][0]["name"],"[REDACTED]")
        self.assertFalse(set(payload["observations"][0]) & {"argv","env","source","path"})
        self.assertTrue(any(r["stderr_bytes"]==len(_SENTINEL.encode()) for r in payload["probe_trace"]["rounds"][0]["records"]))

    def helper_output(self, trace=True, root=411, **extra):
        request={"records":{"411":"win32:701"},"root":root,"mode":"capture","trace":trace,"round_id":13,"attempt":2};request.update(extra)
        calls=[]
        def parents():calls.append("parents");return {411:None}
        def capture(_root,records):calls.append("capture");records[422]="win32:702"
        def observe(pid,expected):calls.append("observe");row=observation("alive");row.update(pid=pid,created=expected or "win32:701");return row
        output=io.StringIO()
        with mock.patch.object(d.sys,"stdin",io.StringIO(json.dumps(request))),mock.patch.object(d.processes,"_identity_pid_snapshot",None),mock.patch.object(d.processes,"_parents",side_effect=parents),mock.patch.object(d.processes,"capture_descendants",side_effect=capture),mock.patch.object(d,"observe",side_effect=observe),contextlib.redirect_stdout(output):d._probe()
        return output.getvalue(),calls

    def test_real_helper_control_flow_has_only_bounded_local_numeric_phases(self):
        plain,calls_plain=self.helper_output(trace=False);traced,calls=self.helper_output()
        items=[json.loads(line) for line in traced.splitlines()];phase_items=[r for r in items if "probe_trace" in r]
        self.assertEqual(calls,calls_plain);self.assertEqual(calls.count("parents"),2);self.assertEqual(calls.count("capture"),1)
        self.assertEqual([r["probe_trace"]["phase"] for r in phase_items],list(range(1,12)))
        self.assertLessEqual(len(phase_items),16);self.assertLessEqual(sum(len(json.dumps(r).encode())+1 for r in phase_items),4096)
        self.assertEqual([r for r in items if "probe_trace" not in r],[json.loads(line) for line in plain.splitlines()])
        self.assertTrue(all(all(type(x) is int for x in r["probe_trace"].values()) for r in phase_items))
        no_root,_=self.helper_output(root=None);self.assertEqual([json.loads(x)["probe_trace"]["phase"] for x in no_root.splitlines() if "probe_trace" in json.loads(x)],[1,2,3,6,7,8,9,10,11])

    def test_helper_opt_in_guard_does_not_emit_untrusted_ids(self):
        for changes in [{"trace":1},{"round_id":True},{"round_id":_SENTINEL},{"round_id":-1},{"round_id":2**63},{"attempt":True},{"attempt":4},{"attempt":_SENTINEL}]:
            with self.subTest(changes=list(changes)):
                output,_=self.helper_output(**changes)
                self.assertFalse(any("probe_trace" in json.loads(line) for line in output.splitlines()))
                self.assertNotIn(_SENTINEL,output)

if __name__=="__main__":unittest.main()
