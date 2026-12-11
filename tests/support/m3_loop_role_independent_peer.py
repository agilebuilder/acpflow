"""Independent bounded loop peer. No provider/network/process inventory.
The sole env inspection is the exact declared fake secret key. All trace facts
are public role/round/session/protocol statuses; never raw inputs or values.
"""
import json
import os
from pathlib import Path
import sys
import threading
import time
import uuid
role, directory, mode = sys.argv[1:]
assert role in ("plain", "secret") and mode in ("reuse", "wait_reset")
root = Path(directory)
assert root.is_absolute() and root.is_dir()
session = "loop-role-" + uuid.uuid4().hex
trace = root / (session + ".json")
history = []
prompt = None
round_number = None
question = None
question_number = 0
opened = False
schema = {"type": "object", "properties": {"choice": {"type": "string", "enum": ["alpha", "beta"]}}, "required": ["choice"]}


def record(kind, **facts):
    history.append(dict(kind=kind, role=role, round=round_number, session=session, **facts))
    temp = trace.with_suffix(".writing")
    temp.write_text(json.dumps(history, separators=(",", ":")), encoding="utf-8")
    temp.replace(trace)


def emit(value):
    encoded = json.dumps(value, separators=(",", ":"))
    assert len(encoded) < 16384
    print(encoded, flush=True)


def reply(identity, value):
    emit({"jsonrpc": "2.0", "id": identity, "result": value})


def usage():
    incoming, outgoing = (7, 11) if role == "secret" else (2, 3)
    return dict(inputTokens=incoming, outputTokens=outgoing, totalTokens=incoming + outgoing,
                cachedReadTokens=0, cachedWriteTokens=0)


def finish():
    global prompt
    value = dict(role=role, round=round_number, revision_ok=True)
    emit({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": session,
          "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text",
          "text": "```json\n" + json.dumps(value) + "\n```"}}}})
    reply(prompt, {"stopReason": "end_turn", "usage": usage()})
    record("completed")
    prompt = None


key = "ACPFLOW_LOOP_ROLE_TEST"
if role == "secret":
    assert os.environ.get(key) == "public-synthetic-loop-first-revision"
else:
    assert key not in os.environ
record("declared_env_checked", first_revision=role == "secret")
for _ in range(64):
    line = sys.stdin.buffer.readline(1024 * 1024 + 1)
    if not line:
        record("eof")
        break
    assert len(line) <= 1024 * 1024 and line.endswith(b"\n")
    frame = json.loads(line)
    method = frame.get("method")
    params = frame.get("params", {})
    if method == "initialize":
        reply(frame["id"], {"protocolVersion": 1, "agentCapabilities": {}, "authMethods": [],
            "_meta": {"acpflow/integration": {"v": 1, "questionReplay": True}}})
    elif method == "session/new":
        assert not opened
        opened = True
        reply(frame["id"], {"sessionId": session})
        record("session_opened")
    elif method == "session/resume":
        if opened and params["sessionId"] == session:
            reply(frame["id"], {})
        else:
            emit({"jsonrpc": "2.0", "id": frame["id"], "error": {"code": -32002, "message": "synthetic original session unavailable"}})
    elif method == "session/prompt":
        assert prompt is None and params["sessionId"] == session
        prompt = frame["id"]
        text = "".join(p.get("text", "") for p in params["prompt"])
        assert "public-synthetic-loop-first-revision" not in text and "public-synthetic-loop-second-revision" not in text
        source, _ = json.JSONDecoder().raw_decode(text.split("loop-input=", 1)[1])
        if role == "plain":
            if source.get("seed") == "public":
                round_number = 1
                source_kind = "initial"
            else:
                assert source["role"] == "secret" and source["round"] == 1
                assert source["revision_ok"] is True
                round_number = 2
                source_kind = "prior_secret_structured"
        else:
            assert source["role"] == "plain" and source["revision_ok"] is True
            round_number = source["round"]
            assert round_number in (1, 2)
            source_kind = "current_plain_structured"
        record("prompt_started", source=source_kind)
        if mode == "wait_reset" and role == "plain" and round_number == 1:
            prior = []
            for path in root.glob("*.json"):
                prior.extend(json.loads(path.read_text(encoding="utf-8")))
            question_number = 1 + sum(r["kind"] == "question_sent" for r in prior)
            question = "loop-question-" + uuid.uuid4().hex
            record("question_sent", rpc=question, logical="loop.pick")
            emit({"jsonrpc": "2.0", "id": question, "method": "elicitation/create", "params": {
                "mode": "form", "sessionId": session, "message": "Choose a synthetic public value.", "requestedSchema": schema,
                "_meta": {"acpflow/integration": {"v": 1, "questionId": "pick", "logicalId": "loop.pick"}}}})
        else:
            finish()
    elif method == "session/cancel":
        record("prompt_cancelled")
        if prompt is not None:
            reply(prompt, {"stopReason": "cancelled", "usage": usage()})
            prompt = None
    elif method is None and frame.get("id") == question:
        assert "error" not in frame
        value = frame["result"]
        pending = value.get("_meta", {}).get("acpflow/integration", {}).get("pending") is True
        record("question_reply", pending=pending, action=value.get("action"))
        if not pending:
            assert value["action"] == "accept" and value["content"] == {"choice": "alpha"}
            assert question_number == 2
            record("exit_barrier")
            deadline = time.monotonic() + 60
            while not (root / "release-exit").is_file():
                assert time.monotonic() < deadline, "own peer exit deadline"
                threading.Event().wait(0.01)
            record("deterministic_exit")
            raise SystemExit(0)  # real connection loss, never a synthetic Native Closed
    else:
        raise AssertionError("unexpected fixture protocol")
