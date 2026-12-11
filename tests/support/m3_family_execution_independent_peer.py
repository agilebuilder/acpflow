"""Finite synthetic family peer; only its own declared env key is inspected.
No provider, subprocess, network, process inventory or secret value output.
P marker/release is a deterministic barrier, not a fixed-delay timing oracle.
"""
import json
import os
from pathlib import Path
import sys
import threading
import time
import uuid

SECRET_NAME = "ACPFLOW_FAMILY_EXECUTION_TEST"
SECRET_VALUE = "public-synthetic-family-execution-value"
role, directory = sys.argv[1:]
assert role in ("plain", "secret")
root = Path(directory)
assert root.is_absolute() and root.is_dir()
session = "independent-family-" + uuid.uuid4().hex
trace = root / (session + ".json")
records = []
opened = False
turns = 0


def record(kind, **fields):
    records.append(dict(kind=kind, role=role, session=session, **fields))
    temporary = trace.with_suffix(".writing")
    temporary.write_text(json.dumps(records, separators=(",", ":")), encoding="utf-8")
    temporary.replace(trace)


def emit(value):
    data = json.dumps(value, separators=(",", ":"))
    assert len(data) < 16384
    print(data, flush=True)


def reply(identity, value):
    emit(dict(jsonrpc="2.0", id=identity, result=value))


if role == "plain":
    assert SECRET_NAME not in os.environ
    record("declared_env_checked", secret_present=False)
else:
    assert os.environ.get(SECRET_NAME) == SECRET_VALUE
    record("declared_env_checked", secret_present=True)

for _ in range(32):
    line = sys.stdin.buffer.readline(1024 * 1024 + 1)
    if not line:
        record("eof")
        break
    assert len(line) <= 1024 * 1024 and line.endswith(b"\n")
    message = json.loads(line)
    method = message.get("method")
    params = message.get("params", {})
    if method == "initialize":
        reply(message["id"], {"protocolVersion": 1, "agentCapabilities": {},
              "authMethods": [], "_meta": {"acpflow/integration": {"v": 1, "questionReplay": True}}})
    elif method == "session/new":
        assert not opened
        opened = True
        record("session_opened")
        reply(message["id"], {"sessionId": session})
    elif method == "session/prompt":
        assert opened and params["sessionId"] == session
        turns += 1
        assert turns == 1
        text = "".join(part.get("text", "") for part in params["prompt"])
        assert SECRET_VALUE not in text
        public_item = None
        if role == "plain":
            found = [value for value in ("0:red", "1:blue") if value in text]
            assert len(found) == 1
            public_item = found[0]
        record("prompt_entered", public_item=public_item)
        if role == "plain":
            # Recheck the task-owned condition after each bounded wait. The test
            # releases before awaiting cleanup, including panic via Fixture Drop.
            deadline = time.monotonic() + 60
            while not (root / "release-plain").is_file():
                assert time.monotonic() < deadline, "fixture release deadline"
                threading.Event().wait(0.01)
        value = {"role": role, "secret_present": role == "secret"}
        if public_item is not None:
            value["public_item"] = public_item
        emit({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
            "content": {"type": "text", "text": "```json\n" + json.dumps(value) + "\n```"}}}})
        reply(message["id"], {"stopReason": "end_turn", "usage": {
            "inputTokens": 2 if role == "plain" else 7,
            "outputTokens": 3 if role == "plain" else 11,
            "totalTokens": 5 if role == "plain" else 18,
            "cachedReadTokens": 0, "cachedWriteTokens": 0}})
        record("prompt_completed")
    elif method == "session/cancel":
        record("cancel_received")
    elif method == "session/resume":
        emit({"jsonrpc": "2.0", "id": message["id"], "error": {
            "code": -32002, "message": "fixture session not resumable"}})
    else:
        raise AssertionError("unexpected fixture RPC")
