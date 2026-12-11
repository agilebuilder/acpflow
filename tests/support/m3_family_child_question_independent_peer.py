"""Independent finite v17.2 ACP question peer; no provider/process probes.
Only its declared synthetic secret env key is inspected. Trace contains public
protocol facts only, never raw prompt, credentials, secret values or MACs.
"""
import json
import os
from pathlib import Path
import sys
import uuid
role, directory, mode = sys.argv[1:]
assert role in ("plain", "secret") and mode in ("single", "both", "wrong_source")
root = Path(directory)
assert root.is_absolute() and root.is_dir()
session = "child-question-" + uuid.uuid4().hex
trace = root / (session + ".json")
history = []
prompt = None
item = None
question_rpc = None
question_ordinal = 0
schema = {"type": "object", "properties": {"choice": {"type": "string", "enum": ["alpha", "beta"]}}, "required": ["choice"]}


def record(kind, **facts):
    history.append(dict(kind=kind, session=session, role=role, item=item, **facts))
    temp = trace.with_suffix(".writing")
    temp.write_text(json.dumps(history, separators=(",", ":")), encoding="utf-8")
    temp.replace(trace)


def emit(value):
    encoded = json.dumps(value, separators=(",", ":"))
    assert len(encoded) < 16384
    print(encoded, flush=True)


def result(identity, value):
    emit({"jsonrpc": "2.0", "id": identity, "result": value})


def finish(choice=None):
    global prompt
    output = {"role": role, "secret_present": role == "secret"}
    if role == "plain":
        output["public_item"] = item
    if choice is not None:
        output["choice"] = choice
    emit({"jsonrpc": "2.0", "method": "session/update", "params": {
        "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk", "content": {
            "type": "text", "text": "```json\n" + json.dumps(output) + "\n```"}}}})
    incoming, outgoing = (7, 11) if role == "secret" else ((5, 7) if question_ordinal > 1 else (2, 3))
    result(prompt, {"stopReason": "end_turn", "usage": {"inputTokens": incoming,
        "outputTokens": outgoing, "totalTokens": incoming + outgoing, "cachedReadTokens": 0, "cachedWriteTokens": 0}})
    record("completed", choice=choice)
    prompt = None


key = "ACPFLOW_FAMILY_EXECUTION_TEST"
if role == "secret":
    assert os.environ.get(key) == "public-synthetic-family-execution-value"
else:
    assert key not in os.environ
record("declared_env_checked", secret_present=role == "secret")
for _ in range(64):
    line = sys.stdin.buffer.readline(1024 * 1024 + 1)
    if not line:
        record("eof")
        break
    assert len(line) <= 1024 * 1024 and line.endswith(b"\n")
    message = json.loads(line)
    method = message.get("method")
    params = message.get("params", {})
    if method == "initialize":
        result(message["id"], {"protocolVersion": 1, "agentCapabilities": {}, "authMethods": [],
            "_meta": {"acpflow/integration": {"v": 1, "questionReplay": True}}})
    elif method == "session/new":
        result(message["id"], {"sessionId": session})
        record("session_opened")
    elif method == "session/resume":
        emit({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32002, "message": "synthetic rebuild required"}})
    elif method == "session/prompt":
        assert prompt is None and params["sessionId"] == session
        prompt = message["id"]
        text = "".join(p.get("text", "") for p in params["prompt"])
        assert "public-synthetic-family-execution-value" not in text
        if role == "plain":
            items = [v for v in ("0:red", "1:blue") if v in text]
            assert len(items) == 1
            item = items[0]
        record("prompt_started")
        if role == "plain" and (item == "0:red" or mode == "both"):
            prior = []
            for path in root.glob("*.json"):
                prior.extend(json.loads(path.read_text(encoding="utf-8")))
            question_ordinal = 1 + sum(r["kind"] == "question_sent" and r.get("item") == item for r in prior)
            question_rpc = "question-" + uuid.uuid4().hex
            logical = "family.changed" if mode == "wrong_source" and question_ordinal > 1 else "family.pick"
            record("question_sent", rpc=question_rpc, logical=logical)
            emit({"jsonrpc": "2.0", "id": question_rpc, "method": "elicitation/create", "params": {
                "mode": "form", "sessionId": session, "message": "Choose a synthetic public value.",
                "requestedSchema": schema, "_meta": {"acpflow/integration": {"v": 1, "questionId": "pick", "logicalId": logical}}}})
        else:
            finish()
    elif method == "session/cancel":
        record("prompt_cancelled")
        if prompt is not None:
            result(prompt, {"stopReason": "cancelled", "usage": {"inputTokens": 2, "outputTokens": 3, "totalTokens": 5,
                "cachedReadTokens": 0, "cachedWriteTokens": 0}})
            prompt = None
    elif method is None and message.get("id") == question_rpc:
        if "error" in message:
            record("question_refused")
            finish("none")
        else:
            value = message["result"]
            pending = value.get("_meta", {}).get("acpflow/integration", {}).get("pending") is True
            record("question_reply", pending=pending, action=value.get("action"))
            if not pending:
                finish(value.get("content", {}).get("choice", "none"))
    else:
        raise AssertionError("unexpected fixture protocol")
