"""Independent synthetic ACP question peer. No provider, network or host probe.

Inputs: mode (replay/no_replay), dedicated trace path, dedicated boot counter.
All recorded data are fixed non-secret fixture facts. stdin EOF closes the peer.
This source is a draft until the producer/native carrier is frozen and reviewed.
"""
import json
import sys
from pathlib import Path

mode, trace_name, counter_name = sys.argv[1:]
assert mode in ("replay", "no_replay")
counter = Path(counter_name)
boot = int(counter.read_text(encoding="utf-8")) + 1 if counter.exists() else 1
counter.write_text(str(boot), encoding="utf-8")
session = "marked-independent-session-" + str(boot)
prompt = None
turn = 0
question = 0
schema = {"type": "object", "properties": {
    "choice": {"type": "string", "enum": ["alpha", "beta"]}},
    "required": ["choice"]}


def record(kind, **facts):
    with open(trace_name, "a", encoding="utf-8") as target:
        target.write(json.dumps(dict(kind=kind, boot=boot, **facts),
                                separators=(",", ":")) + "\n")


def send(frame):
    print(json.dumps(frame, separators=(",", ":")), flush=True)


def result(identity, value):
    send({"jsonrpc": "2.0", "id": identity, "result": value})


def usage(cancelled):
    return {"inputTokens": 2 if cancelled else 5,
            "outputTokens": 3 if cancelled else 7,
            "totalTokens": 5 if cancelled else 12,
            "cachedReadTokens": 0, "cachedWriteTokens": 0}


def finish(action, choice):
    global prompt
    assert prompt is not None
    output = json.dumps({"action": action, "choice": choice})
    send({"jsonrpc": "2.0", "method": "session/update", "params": {
        "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
        "content": {"type": "text", "text": "```json\n" + output + "\n```"}}}})
    result(prompt, {"stopReason": "end_turn", "usage": usage(False)})
    record("prompt_completed", turn=turn)
    prompt = None


for line in sys.stdin:
    frame = json.loads(line)
    method = frame.get("method")
    if method == "initialize":
        result(frame["id"], {"protocolVersion": 1, "agentCapabilities": {},
               "_meta": {"acpflow/integration": {
                   "v": 1, "questionReplay": mode == "replay"}}})
        record("initialized", replay=mode == "replay")
    elif method == "session/new":
        result(frame["id"], {"sessionId": session})
    elif method == "session/resume":
        # Fixed refusal exercises normal rebuild without inventing restored state.
        send({"jsonrpc": "2.0", "id": frame["id"], "error": {
            "code": -32002, "message": "synthetic session unavailable"}})
        record("resume_refused")
    elif method == "session/prompt":
        assert prompt is None
        prompt = frame["id"]
        turn += 1
        question += 1
        identity = "marked-q-" + str(boot) + "-" + str(question)
        record("prompt_started", turn=turn)
        record("question_sent", rpc=identity, logical="marked-pick", turn=turn)
        send({"jsonrpc": "2.0", "id": identity, "method": "elicitation/create",
              "params": {"mode": "form", "sessionId": session,
              "message": "Choose a synthetic public value.", "requestedSchema": schema,
              "_meta": {"acpflow/integration": {"v": 1,
                       "questionId": "pick", "logicalId": "marked-pick"}}}})
    elif method == "session/cancel":
        record("prompt_cancelled", turn=turn)
        if prompt is not None:
            result(prompt, {"stopReason": "cancelled", "usage": usage(True)})
            prompt = None
    elif method is None and str(frame.get("id", "")).startswith("marked-q-"):
        if "error" in frame:
            record("question_refused", code=frame["error"].get("code"))
            finish("refused", "none")
        else:
            value = frame["result"]
            pending = value.get("_meta", {}).get("acpflow/integration", {}).get("pending") is True
            record("question_reply", rpc=frame["id"], pending=pending,
                   action=value.get("action"))
            if not pending:
                content = value.get("content", {})
                finish(value["action"], content.get("choice", "none"))
record("stdin_closed")
