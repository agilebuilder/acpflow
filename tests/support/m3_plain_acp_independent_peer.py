"""Closed independent ACP JSON-lines peer; no provider, environment, network or child."""
import json
from pathlib import Path
import sys
import time

MAX_LINE = 1024 * 1024
SESSION = "independent-acp-session"
TEXT = "independent ACP result"
SEED = "independent seed"
WRITTEN = "independent write"
MODES = {"turn", "callbacks", "write_fence", "permission_wait", "prompt_park",
         "init_park", "init_fail", "question_off", "question_pending"}


def closed_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate")
        value[key] = item
    return value


def run():
    if len(sys.argv) != 3 or sys.argv[1] not in MODES:
        raise ValueError("closed invocation")
    mode = sys.argv[1]
    root = Path(sys.argv[2])
    if not root.is_absolute() or not root.is_dir():
        raise ValueError("task directory")
    workspace = root / "workspace"
    pending_prompt = None
    pending_callback = None
    initialized = False
    opened = False

    def mark(name):
        (root / name).write_bytes(b"observed\n")

    def emit(value):
        data = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        if len(data) > MAX_LINE:
            raise ValueError("frame bound")
        sys.stdout.buffer.write(data + b"\n")
        sys.stdout.buffer.flush()

    def reply(identifier, result):
        emit({"jsonrpc": "2.0", "id": identifier, "result": result})

    def callback(identifier, method, params):
        nonlocal pending_callback
        pending_callback = identifier
        emit({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})

    def finish(reason="end_turn"):
        nonlocal pending_prompt
        if pending_prompt is None:
            return
        if reason == "end_turn":
            emit({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": SESSION, "update": {"sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": TEXT}}}})
        reply(pending_prompt, {"stopReason": reason, "usage": {
            "totalTokens": 8, "inputTokens": 3, "outputTokens": 5,
            "cachedReadTokens": 7, "cachedWriteTokens": 11},
            "_meta": {"usage": {"inputTokens": 900, "outputTokens": 900}}})
        pending_prompt = None
        mark("prompt-finished")

    def permission():
        callback(9102, "session/request_permission", {
            "sessionId": SESSION, "toolCall": {"toolCallId": "independent-edit",
            "title": "write fixed task file", "kind": "edit",
            "locations": [{"path": str(workspace / "written.txt")}],
            "rawInput": {"path": str(workspace / "written.txt"), "content": WRITTEN}},
            "options": [{"optionId": "allow", "name": "allow once", "kind": "allow_once"},
                        {"optionId": "reject", "name": "reject once", "kind": "reject_once"}]})
        mark("permission-sent")

    def question():
        callback(9105, "elicitation/create", {"mode": "form", "sessionId": SESSION,
            "message": "fixed synthetic choice", "requestedSchema": {
                "type": "object", "properties": {"choice": {"type": "string", "enum": ["yes", "no"]}},
                "required": ["choice"]},
            "_meta": {"acpflow/integration": {"v": 1,
                "questionId": "independent_question", "logicalId": "independent_logical"}}})
        mark("question-sent")

    def callback_response(message):
        nonlocal pending_callback
        identifier = message["id"]
        if identifier != pending_callback:
            raise ValueError("unexpected callback response")
        pending_callback = None
        result = message.get("result", {})
        if identifier == 9101:
            if "error" in message or result.get("content") != SEED:
                raise ValueError("fixed read failed")
            permission()
        elif identifier == 9102:
            outcome = result.get("outcome", {})
            if mode == "permission_wait":
                if outcome.get("outcome") != "cancelled":
                    raise ValueError("permission did not suspend")
                mark("permission-pending")
                return
            if outcome != {"outcome": "selected", "optionId": "allow"}:
                raise ValueError("permission not selected")
            mark("permission-observed")
            if mode == "write_fence":
                # A lifecycle barrier establishes write-after-quarantine exactly;
                # no sleep duration is used to infer cancellation or completion.
                started = time.monotonic()
                while not (root / "release-write").is_file():
                    if time.monotonic() - started > 30:
                        raise ValueError("barrier deadline")
                    time.sleep(0.01)
            callback(9103, "fs/write_text_file", {"sessionId": SESSION,
                "path": str(workspace / "written.txt"), "content": WRITTEN})
        elif identifier == 9103:
            if mode == "write_fence":
                if "error" not in message:
                    raise ValueError("fenced write accepted")
                mark("write-refused")
                finish()
            else:
                if "error" in message:
                    raise ValueError("fixed write failed")
                callback(9104, "fs/read_text_file", {"sessionId": SESSION,
                    "path": str(workspace / "written.txt")})
        elif identifier == 9104:
            if "error" in message or result.get("content") != WRITTEN:
                raise ValueError("fixed readback failed")
            mark("callbacks-completed")
            finish()
        elif identifier == 9105:
            if mode == "question_off":
                if message.get("error", {}).get("code") != -32601:
                    raise ValueError("disabled question accepted")
                mark("question-refused")
                finish()
            elif result.get("action") == "cancel" and result.get("_meta", {}).get(
                    "acpflow/integration", {}).get("pending") is True:
                mark("question-pending")
            else:
                raise ValueError("question did not suspend")

    while True:
        raw = sys.stdin.buffer.readline(MAX_LINE + 1)
        if not raw:
            return
        if len(raw) > MAX_LINE or not raw.endswith(b"\n"):
            raise ValueError("frame bound")
        message = json.loads(raw.decode("utf-8"), object_pairs_hook=closed_object)
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise ValueError("invalid rpc")
        method = message.get("method")
        if method is None:
            callback_response(message)
            continue
        params = message.get("params", {})
        if method == "initialize":
            if initialized or params.get("protocolVersion") != 1:
                raise ValueError("invalid initialize")
            initialized = True
            mark("initialize-entered")
            if mode == "init_park":
                continue
            if mode == "init_fail":
                emit({"jsonrpc": "2.0", "id": message["id"], "error": {
                    "code": -32603, "message": "independent initialization failure"}})
                continue
            reply(message["id"], {"protocolVersion": 1, "agentCapabilities": {},
                "authMethods": [], "agentInfo": {"name": "independent task peer", "version": "1"},
                "_meta": {"acpflow/integration": {"v": 1, "questionReplay": True}}})
        elif method == "session/new":
            if not initialized or opened or Path(params.get("cwd", "")) != workspace:
                raise ValueError("invalid session")
            opened = True
            reply(message["id"], {"sessionId": SESSION})
            mark("session-created")
        elif method == "session/prompt":
            if not opened or pending_prompt is not None or params.get("sessionId") != SESSION:
                raise ValueError("invalid prompt")
            pending_prompt = message["id"]
            mark("prompt-entered")
            if mode in {"callbacks", "write_fence"}:
                callback(9101, "fs/read_text_file", {"sessionId": SESSION,
                    "path": str(workspace / "seed.txt")})
            elif mode == "permission_wait":
                permission()
            elif mode in {"question_off", "question_pending"}:
                question()
            elif mode == "prompt_park":
                continue
            else:
                finish()
        elif method == "session/cancel":
            if params.get("sessionId") != SESSION:
                raise ValueError("invalid cancel")
            mark("cancel-observed")
            finish("cancelled")
        else:
            raise ValueError("closed method set")


if __name__ == "__main__":
    try:
        run()
    except BaseException:
        # Never print arguments, frames, environment or OS exception contents.
        raise SystemExit(2) from None
