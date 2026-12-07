"""Independent finite family ACP peer: no provider, credentials, network or child.

Frozen fixture budget: 1 MiB input line, 32 RPCs/process, 8 prompts/session,
1024-byte synthetic prompt. Per-process transcript avoids shared-writer races.
Transcript is fixture observation only, never native containment/closure proof.
"""
import json
import os
from pathlib import Path
import sys
import time

MAX_LINE = 1024 * 1024
MODES = {"turn", "prompt_park", "init_park", "init_fail", "prompt_fail", "round2_barrier", "prompt_barrier", "secret_turn"}


def closed(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def run():
    if len(sys.argv) != 3 or sys.argv[1] not in MODES:
        raise ValueError("closed invocation")
    mode, root = sys.argv[1], Path(sys.argv[2])
    if not root.is_absolute() or not root.is_dir():
        raise ValueError("fixture directory")
    session = "family-session-" + str(os.getpid())
    trace = root / (session + ".json")
    history = []
    initialized = False
    opened = False
    pending = None
    prompts = 0

    def record(method, text=None):
        item = {"method": method, "session": session}
        if text is not None:
            item["text"] = text
        history.append(item)
        trace.write_text(json.dumps(history, separators=(",", ":")), encoding="utf-8")

    def emit(value):
        encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        if len(encoded) > MAX_LINE:
            raise ValueError("output bound")
        sys.stdout.buffer.write(encoded + b"\n")
        sys.stdout.buffer.flush()

    def reply(identifier, value):
        emit({"jsonrpc": "2.0", "id": identifier, "result": value})

    if mode == "secret_turn":
        if os.environ.get("ACPFLOW_FAMILY_FIXTURE") != "public-family-synthetic-value":
            raise ValueError("synthetic injection absent")
        record("synthetic_env_confirmed")

    for _ in range(32):
        line = sys.stdin.buffer.readline(MAX_LINE + 1)
        if not line:
            record("eof")
            return
        if len(line) > MAX_LINE or not line.endswith(b"\n"):
            raise ValueError("input bound")
        message = json.loads(line.decode("utf-8"), object_pairs_hook=closed)
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise ValueError("rpc")
        method, params = message.get("method"), message.get("params", {})
        if not isinstance(params, dict):
            raise ValueError("params")
        if method == "initialize":
            if initialized or params.get("protocolVersion") != 1:
                raise ValueError("initialize")
            initialized = True
            record(method)
            if mode == "init_park":
                continue
            if mode == "init_fail":
                emit({"jsonrpc": "2.0", "id": message["id"], "error": {
                    "code": -32603, "message": "family initialization failed"}})
                continue
            reply(message["id"], {"protocolVersion": 1, "agentCapabilities": {},
                "authMethods": [], "agentInfo": {"name": "independent family peer", "version": "1"}})
        elif method == "session/new":
            if not initialized or opened or Path(params.get("cwd", "")) != root / "workspace":
                raise ValueError("new session")
            opened = True
            record(method)
            reply(message["id"], {"sessionId": session})
        elif method == "session/prompt":
            if not opened or pending is not None or params.get("sessionId") != session:
                raise ValueError("prompt owner")
            parts = params.get("prompt")
            if not isinstance(parts, list) or not parts or any(
                    not isinstance(p, dict) or p.get("type") != "text" or not isinstance(p.get("text"), str)
                    for p in parts):
                raise ValueError("synthetic prompt")
            text = "".join(p["text"] for p in parts)
            prompts += 1
            if prompts > 8 or len(text.encode("utf-8")) > 1024:
                raise ValueError("prompt budget")
            record(method, text)
            pending = message["id"]
            if (mode == "round2_barrier" and prompts == 2) or mode == "prompt_barrier":
                deadline = time.monotonic() + 30
                release = "release-round2" if mode == "round2_barrier" else "release-prompt"
                while not (root / release).is_file():
                    if time.monotonic() >= deadline:
                        raise ValueError("round2 barrier deadline")
                    time.sleep(0.01)
            if mode == "prompt_park":
                continue
            if mode == "prompt_fail":
                emit({"jsonrpc": "2.0", "id": pending, "error": {
                    "code": -32603, "message": "family prompt failed"}})
            else:
                emit({"jsonrpc": "2.0", "method": "session/update", "params": {
                    "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "family:" + text}}}})
                reply(pending, {"stopReason": "end_turn", "usage": {
                    "totalTokens": 5, "inputTokens": 2, "outputTokens": 3,
                    "cachedReadTokens": 5, "cachedWriteTokens": 7}})
            pending = None
            record("prompt_completed")
        elif method == "session/cancel":
            if params.get("sessionId") != session:
                raise ValueError("cancel owner")
            record(method)
            if pending is not None:
                reply(pending, {"stopReason": "cancelled"})
                pending = None
        else:
            raise ValueError("closed method")
    raise ValueError("rpc budget")


if __name__ == "__main__":
    try:
        run()
    except BaseException:
        # No arguments, messages, environment or exception details in diagnostics.
        raise SystemExit(2) from None
