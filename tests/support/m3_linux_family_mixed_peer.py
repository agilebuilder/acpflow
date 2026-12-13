"""Own fixed ACP peer. Only stdin/stdout, one private Unix socket and one
declared synthetic secret name. No provider, TCP, subprocess or value logging.
"""
import json
import os
import selectors
import socket
import sys
import uuid

sys.excepthook = lambda *_: None  # fixed failure exit, never traceback/value text
assert len(sys.argv) == 2
socket_path = sys.argv[1]
session = "own-mixed-" + uuid.uuid4().hex
selector = selectors.DefaultSelector()
selector.register(sys.stdin.fileno(), selectors.EVENT_READ, "stdin")
buffer = b""
ipc = None
prompt = None
role = None
frames = 0
release_buffer = b""
response_sent = False


def emit(value):
    data = json.dumps(value, separators=(",", ":")) + "\n"
    sys.stdout.write(data)
    sys.stdout.flush()


def reply(identity, value):
    emit({"jsonrpc": "2.0", "id": identity, "result": value})


def finish(cancelled):
    global prompt, response_sent
    assert prompt is not None and ipc is not None
    if not cancelled:
        text = "S_PUBLIC_V1" if role == "S" else "P_PUBLIC_" + role
        emit({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
            "content": {"type": "text", "text": text}}}})
    reply(prompt, {"stopReason": "cancelled" if cancelled else "end_turn",
        "usage": {"inputTokens": 2 if cancelled else 5,
                  "outputTokens": 3 if cancelled else 7,
                  "totalTokens": 5 if cancelled else 12,
                  "cachedReadTokens": 0, "cachedWriteTokens": 0}})
    # This acknowledgement follows the actual reply; it is own peer IPC, not
    # a product/native observation or a claim the Engine has committed it.
    ipc.sendall(b"c\n" if cancelled else b"d\n")
    response_sent = True
    prompt = None


def retire_ipc():
    global ipc
    assert response_sent and release_buffer in (b"", b"g\n")
    # No extra/duplicate command may be silently discarded at normal stdio
    # retirement or a subsequent prompt. This never waits for another byte.
    try:
        extra = ipc.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
    except BlockingIOError:
        extra = None
    assert extra in (None, b"")
    selector.unregister(ipc)
    ipc.close()
    ipc = None


def message(value):
    global prompt, ipc, role, frames, release_buffer, response_sent
    frames += 1
    assert frames <= 64 and value.get("jsonrpc") == "2.0"
    method = value.get("method")
    if method == "initialize":
        reply(value["id"], {"protocolVersion": 1, "agentCapabilities": {}})
    elif method == "session/new":
        reply(value["id"], {"sessionId": session})
    elif method == "session/prompt":
        assert prompt is None and value["params"]["sessionId"] == session
        if ipc is not None:
            retire_ipc()
        release_buffer = b""
        response_sent = False
        parts = value["params"]["prompt"]
        assert all(p["type"] == "text" for p in parts)
        text = "".join(p["text"] for p in parts)
        assert text in ("P|one", "P|two", "S|frozen")
        role = "S" if text == "S|frozen" else text[2:]
        if role == "S":
            assert os.environ.get("MIXED_SECRET") == "MIXED_ORIGINAL_ALPHA_56C1"
        else:
            assert "MIXED_SECRET" not in os.environ
        prompt = value["id"]
        ipc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ipc.connect(socket_path)
        ipc.sendall((json.dumps({"v": 1, "role": role, "session": session},
                                separators=(",", ":")) + "\n").encode())
        selector.register(ipc, selectors.EVENT_READ, "ipc")
    elif method == "session/cancel":
        assert prompt is not None
        finish(True)
    else:
        raise AssertionError("unsupported finite ACP method")


while True:
    for key, _ in selector.select():
        if key.data == "ipc":
            if key.fileobj is not ipc:  # already retired in this event batch
                continue
            command = ipc.recv(2 if response_sent else 2 - len(release_buffer))
            if not command:
                # EOF is valid only after this prompt's one actual response.
                # Empty/partial command EOF never triggers a successful reply.
                assert response_sent
                retire_ipc()
                continue
            assert not response_sent  # any trailing/duplicate byte is invalid
            release_buffer += command
            assert len(release_buffer) <= 2
            assert b"g\n".startswith(release_buffer)
            if len(release_buffer) == 2:
                assert release_buffer == b"g\n"
                finish(False)
        else:
            data = os.read(sys.stdin.fileno(), 65536)
            if not data:
                assert not buffer and prompt is None
                if ipc is not None:
                    retire_ipc()
                sys.exit(0)
            buffer += data
            assert len(buffer) <= 1048576
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                message(json.loads(line))
