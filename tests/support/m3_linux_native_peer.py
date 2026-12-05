"""Normal ACP v1 peer source draft; no provider/model, no secret output."""
import json
import os
import pathlib
import sys

# Only this declared PUBLIC synthetic test variable is inspected. No env dump.
# Constant is fixture data, never a production credential.
public_ok = os.environ.get("M3_PUBLIC_SYNTHETIC") == "independent-linux-public-value"

def public_marker(name, value):
    final = pathlib.Path(name)
    temporary = final.with_name("." + final.name + "." + str(os.getpid()))
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(final)  # existence means the complete JSON is ready

public_marker("peer-public-start.json", {"secretMatchesPublicFixture": public_ok, "peerStarted": True})

def reply(identifier, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": identifier,
                                 "result": result}, separators=(",", ":")) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    if method == "initialize":
        reply(message["id"], {"protocolVersion": 1, "agentCapabilities": {},
                              "authMethods": []})
    elif method == "session/new":
        reply(message["id"], {"sessionId": "independent-linux-session"})
    elif method == "session/prompt":
        # cwd is the actual approved private workspace, not a wire-selected path.
        # The parent awaits this file condition; prompt remains genuinely active.
        public_marker("peer-public-wait.json", {"secretMatchesPublicFixture": public_ok, "promptPending": True})
    elif method == "session/cancel":
        # Do not manufacture a workflow terminal or respond to notifications.
        if "id" in message:
            reply(message["id"], {})
    elif "id" in message:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message["id"],
                                    "error": {"code": -32601, "message": "unsupported"}}) + "\n")
        sys.stdout.flush()
