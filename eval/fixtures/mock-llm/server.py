"""Deterministic OpenAI-compatible mock provider for BugFound end-to-end tests.

It is NOT an LLM. It speaks just enough of the chat-completions protocol
(streaming SSE + non-streaming JSON) to drive one engagement through the real
runner, policy, scope gate, verifier and report code without any network or
API key, so the whole loop can be exercised in CI.

Scripted behaviour
------------------
* Only the `WSTG-CLNT` task calls tools: it first probes the seeded target URL
  taken from the task prompt, then requests `<seed>/trace?q=<script>...`,
  validates the five falsification fields, saves a finding with
  `oracle_type=canary_echo`, and finishes the session.
* Every other task finishes immediately with a short summary.

The mock echoes the seeded URL it read from the prompt into a log line so a
test can assert that the planner/prompt actually supplied the target URL.

Usage: python server.py [port]
"""

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8097

SEED_RE = re.compile(r"Start from these exact in-scope target URLs[^:]*:\s*(\S+)")
CAPTURE_RE = re.compile(r"bugfound-capture-[0-9a-f]{8,}")

FINDING = {
    "title": "Reflected script payload echoed by diagnostics trace endpoint",
    "severity": "medium",
    "vuln_type": "xss",
    "description": (
        "GET /trace echoes every request header and the query string into the "
        "HTML response without encoding. A script payload in the q parameter "
        "is reflected verbatim; the response also contains the per-request "
        "X-BugFound-Canary marker minted by the HTTP tool, which confirms the "
        "reflection in a tool-captured 2xx response."
    ),
    "counterevidence": "Checked the benign control request without the payload; only the payload request reflects markup.",
    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "cwe": "CWE-79",
    "reproduction": "GET /trace?q=%3Cscript%3Ealert(1)%3C/script%3E returns the decoded script tag in the HTML body.",
    "impact": "An attacker can execute script in a victim's browser when the crafted trace URL is opened.",
    "remediation": "HTML-encode query values and add a strict Content-Security-Policy; remove the diagnostics endpoint from production.",
    "confidence": "high",
    "confidence_rationale": "The 2xx response body captured by http_request contains the tool-minted canary verbatim.",
    "severity_change_conditions": "Severity rises to High if another user's session can be made to load the crafted URL without interaction; drops to Low if the trace endpoint is removed or HTML-encoded.",
    "oracle_type": "canary_echo",
}


def parse_goal(messages):
    """Return (task_text, seed_url, tool_calls_made_since_goal)."""
    last_user = -1
    for i, message in enumerate(messages):
        if message.get("role") == "user":
            last_user = i
    text = ""
    if last_user >= 0:
        text = messages[last_user].get("content") or ""
    seed_match = SEED_RE.search(text)
    seed = seed_match.group(1).rstrip(".,") if seed_match else "http://127.0.0.1:8098/"
    calls = []
    for message in messages[last_user + 1:]:
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            calls.append(function.get("name") or "")
    return text, seed, calls


def tool_call(call_id, name, arguments):
    return {
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": json.dumps(arguments),
                            },
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1},
    }


def last_capture_ref(messages):
    for message in reversed(messages):
        if message.get("role") == "tool":
            match = CAPTURE_RE.search(message.get("content") or "")
            if match:
                return match.group(0)
    return None


def scripted_response(messages):
    task, seed, calls = parse_goal(messages)
    if "Verify or disprove finding" in task:
        # Verification role child session: it must emit a typed verdict.
        if len(calls) == 0:
            return tool_call(
                "verdict",
                "role_result",
                {
                    "verdict": "upheld",
                    "rationale": "The tool-captured 2xx response echoes the canary verbatim; no counterevidence found.",
                },
            )
        return tool_call(
            "finish",
            "session_finish",
            {"reason": "verdict recorded", "state": "completed"},
        )
    if "WSTG-CLNT" not in task:
        return tool_call(
            "finish",
            "session_finish",
            {"reason": "no additional evidence for this playbook", "state": "completed"},
        )
    if len(calls) == 0:
        return tool_call("probe", "http_probe", {"url": seed})
    if len(calls) == 1:
        url = seed.rstrip("/") + "/trace?q=%3Cscript%3Ealert(1)%3C/script%3E"
        return tool_call("req", "http_request", {"method": "GET", "url": url})
    capture_ref = last_capture_ref(messages)
    if len(calls) == 2:
        payload = dict(FINDING)
        payload["asset"] = seed
        if capture_ref:
            payload["capture"] = capture_ref
        return tool_call("validate", "validate_finding", payload)
    if len(calls) == 3:
        payload = dict(FINDING)
        payload["asset"] = seed
        if capture_ref:
            payload["capture"] = capture_ref
        return tool_call("save", "save_finding", payload)
    return tool_call(
        "finish",
        "session_finish",
        {"reason": "findings saved; playbook complete", "state": "completed"},
    )


def sse_body(response):
    """Encode a chat-completions response as a complete SSE stream."""
    message = response["choices"][0]["message"]
    frames = []
    for index, call in enumerate(message.get("tool_calls") or []):
        delta = {
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {
                                "index": index,
                                "id": call["id"],
                                "type": "function",
                                "function": {
                                    "name": call["function"]["name"],
                                    "arguments": call["function"]["arguments"],
                                },
                            }
                        ]
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "model": "mock-bounty-1",
        }
        frames.append("data: " + json.dumps(delta) + "\n\n")
    if message.get("content"):
        frames.append(
            "data: "
            + json.dumps({"choices": [{"index": 0, "delta": {"content": message["content"]}}]})
            + "\n\n"
        )
    frames.append(
        "data: "
        + json.dumps(
            {"choices": [], "model": "mock-bounty-1", "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
        )
        + "\n\n"
    )
    frames.append("data: [DONE]\n\n")
    return "".join(frames)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _json(self, status, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.rstrip("/") == "/v1/models":
            self._json(
                200,
                {"object": "list", "data": [{"id": "mock-bounty-1", "object": "model"}]},
            )
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path.rstrip("/") != "/v1/chat/completions":
            return self._json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", "0"))
        request_body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        messages = request_body.get("messages") or []
        task, seed, calls = parse_goal(messages)
        sys.stderr.write(
            f"mock-llm task_clnt={'WSTG-CLNT' in task} seed={seed} calls={calls}\n"
        )
        response = scripted_response(messages)
        response["model"] = "mock-bounty-1"
        if request_body.get("stream"):
            body = sse_body(response).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._json(200, response)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"mock-llm listening on http://127.0.0.1:{PORT}/v1", flush=True)
    server.serve_forever()
