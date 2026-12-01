"""Mock MCP server (Streamable HTTP) used by the test-suite to exercise
mcpTester's protocol-compliance behaviour. Standard library only.

Behaviours are those of a spec-compliant, stateful 2025-06-18+ server:

* ``initialize`` assigns an ``MCP-Session-Id``; every later request MUST carry
  it (else 400) and the ``MCP-Protocol-Version`` header (else 400)
* requests before ``notifications/initialized`` are rejected (JSON-RPC error)
* ``tools/list`` is answered over SSE with a notification BEFORE the response
* sessions can be expired after ``tools/list`` (next request -> 404)
* the connection can be closed before the response (client must resume with
  ``Last-Event-ID``; the pending response is then delivered on the GET stream)
* ``DELETE`` terminates the session (405 when ``allow_delete=False``)
* capabilities other than ``tools`` can be advertised or omitted

Every request is recorded in ``server.requests`` for assertions.
"""
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = [
    {"name": "echo", "description": "Echo the message back",
     "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}}}},
    {"name": "fail", "description": "Always reports a tool error (isError=true)",
     "inputSchema": {"type": "object"}},
    {"name": "get_test_string", "description": "Returns a test string",
     "inputSchema": {"type": "object", "properties": {"prefix": {"type": "string"}}}},
    {"name": "check_maintenance", "description": "Maintenance check",
     "inputSchema": {"type": "object"}},
    {"name": "diag_fail", "description": "Diagnostic tool that is designed to fail",
     "inputSchema": {"type": "object"}},
]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence
        pass

    # --- helpers ---
    @property
    def mock(self):
        return self.server.mock

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _record(self, http_method, message=None, raw=None):
        self.mock.requests.append({
            "http_method": http_method,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "message": message,
            "raw": raw,
        })

    def _send(self, status, body=b"", content_type=None, extra=None):
        self.send_response(status)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def _jsonrpc(self, obj, status=200, extra=None):
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json", extra)

    def _error(self, msg, code, text, status=200):
        self._jsonrpc({"jsonrpc": "2.0", "id": msg.get("id") if msg else None,
                       "error": {"code": code, "message": text}}, status)

    def _sse(self, chunks, extra=None):
        body = "".join(chunks).encode("utf-8")
        self._send(200, body, "text/event-stream", extra)

    # --- methods ---
    def do_GET(self):
        self._record("GET")
        mock = self.mock
        sid = self.headers.get("Mcp-Session-Id")
        last_event_id = self.headers.get("Last-Event-ID")
        sess = mock.sessions.get(sid) if sid else None
        if sess is not None and last_event_id is not None and sess.get("pending") is not None:
            # Resume (Streamable HTTP §Resumability): deliver the pending
            # response as the next event on the re-opened stream.
            pending = sess.pop("pending")
            self._sse([f"id: {int(last_event_id) + 1}\n",
                       "event: message\n",
                       f"data: {json.dumps(pending)}\n\n"])
            return
        self._send(405)  # no standalone SSE stream offered

    def do_DELETE(self):
        self._record("DELETE")
        mock = self.mock
        if not mock.allow_delete:
            self._send(405)
            return
        sid = self.headers.get("Mcp-Session-Id")
        if sid in mock.sessions:
            del mock.sessions[sid]
            self._send(200)
        else:
            self._send(404)

    def do_POST(self):
        mock = self.mock
        raw = self._body()
        try:
            msg = json.loads(raw)
            self._record("POST", msg, raw)
        except json.JSONDecodeError:
            self._record("POST", None, raw)
            self._error(None, -32700, "Parse error", status=400)
            return
        method = msg.get("method")
        sid = self.headers.get("Mcp-Session-Id")

        # --- initialize: new session ---
        if method == "initialize":
            new_sid = uuid.uuid4().hex
            mock.sessions[new_sid] = {"initialized": False, "pending": None}
            self._jsonrpc({"jsonrpc": "2.0", "id": msg.get("id"), "result": {
                "protocolVersion": mock.protocol_version,
                "capabilities": mock.capabilities,
                "serverInfo": {"name": "mock-mcp", "version": "1.0.0"},
            }}, 200, {"MCP-Session-Id": new_sid})
            return

        # --- everything else needs the session and the version header ---
        if not sid:
            self._error(msg, -32000, "Bad Request: Mcp-Session-Id header required", 400)
            return
        sess = mock.sessions.get(sid)
        if sess is None:
            self._send(404)  # session terminated by the server
            return
        if mock.require_version_header and not self.headers.get("MCP-Protocol-Version"):
            self._error(msg, -32000, "Bad Request: MCP-Protocol-Version header required", 400)
            return

        # --- notifications ---
        if "id" not in msg:
            if method == "notifications/initialized":
                sess["initialized"] = True
            self._send(202)
            return

        # --- requests ---
        if mock.require_initialized and not sess["initialized"]:
            self._error(msg, -32002, "Server not initialized")
            return
        if method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": TOOLS}}
            notification = {"jsonrpc": "2.0", "method": "notifications/message",
                            "params": {"level": "info", "data": "listing tools"}}
            self._sse([f"event: message\ndata: {json.dumps(notification)}\n\n",
                       f"id: 1\ndata: {json.dumps(resp)}\n\n"])
            if mock.expire_session_on_tools_list:
                del mock.sessions[sid]
            return
        if method == "tools/call":
            name = msg["params"].get("name")
            args = msg["params"].get("arguments") or {}
            if name in ("fail", "diag_fail"):
                result = {"content": [{"type": "text", "text": "boom"}], "isError": True}
            else:
                result = {"content": [{"type": "text",
                                       "text": json.dumps({"tool": name, "arguments": args})}]}
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
            if mock.close_before_response:
                # 2025-11-25: prime with an event id, hint retry, close the
                # connection before the response; deliver on resume.
                sess["pending"] = resp
                self._sse(["id: 1\ndata:\n\n", "retry: 100\n\n"])
                return
            self._jsonrpc(resp)
            return
        if method == "ping":
            self._jsonrpc({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
            return
        if method == "prompts/list" and "prompts" in mock.capabilities:
            self._jsonrpc({"jsonrpc": "2.0", "id": msg["id"], "result": {"prompts": []}})
            return
        if method == "resources/list" and "resources" in mock.capabilities:
            self._jsonrpc({"jsonrpc": "2.0", "id": msg["id"], "result": {"resources": []}})
            return
        self._error(msg, -32601, f"Method not found: {method}")


class MockMcpServer:
    """Runs the mock on 127.0.0.1 with an ephemeral port; ``url`` is the MCP
    endpoint (``http://127.0.0.1:<port>/mcp``)."""

    def __init__(self, protocol_version="2025-11-25", capabilities=("tools",),
                 expire_session_on_tools_list=False, close_before_response=False,
                 require_initialized=True, require_version_header=True, allow_delete=True):
        self.protocol_version = protocol_version
        self.capabilities = {name: {} for name in capabilities}
        self.expire_session_on_tools_list = expire_session_on_tools_list
        self.close_before_response = close_before_response
        self.require_initialized = require_initialized
        self.require_version_header = require_version_header
        self.allow_delete = allow_delete
        self.sessions = {}
        self.requests = []
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.mock = self
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/mcp"

    def messages(self, method):
        """Recorded JSON-RPC messages with the given method."""
        return [r["message"] for r in self.requests
                if r["message"] is not None and r["message"].get("method") == method]

    def requests_with(self, http_method):
        return [r for r in self.requests if r["http_method"] == http_method]

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)
