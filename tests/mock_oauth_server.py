"""Mock OAuth 2.1 authorization server + RFC 9728 protected-resource metadata
for exercising mcpTester's MCP authorization flow. Standard library only.

Served from one ephemeral port (``http://127.0.0.1:<port>``):

  GET  /.well-known/oauth-protected-resource/mcp     RFC 9728 PRM (path-inserted)
  GET  /.well-known/oauth-protected-resource         RFC 9728 PRM (root fallback)
  GET  /.well-known/oauth-authorization-server/tenant1   RFC 8414 AS metadata
                                                     (ONLY at the path-inserted URL)
  POST /tenant1/register                             RFC 7591 DCR
  GET  /tenant1/authorize                            -> 302 redirect_uri?code&state&iss
  POST /tenant1/token                                -> access token (PKCE verified)
  POST /mcp                                          -> 401 + WWW-Authenticate challenge
  GET  /mcp                                          -> 405

Every authorize / token / registration request is recorded and validated the
way a strict AS would (S256 verifier, resource indicator, client identity).
"""
import base64
import hashlib
import json
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    @property
    def mock(self):
        return self.server.mock

    def _send(self, status, body=b"", content_type="application/json", extra=None):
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

    def _json(self, obj, status=200, extra=None):
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json", extra)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8") if n else ""
        return urllib.parse.parse_qs(raw), raw

    def do_GET(self):
        mock = self.mock
        path = urllib.parse.urlsplit(self.path).path
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        mock.gets.append(self.path)
        prm = {
            "resource": mock.prm_resource or mock.resource,
            "authorization_servers": [mock.issuer],
            "bearer_methods_supported": ["header"],
        }
        if mock.scopes_supported:
            prm["scopes_supported"] = list(mock.scopes_supported)
        if path in (f"/.well-known/oauth-protected-resource{mock.resource_path}",
                    "/.well-known/oauth-protected-resource"):
            self._json(prm)
            return
        if path == f"/.well-known/oauth-authorization-server{mock.issuer_path}":
            metadata = {
                "issuer": mock.as_issuer or mock.issuer,
                "authorization_endpoint": f"{mock.issuer}/authorize",
                "token_endpoint": f"{mock.issuer}/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code"],
                "code_challenge_methods_supported": list(mock.pkce_methods),
            }
            if mock.support_dcr:
                metadata["registration_endpoint"] = f"{mock.issuer}/register"
            self._json(metadata)
            return
        if path == f"{mock.issuer_path}/authorize":
            mock.authorize_requests.append(query)
            problem = mock.check_authorize(query)
            if problem:
                self._send(400, json.dumps({"error": "invalid_request", "error_description": problem}).encode())
                return
            code = secrets.token_urlsafe(16)
            mock.codes[code] = {
                "challenge": query["code_challenge"][0],
                "client_id": query["client_id"][0],
                "resource": (query.get("resource") or [None])[0],
            }
            params = {"code": code, "state": query["state"][0], "iss": mock.issuer}
            location = query["redirect_uri"][0] + "?" + urllib.parse.urlencode(params)
            self._send(302, b"", None, {"Location": location})
            return
        if path == mock.resource_path:
            self._send(405)
            return
        self._send(404, b'{"error":"not_found"}')

    def do_POST(self):
        mock = self.mock
        path = urllib.parse.urlsplit(self.path).path
        if path == mock.resource_path:
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            mock.resource_requests.append(self.headers.get("Authorization"))
            challenge = (f'Bearer error="invalid_token", '
                         f'error_description="Bearer token required", '
                         f'resource_metadata="{mock.base}/.well-known/oauth-protected-resource{mock.resource_path}"')
            if mock.challenge_scope:
                challenge += f', scope="{mock.challenge_scope}"'
            self._send(401, b'{"error":"unauthorized"}', "application/json",
                       {"WWW-Authenticate": challenge})
            return
        if path == f"{mock.issuer_path}/register":
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode("utf-8")
            reg = json.loads(body)
            reg["_authorization"] = self.headers.get("Authorization")
            mock.registrations.append(reg)
            client = {"client_id": mock.dcr_client_id, "client_id_issued_at": 1,
                      "redirect_uris": reg.get("redirect_uris"), "grant_types": reg.get("grant_types")}
            if mock.dcr_client_secret:
                client["client_secret"] = mock.dcr_client_secret
            self._json(client, 201)
            return
        if path == f"{mock.issuer_path}/token":
            form, raw = self._form()
            record = {"form": form, "raw": raw, "authorization": self.headers.get("Authorization")}
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Basic "):
                user, _, pwd = base64.b64decode(auth[6:]).decode("utf-8").partition(":")
                record["basic_user"] = urllib.parse.unquote(user)
                record["basic_pass"] = urllib.parse.unquote(pwd)
            mock.token_requests.append(record)
            problem = mock.check_token(form, record)
            if problem:
                self._json({"error": "invalid_request", "error_description": problem}, 400)
                return
            self._json({"access_token": mock.access_token, "token_type": "Bearer",
                        "expires_in": 3600, "scope": " ".join(form.get("scope", []))})
            return
        self._send(404, b'{"error":"not_found"}')


class MockOAuthServer:
    def __init__(self, issuer_path="/tenant1", resource_path="/mcp",
                 challenge_scope="mcp:tools", scopes_supported=("mcp:tools", "mcp:read"),
                 pkce_methods=("S256",), prm_resource=None, as_issuer=None,
                 require_resource=True, support_dcr=True,
                 dcr_client_id="mock-dcr-client", dcr_client_secret=None,
                 access_token="mock-access-token"):
        self.issuer_path = issuer_path
        self.resource_path = resource_path
        self.challenge_scope = challenge_scope
        self.scopes_supported = tuple(scopes_supported)
        self.pkce_methods = tuple(pkce_methods)
        self.prm_resource = prm_resource
        self.as_issuer = as_issuer
        self.require_resource = require_resource
        self.support_dcr = support_dcr
        self.dcr_client_id = dcr_client_id
        self.dcr_client_secret = dcr_client_secret
        self.access_token = access_token
        self.gets = []                 # requested GET paths (discovery order)
        self.registrations = []        # DCR request bodies
        self.authorize_requests = []   # parsed query dicts
        self.token_requests = []       # dicts with form / authorization info
        self.resource_requests = []    # Authorization headers sent to /mcp
        self.codes = {}
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.mock = self
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    @property
    def issuer(self):
        return self.base + self.issuer_path

    @property
    def resource(self):
        return self.base + self.resource_path

    def check_authorize(self, q):
        """Return a problem description (-> 400) or None."""
        if q.get("response_type") != ["code"]:
            return "response_type must be code"
        if q.get("client_id") not in (["mock-dcr-client"], ["pre-registered"], ["mock-dcr-client-secret"]):
            return "unknown client_id"
        if q.get("code_challenge_method") != ["S256"]:
            return "code_challenge_method must be S256"
        if not q.get("code_challenge"):
            return "code_challenge required"
        if not q.get("state"):
            return "state required"
        if self.require_resource and q.get("resource") != [self.resource]:
            return f"resource indicator must be {self.resource}"
        return None

    def check_token(self, form, record):
        if form.get("grant_type") != ["authorization_code"]:
            return "grant_type must be authorization_code"
        code = (form.get("code") or [None])[0]
        issued = self.codes.get(code)
        if not issued:
            return "unknown code"
        verifier = (form.get("code_verifier") or [""])[0]
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        if challenge != issued["challenge"]:
            return "PKCE verification failed"
        client_id = (form.get("client_id") or [None])[0] or record.get("basic_user")
        if client_id != issued["client_id"]:
            return "client_id mismatch"
        if self.require_resource and form.get("resource") != [self.resource]:
            return f"resource indicator must be {self.resource}"
        return None

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)
