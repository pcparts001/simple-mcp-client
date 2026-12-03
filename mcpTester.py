#!/usr/bin/env python3
"""
MCP Server Tester
A CLI script to quickly verify the implemented MCP Server (mcpServer.py) from another environment.
Runs on the standard library only; does not use an LLM or function calling.

OAuth 2.1 + PKCE support (optional):
  Only when oauth.enabled=true in mcp_tester_config.json, it performs the
  Authorization Code Flow (+PKCE) with the IdP and attaches the obtained
  Bearer token to all requests. When disabled, it runs unauthenticated as before.

Protocol compliance (Streamable HTTP transport only; see README):
  MCP 2025-11-25 / 2025-06-18 lifecycle (initialize, notifications/initialized,
  protocol version + capability negotiation), Streamable HTTP session
  management (Mcp-Session-Id, MCP-Protocol-Version, 404 re-initialization,
  DELETE), SSE responses (notifications before the response, resume via
  Last-Event-ID), and MCP Authorization (OAuth 2.1 + PKCE S256; RFC 9728
  protected resource metadata, RFC 8414 AS metadata, RFC 8707 resource
  parameter, RFC 7591 dynamic client registration).

Usage:
    python3 mcpTester.py [URL] [TOOL_NAME]

Examples:
    python3 mcpTester.py                              # Check http://localhost:9000
    python3 mcpTester.py http://localhost:9000        # Specify the URL explicitly
    python3 mcpTester.py http://192.168.1.10:9000     # Verify a server in another environment
    MCP_SERVER_URL=http://host:9000 python3 mcpTester.py   # Specify via environment variable

Exit code: all passed=0 / any failure=1
"""

import sys
import os
import re
import json
import time
import base64
import codecs
import hashlib
import secrets
import socket
import threading
import webbrowser
from datetime import date, timedelta
import urllib.parse
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs


# --- Color output (omit escape sequences when not a TTY) ---
_USE_COLOR = sys.stdout.isatty()


def _c(code, text):
    if not _USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def green(t):
    return _c("92", t)


def red(t):
    return _c("91", t)


def cyan(t):
    return _c("96", t)


def yellow(t):
    return _c("93", t)


def bold(t):
    return _c("1", t)


# JSON-RPC standard error code meanings
JSONRPC_ERRORS = {
    -32700: "Parse error",
    -32600: "Invalid Request",
    -32601: "Method not found",
    -32602: "Invalid params",
    -32603: "Internal error",
}


# ===========================================================================
# OAuth 2.1 + PKCE client (standard library only)
# ===========================================================================

def generate_pkce():
    """Generate a PKCE pair (code_verifier, code_challenge) using S256."""
    verifier = secrets.token_urlsafe(64)  # 43-128 characters
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _format_http_error(e, max_body=500):
    """Render an urllib HTTPError into a compact one-line diagnostic: status
    line plus the (truncated) body.

    Headers are intentionally omitted here. Every caller already prints the
    full response — status, ALL headers, body — via _dump_http_error_lines
    just before raising, so emitting the headers again in this message would
    duplicate them as one long, hard-to-read line in the surrounding
    "Route X failed (...)" summary. The body is kept because it often carries
    the server's human-readable reason (e.g. the text behind an HTTP 500).
    """
    try:
        body = _read_capped(e, max_body).decode("utf-8", errors="replace").strip()
    except Exception:
        body = ""
    if len(body) > max_body:
        body = body[:max_body] + f" ... ({len(body)} bytes total)"
    parts = [f"HTTP {e.code} {e.reason}"]
    if body:
        parts.append(f"body={body}")
    return " | ".join(parts)


def _dump_request_lines(method, url, headers, body=None, max_body=800):
    """Build a multi-line trace of an outgoing HTTP request for logging.

    Returns a list of lines: the request line (">> METHOD URL"), every header
    verbatim, then the body (truncated). Emitting the full request makes it
    possible to see exactly what was sent when a discovery step fails — which
    header the server rejected, whether the Accept was right, etc.
    """
    lines = [f">> {method} {url}"]
    for k, v in (headers or {}).items():
        lines.append(f"   {k}: {v}")
    if body is not None:
        b = body if isinstance(body, str) else body.decode("utf-8", errors="replace")
        if len(b) > max_body:
            b = b[:max_body] + f" ... ({len(b)} bytes total)"
        lines.append(f"   body: {b}")
    return lines


def _dump_http_error_lines(e, max_body=1000):
    """Build a multi-line trace of an HTTPError response for logging.

    Includes the status line, EVERY response header (no allowlist filter, so
    vendor trace headers survive), and the (truncated) body. Used to print the
    raw server response when a discovery request fails, complementing the
    one-line summary embedded in the RuntimeError message.
    """
    try:
        body = _read_capped(e, max_body).decode("utf-8", errors="replace").strip()
    except Exception:
        body = ""
    if len(body) > max_body:
        body = body[:max_body] + f" ... ({len(body)} bytes total)"
    lines = [f"<< HTTP {e.code} {e.reason}"]
    if getattr(e, "headers", None):
        for k, v in e.headers.items():
            lines.append(f"   {k}: {v}")
    if body:
        lines.append(f"   body: {body}")
    return lines


def _dump_response_lines(resp, body_text, max_body=1000):
    """Build a multi-line trace of a successful HTTP response for logging.

    Mirrors _dump_http_error_lines but for a non-error response: status line,
    every header, then the (truncated) body. Pass body_text="" to skip the body
    (used when the body is a held-open stream that must not be read).
    """
    status = getattr(resp, "status", None) or resp.getcode()
    bt = body_text or ""
    if len(bt) > max_body:
        bt = bt[:max_body] + f" ... ({len(bt)} bytes total)"
    lines = [f"<< HTTP {status}"]
    if getattr(resp, "headers", None):
        for k, v in resp.headers.items():
            lines.append(f"   {k}: {v}")
    if bt:
        lines.append(f"   body: {bt}")
    return lines


def _close_quietly(fp):
    """Close an HTTPError / response body (file-like) ignoring errors. urllib's
    HTTPError wraps a temporary file that must be closed to avoid ResourceWarning
    leaks when the body was only partially read."""
    try:
        fp.close()
    except Exception:
        pass


def _print_detail(tag, lines):
    """Print each line prefixed with a category tag (e.g. "[discover]")."""
    for line in lines:
        print(f"   {tag} {line}")


# ---------------------------------------------------------------------------
# HTTP helpers: hardened urllib wrappers that prevent the SSE / redirect
# hangs which block discovery when an MCP gateway answers a well-known GET
# with an event-stream or a 302 to the IdP login page. They guarantee:
#   * 3xx responses are NOT auto-followed (we stay on the metadata URL)
#   * only application/json bodies are decoded (reject SSE/HTML early)
#   * the body is read with a hard cap (no unbounded blocking on streams)
# ---------------------------------------------------------------------------

_MAX_BODY_BYTES = 65536  # cap when reading response bodies

# MCP Streamable HTTP requires the client to accept BOTH json and event-stream
# on every request; many MCP gateways reject a single-type Accept with 406/400.
_MCP_ACCEPT = "application/json, text/event-stream"

# Protocol versions this client implements, newest first. The newest is sent in
# `initialize`; a server answering with any other value is treated as an
# unsupported version (lifecycle: the client SHOULD disconnect).
SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Do not auto-follow 3xx. Surface the redirect as an HTTPError so the
    status code and headers (Location, WWW-Authenticate) stay accessible.

    Returning ``None`` is NOT enough: ``http_error_30x`` swallows a None
    return and hands the 3xx back as a normal response without raising.
    Raising HTTPError is the verified way to stop the redirect chain.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


# build_opener *replaces* the default HTTPRedirectHandler with our subclass
# while keeping ProxyHandler/HTTPSHandler etc., so no regression for TLS/proxy.
_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _is_json_content_type(ct):
    """True when Content-Type is application/json (ignores '; charset=...')."""
    if not ct:
        return False
    return ct.split(";", 1)[0].strip().lower() == "application/json"


def _read_capped(resp, limit=_MAX_BODY_BYTES):
    """Read at most ``limit`` bytes from ``resp``.

    Both http.client.HTTPResponse.read and urllib.error.HTTPError.read accept
    a size argument and return immediately once that many bytes arrive, so a
    streaming/event-stream body cannot block us indefinitely.
    """
    return resp.read(limit + 1)[:limit]


def _is_timeout(exc):
    """True when ``exc`` (or its ``.reason``, for urllib.error.URLError) is a
    socket read/connect timeout. Such a timeout on the health-check GET does
    NOT mean the server is down — auth already succeeded and the backend is
    responding; the GET simply streams or is slow — so callers can treat it
    as 'reachable, continue' rather than a hard failure.
    """
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return True
    reason = getattr(exc, "reason", None)
    return isinstance(reason, (socket.timeout, TimeoutError))


_LINE_END_RE = re.compile(r"\r\n|\r|\n")


class _SseParser:
    """Incremental Server-Sent Events parser (WHATWG HTML LS §9.2.6 subset).

    ``feed()`` accepts arbitrary text chunks (a CRLF pair may be split across
    chunks) and returns the events dispatched by that chunk, in order. Each
    event is ``{"data": str, "event": str, "id": str|None}``. Parser state:

      last_event_id  value of the most recent ``id:`` field (the SSE "last event
                     ID string"), sent as ``Last-Event-ID`` when resuming a stream
      retry_ms       most recent ``retry:`` field in milliseconds, None if absent
                     (applied immediately, as the SSE spec requires)

    An event is dispatched only at a blank line; an unfinished trailing block is
    kept for the next ``feed()``. Comment lines (``: ping``) are ignored, and a
    block without ``data:`` still updates ``last_event_id`` / ``retry_ms``
    (this is how the 2025-11-25 "priming" event and ``retry`` hints arrive).
    """

    def __init__(self):
        self._buf = ""
        self._data = []
        self._event = ""
        self._id = None  # persists across events (SSE: the buffer is not reset)
        self.last_event_id = None
        self.retry_ms = None

    def feed(self, chunk):
        self._buf += chunk
        events = []
        # Process complete lines only; an unterminated trailing line stays in
        # the buffer. A lone trailing "\r" is kept too: it may be the first
        # half of a "\r\n" pair.
        pos = 0
        while True:
            m = _LINE_END_RE.search(self._buf, pos)
            if not m:
                break
            if m.group() == "\r" and m.end() == len(self._buf):
                break
            events.extend(self._line(self._buf[pos:m.start()]))
            pos = m.end()
        self._buf = self._buf[pos:]
        return events

    def _line(self, line):
        if line == "":
            return self._dispatch()
        if line.startswith(":"):
            return []  # comment / heartbeat
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "data":
            self._data.append(value)
        elif field == "event":
            self._event = value
        elif field == "id":
            if "\x00" not in value:
                self._id = value
        elif field == "retry":
            if value.isascii() and value.isdigit():
                self.retry_ms = int(value)
        return []

    def _dispatch(self):
        if self._id is not None:
            self.last_event_id = self._id
        event = None
        if self._data:
            event = {"data": "\n".join(self._data), "event": self._event, "id": self._id}
        self._data, self._event = [], ""
        return [event] if event else []


def _match_jsonrpc_response(message, expected_id):
    """Return the JSON-RPC response object whose ``id`` equals ``expected_id``
    (JSON-RPC 2.0: the response id MUST be the request id), or None. Accepts
    a single message or a batch array; notifications / server requests /
    unrelated responses are skipped.
    """
    for m in (message if isinstance(message, list) else [message]):
        if (isinstance(m, dict) and "id" in m and m["id"] == expected_id
                and ("result" in m or "error" in m)):
            return m
    return None


def _find_jsonrpc_response(events, expected_id):
    """First JSON-RPC response for ``expected_id`` among parsed SSE events.

    Streamable HTTP lets the server send requests and notifications before the
    response on the same stream; those carry other ids (or none) and are
    skipped here instead of being mistaken for the response.
    """
    for ev in events:
        try:
            message = json.loads(ev["data"])
        except json.JSONDecodeError:
            continue  # non-JSON data (keepalives etc.)
        found = _match_jsonrpc_response(message, expected_id)
        if found is not None:
            return found
    return None


def _read_sse_response(resp, parser, expected_id, limit=_MAX_BODY_BYTES):
    """Read SSE events from an open (possibly held-open) response until the
    JSON-RPC response for ``expected_id`` arrives, the stream ends (EOF), the
    read times out, or ``limit`` bytes were consumed. Returns the response
    dict or None. ``parser`` keeps the Last-Event-ID / retry state for resume.

    ``read1`` returns as soon as any bytes are available (at most one raw
    read), so an idling stream never blocks on a fixed-size buffer fill.
    """
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    total = 0
    while total < limit:
        try:
            chunk = resp.read1(4096)
        except (socket.timeout, TimeoutError):
            return None
        if not chunk:
            return None  # EOF: the server closed the stream
        total += len(chunk)
        found = _find_jsonrpc_response(parser.feed(decoder.decode(chunk)), expected_id)
        if found is not None:
            return found
    return None


def _parse_www_auth_param(www_authenticate, name):
    """Extract parameter ``name`` from a WWW-Authenticate header (RFC 9728 §5.1
    ``resource_metadata``, RFC 6750 §3 ``scope``, ...).

    Accepts both quoted (name="value") and bare (name=value) forms, tolerating
    surrounding spaces. Returns the value or None if the parameter is absent.
    """
    m = re.search(
        rf'{re.escape(name)}\s*=\s*("(?P<q>[^"]+)"|(?P<b>[^\s,]+))',
        www_authenticate or "",
    )
    return (m.group("q") or m.group("b")) if m else None


# OAuth 2.1 §1.5: redirect URIs must be localhost or HTTPS; authorization server
# endpoints must be HTTPS. Plain http is tolerated on the loopback only (local
# test IdPs), with a warning.
_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")


def _require_https(url, what):
    """Enforce OAuth 2.1 §1.5 communication security on ``url``: HTTPS, or
    plain http on a loopback host (warned). Raises ValueError otherwise."""
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme == "https":
        return
    if scheme == "http" and host in _LOOPBACK_HOSTS:
        print(yellow(f"   [warn] {what} uses plain http on loopback ({url}); "
                     f"allowed for local testing only"))
        return
    raise ValueError(f"{what} MUST use https (OAuth 2.1 §1.5): {url!r}")


def _canonical_resource_uri(url):
    """Canonical MCP server URI for the RFC 8707 ``resource`` parameter
    (MCP Authorization, "Canonical Server URI"): lowercase scheme and host,
    no trailing slash (assumed not semantically significant), no fragment, no
    userinfo. Raises ValueError otherwise."""
    parts = urllib.parse.urlsplit(url)
    if parts.fragment:
        raise ValueError(f"resource URI MUST NOT contain a fragment: {url!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"resource URI MUST NOT contain userinfo: {url!r}")
    if not parts.scheme or not parts.netloc:
        raise ValueError(f"resource_url must be absolute: {url!r}")
    host = (parts.hostname or "").lower()
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host if parts.port is None else f"{host}:{parts.port}"
    return urllib.parse.urlunsplit(
        (parts.scheme.lower(), netloc, parts.path.rstrip("/"), parts.query, ""))


def _http_get_json(url, timeout=15, max_bytes=_MAX_BODY_BYTES, accept=_MCP_ACCEPT,
                   log_tag="[discover]"):
    """GET ``url`` and return the decoded JSON object.

    Hardened for discovery against an MCP gateway that may answer a well-known
    GET with an event-stream or a redirect to an IdP login page:
      1. no auto-follow of 3xx
      2. Accept advertises both application/json and text/event-stream
         (MCP Streamable HTTP requires both; defaults to _MCP_ACCEPT)
      3. reject any non-application/json Content-Type immediately
      4. read the body with a hard cap (never block on a stream)
    Any failure is normalized to a RuntimeError so callers can fall back.
    Pass accept="application/json" when talking to a plain IdP endpoint.

    The full request and the full response (status, every header, body) are
    printed under ``log_tag`` so a discovery failure shows exactly what was sent
    and what came back. ``log_tag`` defaults to "[discover]"; use "[debug]" for
    IdP (authorization server) metadata fetches.
    """
    req = urllib.request.Request(url, headers={"Accept": accept})
    _print_detail(log_tag, _dump_request_lines("GET", url, {"Accept": accept}))
    try:
        resp = _NO_REDIRECT_OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        _print_detail(log_tag, _dump_http_error_lines(e))
        summary = _format_http_error(e)
        _close_quietly(e)
        raise RuntimeError(f"{summary} at {url}")
    except urllib.error.URLError as e:
        print(f"   {log_tag} << URLError: {e.reason}")
        raise RuntimeError(f"Failed to fetch ({e.reason}) at {url}")
    with resp:
        status = getattr(resp, "status", None) or resp.getcode()
        ct = resp.headers.get("Content-Type", "")
        body = _read_capped(resp, max_bytes).decode("utf-8", errors="replace")
        _print_detail(log_tag, _dump_response_lines(resp, body))
        if not _is_json_content_type(ct):
            raise RuntimeError(
                f"Expected application/json at {url} (HTTP {status}), "
                f"got Content-Type {ct!r}"
            )
    try:
        return json.loads(body)
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"Invalid JSON at {url}: {e}; body[:200]={body[:200]!r}"
        )


def _build_resource_metadata_url(resource_url, suffix="oauth-protected-resource"):
    """Build the RFC 9728 §3 protected-resource metadata URL.

    ``/.well-known/<suffix>`` is inserted BETWEEN the host and the path/query
    (not appended at the end). Per RFC 9728 §3:
      https://h.ex.com           -> https://h.ex.com/.well-known/oauth-protected-resource
      https://h.ex.com/r1        -> https://h.ex.com/.well-known/oauth-protected-resource/r1
      https://h.ex.com/a/b/c?q=1 -> https://h.ex.com/.well-known/oauth-protected-resource/a/b/c?q=1
    Idempotent: returns the input unchanged if it already contains the suffix.
    """
    parts = urllib.parse.urlsplit(resource_url)
    if not parts.scheme or not parts.netloc:
        raise ValueError(f"resource_url must be absolute: {resource_url!r}")
    path = parts.path or ""
    if f".well-known/{suffix}" in path:
        return resource_url
    rest = path.lstrip("/")
    new_path = (f"/.well-known/{suffix}/{rest}" if rest
                else f"/.well-known/{suffix}")
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def _build_origin_metadata_url(resource_url, suffix="oauth-protected-resource"):
    """Practical fallback: ignore the path and use the origin's well-known URL.

    Many MCP gateways publish one shared metadata document at the origin
    regardless of the tenant/server path.
    """
    parts = urllib.parse.urlsplit(resource_url)
    if not parts.scheme or not parts.netloc:
        raise ValueError(f"resource_url must be absolute: {resource_url!r}")
    return f"{parts.scheme}://{parts.netloc}/.well-known/{suffix}"


def _validate_resource(metadata, expected_resource_url, via="", strict=True):
    """RFC 9728 §3.3: metadata['resource'] MUST match the resource it was
    fetched for; on mismatch the metadata MUST NOT be used.

    With strict=True (default) a mismatch raises RuntimeError, so discovery
    falls through to the next route. With strict=False
    (oauth.allow_resource_mismatch=true) it only warns, to tolerate gateways
    that normalize the resource path differently.
    """
    if not isinstance(metadata, dict):
        return
    got = metadata.get("resource")
    exp = (expected_resource_url or "").rstrip("/")
    if got and str(got).rstrip("/") != exp:
        msg = (f"resource mismatch via {via}: metadata.resource={got!r} "
               f"expected={exp!r} (RFC 9728 §3.3: metadata MUST NOT be used)")
        if strict:
            raise RuntimeError(msg)
        print(yellow(f"   [discover] {msg} — tolerated by "
                     f"oauth.allow_resource_mismatch=true"))


def _build_as_metadata_urls(issuer):
    """Candidate AS metadata URLs in the order MCP Authorization (2025-11-25)
    requires clients to try: RFC 8414 §3.1 path insertion first, then OIDC
    discovery with path insertion, then OIDC discovery with path appending
    (for issuers that have a path component)."""
    base = issuer.rstrip("/")
    parts = urllib.parse.urlsplit(base)
    path = parts.path.strip("/")
    root = f"{parts.scheme}://{parts.netloc}"
    if not path:
        return [
            f"{root}/.well-known/oauth-authorization-server",  # RFC 8414
            f"{root}/.well-known/openid-configuration",        # OIDC Discovery
        ]
    return [
        f"{root}/.well-known/oauth-authorization-server/{path}",  # RFC 8414 §3.1
        f"{root}/.well-known/openid-configuration/{path}",        # OIDC, path insertion
        f"{base}/.well-known/openid-configuration",                # OIDC, path appending
    ]


def _validate_as_issuer(metadata, issuer):
    """RFC 8414 §3.3 / OIDC Discovery: the metadata ``issuer`` MUST be
    identical to the issuer URL used to locate it (trailing slash tolerated)."""
    got = metadata.get("issuer") if isinstance(metadata, dict) else None
    if not got:
        raise RuntimeError("AS metadata has no 'issuer' field")
    if str(got).rstrip("/") != issuer.rstrip("/"):
        raise RuntimeError(
            f"AS metadata issuer mismatch: metadata.issuer={got!r} "
            f"expected={issuer!r} (RFC 8414 §3.3: MUST be identical)")


def _check_pkce_support(metadata):
    """MCP Authorization (2025-11-25): clients MUST verify PKCE support through
    ``code_challenge_methods_supported`` in the AS metadata and refuse to
    proceed without S256."""
    methods = metadata.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or "S256" not in methods:
        raise RuntimeError(
            "AS metadata does not advertise PKCE S256 via "
            f"'code_challenge_methods_supported' (got {methods!r}); MCP clients "
            "MUST refuse to proceed without PKCE")


def fetch_as_metadata(issuer, timeout=15):
    """Fetch the IdP's metadata, trying the well-known URLs in the order the
    MCP Authorization spec requires (see _build_as_metadata_urls). Each
    candidate must carry an ``issuer`` identical to the one used to locate it
    (RFC 8414 §3.3)."""
    errors = []
    for url in _build_as_metadata_urls(issuer):
        print(f"   [debug] trying AS metadata: {url}")
        try:
            _require_https(url, "authorization server metadata URL")
            metadata = _http_get_json(url, timeout=timeout, accept="application/json",
                                      log_tag="[debug]")
            _validate_as_issuer(metadata, issuer)
            return metadata
        except (RuntimeError, ValueError) as e:
            print(f"   [debug] -> {e}, trying next candidate...")
            errors.append(f"{url}: {e}")
    raise RuntimeError("Failed to fetch AS metadata from all candidates: "
                      + " | ".join(errors))


def register_client(registration_endpoint, redirect_uri, scope,
                    client_name="mcpTester",
                    token_endpoint_auth_method="none",
                    initial_access_token="", timeout=30):
    """Register a new OAuth client via RFC 7591 Dynamic Client Registration.

    POSTs a JSON registration request to the AS's registration_endpoint and
    returns the parsed registration response dict (containing at least
    client_id, plus client_secret / client_id_issued_at /
    client_secret_expires_at when the AS issues them).

    Fixed metadata (tool behavior):
      grant_types=["authorization_code"], response_types=["code"]
    Derivable from existing config:
      redirect_uris=[redirect_uri], scope=scope (omitted when empty)
    Customizable via caller (defaults shown):
      client_name, token_endpoint_auth_method
    Optional Initial Access Token (RFC 7591 §3.2.1):
      sent as Authorization: Bearer <initial_access_token> when provided.
    """
    metadata = {
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": token_endpoint_auth_method,
    }
    if scope:
        metadata["scope"] = scope
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if initial_access_token:
        headers["Authorization"] = f"Bearer {initial_access_token}"

    data = json.dumps(metadata).encode("utf-8")
    req = urllib.request.Request(
        registration_endpoint, data=data, headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        _close_quietly(e)
        hint = ""
        if e.code in (401, 403):
            hint = (" (hint: AS may require an Initial Access Token "
                    "— set oauth.dcr_options.initial_access_token)")
        raise RuntimeError(
            f"DCR endpoint returned HTTP {e.code}: {detail[:300]}{hint}"
        )
    except urllib.error.URLError as e:
        raise RuntimeError(f"Failed to reach DCR endpoint ({e.reason})")

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise RuntimeError(f"DCR returned non-JSON body: {body[:300]}")
    if not payload.get("client_id"):
        raise RuntimeError(f"DCR response missing client_id: {payload}")
    return payload


# ---------------------------------------------------------------------------
# [1] RFC 9728: discover the IdP (authorization server) from the protected
#     resource (the MCP server) when `issuer` is not configured.
# ---------------------------------------------------------------------------

def fetch_protected_resource_metadata(meta_url, timeout=15):
    """Fetch the RFC 9728 protected-resource metadata document at ``meta_url``
    and return the parsed JSON. URL construction (RFC §3 host/path insertion)
    is handled by _build_resource_metadata_url / _build_origin_metadata_url.
    """
    print(f"   [discover] trying protected resource metadata: {meta_url}")
    _require_https(meta_url, "protected resource metadata URL")
    return _http_get_json(meta_url, timeout=timeout)


def _extract_issuer_from_protected_metadata(metadata):
    """Pull the authorization server (issuer) URI out of RFC 9728 metadata,
    using the first entry of `authorization_servers`.
    """
    if not isinstance(metadata, dict):
        raise ValueError("Protected resource metadata is not a JSON object")
    servers = metadata.get("authorization_servers")
    if not isinstance(servers, list) or not servers:
        raise ValueError("Protected resource metadata has no 'authorization_servers'")
    issuer = servers[0].strip() if isinstance(servers[0], str) else ""
    if not issuer:
        raise ValueError("'authorization_servers' is present but empty")
    return issuer


def _probe_401_challenge(resource_url, timeout=15):
    """[Route B] Trigger a 401 by sending an unauthenticated JSON-RPC
    `initialize`, read the `WWW-Authenticate` header to find a
    `resource_metadata` URL (and the challenge `scope`, if any), and fetch
    that metadata document. Returns (parsed JSON, challenge scope or None).

    Uses the no-redirect opener and never reads the 401 body, so an
    event-stream or HTML 401 cannot block us.

    The full outgoing POST and the full response (status, every header, body)
    are printed, so a non-401 reply (e.g. an MCP gateway that answers with a
    500 instead of a proper challenge) leaves a complete trace of what the
    server actually returned.
    """
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": LATEST_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcpTester", "version": "1.0.0"},
        },
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": _MCP_ACCEPT}
    target = resource_url.rstrip("/")
    _print_detail("[discover]", _dump_request_lines("POST", target, headers, data))
    req = urllib.request.Request(target, data=data, headers=headers, method="POST")
    try:
        resp = _NO_REDIRECT_OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        _print_detail("[discover]", _dump_http_error_lines(e))
        _close_quietly(e)
        if e.code != 401:
            raise RuntimeError(
                f"Expected 401 challenge but got HTTP {e.code} "
                f"({_format_http_error(e)})"
            )
        www_auth = e.headers.get("WWW-Authenticate", "")
        if not www_auth:
            raise RuntimeError(
                "401 returned without a WWW-Authenticate header "
                f"(header was empty; status {_format_http_error(e)})"
            )
        meta_url = _parse_www_auth_param(www_auth, "resource_metadata")
        if not meta_url:
            raise RuntimeError(
                "WWW-Authenticate has no resource_metadata parameter "
                f"(header: {www_auth[:200]!r})"
            )
        scope = _parse_www_auth_param(www_auth, "scope")
        if scope:
            print(f"   [discover] 401 challenge scope: {scope}")
        print(f"   [discover] 401 resource_metadata pointed to: {meta_url}")
        _require_https(meta_url, "protected resource metadata URL")
        return _http_get_json(meta_url, timeout=timeout), scope
    except urllib.error.URLError as e:
        print(f"   [discover] << URLError: {e.reason}")
        raise RuntimeError(f"Failed to reach resource for 401 probe ({e.reason})")
    # No 401 raised -> the resource returned a success status. The body is NOT
    # read because an MCP Streamable HTTP server may answer initialize with a
    # held-open SSE stream that would block; the status + headers are enough to
    # explain why no challenge was issued.
    status = getattr(resp, "status", None) or resp.getcode()
    _print_detail("[discover]", _dump_response_lines(resp, ""))
    try:
        resp.close()
    except Exception:
        pass
    raise RuntimeError(
        f"No 401 challenge received (got HTTP {status}; resource may be public)"
    )


def discover_issuer(resource_url, timeout=15, allow_resource_mismatch=False):
    """Discover the authorization server (issuer) URI from the protected
    resource (MCP server) per RFC 9728. Used only when `issuer` is not set.

    Order (RFC 9728 / MCP Authorization: the WWW-Authenticate hint wins):
      B)  401 challenge -> WWW-Authenticate resource_metadata   (preferred)
      A1) RFC §3 strict well-known (host/path insertion)
      A2) origin well-known fallback (path ignored)

    Returns (issuer, protected resource metadata, challenge scope). The
    challenge scope is the `scope` from the 401 WWW-Authenticate header on
    route B (None otherwise). Raises RuntimeError if all routes fail.

    RFC 9728 §3.3: metadata whose `resource` does not match the MCP server
    URL MUST NOT be used, so such a route fails — unless
    allow_resource_mismatch=True (oauth.allow_resource_mismatch), which
    downgrades the mismatch to a warning.
    """
    resource = resource_url.rstrip("/")
    strict = not allow_resource_mismatch
    route_errors = []
    print(f"   [discover] issuer not configured; discovering via RFC 9728: {resource}")

    # Route B: 401 challenge (RFC 9728 §5 — the WWW-Authenticate hint wins)
    try:
        metadata, challenge_scope = _probe_401_challenge(resource, timeout=timeout)
        _validate_resource(metadata, resource, via="401 challenge", strict=strict)
        issuer = _extract_issuer_from_protected_metadata(metadata)
        print(f"   {green('[discover] found AS via 401 WWW-Authenticate:')} {issuer}")
        return issuer, metadata, challenge_scope
    except Exception as e:
        print(f"   {yellow('[discover] Route B (401 challenge) failed')} ({e})")
        route_errors.append(f"401 challenge: {e}")

    # Route A1: RFC 9728 §3 strict well-known (host/path insertion)
    strict_url = _build_resource_metadata_url(resource)
    try:
        metadata = fetch_protected_resource_metadata(strict_url, timeout=timeout)
        _validate_resource(metadata, resource, via="RFC §3.1 strict path", strict=strict)
        issuer = _extract_issuer_from_protected_metadata(metadata)
        print(f"   {green('[discover] found AS via RFC 9728 §3 path:')} {issuer}")
        return issuer, metadata, None
    except Exception as e:
        print(f"   {yellow('[discover] Route A1 (RFC strict path) failed')} ({e})")
        route_errors.append(f"strict path: {e}")

    # Route A2: origin well-known fallback (path ignored)
    origin_url = _build_origin_metadata_url(resource)
    try:
        metadata = fetch_protected_resource_metadata(origin_url, timeout=timeout)
        _validate_resource(metadata, resource, via="origin fallback", strict=strict)
        issuer = _extract_issuer_from_protected_metadata(metadata)
        print(f"   {green('[discover] found AS via origin well-known:')} {issuer}")
        return issuer, metadata, None
    except Exception as e:
        print(f"   {yellow('[discover] Route A2 (origin fallback) failed')} ({e})")
        route_errors.append(f"origin fallback: {e}")

    raise RuntimeError(
        "RFC 9728 discovery exhausted all routes for " + resource + ": "
        + " | ".join(route_errors)
        + ". Set 'issuer' manually in mcp_tester_config.json.")


class _CallbackHandler(BaseHTTPRequestHandler):
    """Temporary HTTP handler (loopback) to receive the authorization code."""

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        # Browsers request /favicon.ico (and may retry the URL) right after the
        # page loads. Recording EVERY GET would overwrite the real callback with
        # an empty query set, which then looks like a CSRF "state mismatch".
        # Only requests that actually carry an authorization response count.
        if "code" not in params and "error" not in params:
            self.send_response(204)
            self.end_headers()
            return
        self.server.auth_params = params
        code = params.get("code", [""])[0]
        err = params.get("error", [""])[0]
        if code:
            body = (b"<html><body><h2>Authentication successful.</h2>"
                    b"<p>You can close this tab and return to the terminal.</p>"
                    b"</body></html>")
        else:
            body = (b"<html><body><h2>Authentication failed: " + err.encode()
                    + b"</h2></body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def wait_for_callback(redirect_uri, expected_state, timeout=300):
    """Start a loopback server and wait for the authorization code via the IdP redirect."""
    parsed = urlparse(redirect_uri)
    host = parsed.hostname or "localhost"
    port = parsed.port or 8080

    httpd = HTTPServer((host, port), _CallbackHandler)
    httpd.auth_params = None
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    started = time.time()
    while httpd.auth_params is None and time.time() - started < timeout:
        time.sleep(0.2)
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)

    if httpd.auth_params is None:
        raise TimeoutError("Authorization callback timed out")

    params = httpd.auth_params
    if params.get("state", [""])[0] != expected_state:
        raise ValueError("State mismatch (possible CSRF attack)")
    if "error" in params:
        err = params.get("error_description", params["error"])[0]
        raise ValueError(f"Authorization error: {err}")
    code = params.get("code", [""])[0]
    if not code:
        raise ValueError("No authorization code received")
    return code


def ask_for_authorization_code(expected_state, redirect_uri):
    """Read the authorization code from the terminal instead of a loopback listener.

    Needed when the IdP only accepts https redirect URIs (Duo, Okta, ...): the
    browser is sent to that https URL (e.g. this MCP server's /oauth/callback,
    which displays the code), and the operator pastes the code here. PKCE still
    protects the exchange — only the holder of the verifier can redeem it.

    Accepts the bare code, or the whole redirect URL / query string that was
    pasted from the browser's address bar (?code=...&state=...).
    """
    print()
    print("── Manual callback ──────────────────────────────────")
    print("   The browser was sent to:")
    print(f"     {redirect_uri}")
    print("   1. Finish the login at the IdP.")
    print("   2. That page shows the authorization code.")
    print("   3. Paste it below and press Enter.")
    try:
        raw = input("   code> ").strip()
    except EOFError:
        raise ValueError("No authorization code provided (stdin closed)") from None
    if not raw:
        raise ValueError("No authorization code provided")

    # Tolerate a pasted redirect URL (the browser's address bar) as well as the
    # bare code, so a redirect that lands in a non-browser can still be pasted.
    if "code=" in raw:
        query = urlparse(raw).query or raw.lstrip("?")
        params = parse_qs(query)
        state = params.get("state", [""])[0]
        if state and expected_state and state != expected_state:
            raise ValueError("State mismatch (possible CSRF attack)")
        code = params.get("code", [""])[0]
        if not code:
            raise ValueError("No authorization code in the pasted value")
        return code
    return raw


def exchange_token(token_endpoint, redirect_uri, client_id, code, code_verifier,
                   client_secret="", resource="", timeout=30):
    """Exchange the authorization code + PKCE verifier for an access token.
    If client_secret is provided, send as a confidential client using HTTP Basic auth.
    Otherwise, send as a public client (PKCE only) with client_id in the body.
    If resource is provided (RFC 8707), include it in the token request as well.
    ASes that mandate audience binding (e.g. Duo) require the same `resource`
    here that was sent in the authorization request, else they return
    invalid_target.
    """
    params = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    if client_secret:
        # Confidential client: RFC 6749 §2.3.1 — form-encode client_id and
        # client_secret, then send them as the Basic auth user name / password.
        creds = "{}:{}".format(urllib.parse.quote(client_id, safe=""),
                               urllib.parse.quote(client_secret, safe=""))
        headers["Authorization"] = "Basic " + base64.b64encode(creds.encode()).decode()
    else:
        # Public client: send client_id in the body
        params["client_id"] = client_id
    if resource:
        params["resource"] = resource

    data = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(token_endpoint, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        _close_quietly(e)
        raise RuntimeError(f"Token endpoint returned HTTP {e.code}: {detail[:300]}")
    if "access_token" not in payload:
        raise RuntimeError(f"No access_token in response: {payload}")
    return payload["access_token"], payload


# --- token cache -------------------------------------------------------
# The IdP issues tokens with a fixed TTL (Duo: 60 minutes) and does NOT issue
# refresh tokens for MCP clients (it drops offline_access), so every run used
# to require a fresh browser round trip. Caching the token on disk keeps a
# measurement session going without re-authenticating.
#
# The cache lives in the same gitignored file that holds the client secret, so
# nothing token-shaped ever reaches git. A safety margin is subtracted from the
# expiry so a request cannot be sent with a token that dies mid-flight.
TOKEN_CACHE_MARGIN_SECONDS = 60


def _load_cached_token(config_path, client_id, resource):
    """Return a still-valid cached access token, or None.

    The cache is keyed by (client_id, resource) so a token minted for one
    gateway/tenant is never reused against another. Entries written by an
    earlier configuration are simply ignored (and later overwritten).
    """
    if not config_path or not os.path.exists(config_path):
        return None
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return None
    cache = (cfg.get("oauth") or {}).get("token_cache") or {}
    token = cache.get("access_token")
    expires_at = cache.get("expires_at")
    if not token or not isinstance(expires_at, (int, float)):
        return None
    if cache.get("client_id") != client_id or cache.get("resource") != resource:
        return None
    if expires_at - TOKEN_CACHE_MARGIN_SECONDS <= time.time():
        return None
    return token, int(expires_at - time.time())


def _save_cached_token(config_path, client_id, resource, token, expires_at):
    """Persist an access token (best effort; failure is never fatal)."""
    if not config_path:
        return
    try:
        cfg = {}
        if os.path.exists(config_path):
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        oauth = cfg.setdefault("oauth", {})
        if token:
            oauth["token_cache"] = {
                "access_token": token,
                "expires_at": expires_at,
                "client_id": client_id,
                "resource": resource,
                "cached_at": int(time.time()),
            }
        else:
            oauth.pop("token_cache", None)
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=4)
            f.write("\n")
    except Exception as e:
        print(yellow(f"   [cache] could not persist the token: {e}"))


def _token_ttl(payload):
    """Seconds until the token expires, from expires_in (default 1h)."""
    try:
        return int(payload.get("expires_in") or 3600)
    except (TypeError, ValueError):
        return 3600


class OAuthClient:
    """OAuth 2.1 public client (PKCE only, no client_secret required)."""

    def __init__(self, oauth_config, resource_url="", timeout=15, config_path=""):
        self.enabled = bool(oauth_config.get("enabled", False))
        self.issuer = (oauth_config.get("issuer") or "").strip()
        self.client_id = (oauth_config.get("client_id") or "").strip()
        self.client_secret = (oauth_config.get("client_secret") or "").strip()
        self.redirect_uri = (oauth_config.get("redirect_uri")
                             or "http://localhost:8080/callback")
        # Scope: an explicitly configured oauth.scope wins; otherwise the spec's
        # selection strategy (401 challenge scope -> scopes_supported -> omit).
        self.scope = str(oauth_config.get("scope") or "").strip()
        self.scope_configured = bool(oauth_config.get("scope"))
        # RFC 8707 resource parameter: on by default (MCP Authorization MUST).
        self.send_resource = bool(oauth_config.get("send_resource", True))
        # RFC 9728 §3.3 resource mismatch: fail by default; true = warn only.
        self.allow_resource_mismatch = bool(oauth_config.get("allow_resource_mismatch", False))
        # Manual callback: an IdP that only accepts https redirect URIs (Duo,
        # Okta, ...) cannot redirect to a loopback http listener, so the code is
        # read from the terminal (or --manual-code) instead of from
        # wait_for_callback(). See the manual_callback docstring in README.
        self.manual_callback = bool(oauth_config.get("manual_callback", False))
        self.dcr = bool(oauth_config.get("dcr", False))
        self.dcr_options = oauth_config.get("dcr_options") or {}
        self.config_path = config_path or ""
        # When dcr=true: if client_id is already configured (e.g. saved from a
        # prior DCR run), it is reused and DCR is skipped in authenticate().
        # Only a missing client_id triggers a fresh registration.
        self.resource_url = resource_url or ""
        self.timeout = timeout
        self.access_token = None
        # Fresh token even if this is the same process started seconds ago.
        self.force_reauth = False
        self.token_from_cache = False

    def authenticate(self):
        """Obtain and return a token via the Authorization Code Flow + PKCE,
        following the MCP Authorization flow: RFC 9728 discovery (when no
        issuer is configured) -> RFC 8414 AS metadata (issuer + PKCE capability
        checked) -> optional RFC 7591 DCR -> authorize (RFC 8707 resource,
        scope per the spec's selection strategy) -> token (same resource)."""
        # Debug: print the loaded config values and the URL being accessed
        issuer_display = (self.issuer or
                          "(not set — will auto-discover via RFC 9728)")
        print(f"   [config] issuer        = {issuer_display}")
        if self.dcr:
            if self.client_id:
                print("   [config] client_id     = (configured; DCR will be skipped)")
                print("   [config] client_secret = (configured; DCR will be skipped)")
            else:
                print("   [config] client_id     = (not set; will register via DCR)")
                print("   [config] client_secret = (not set; will register via DCR)")
        else:
            print(f"   [config] client_id     = {self.client_id}")
            print(f"   [config] client_secret = {'(set)' if self.client_secret else '(none)'}")
        print(f"   [config] redirect_uri  = {self.redirect_uri}")
        _require_https(self.redirect_uri, "redirect_uri")  # OAuth 2.1 §1.5
        if self.send_resource:
            if not self.resource_url:
                raise ValueError(
                    "send_resource is enabled but no resource URL (server URL) "
                    "is available to send"
                )
            print(f"   [config] resource      = {self.resource_url}  "
                  f"(RFC 8707; sent on authorize + token requests)")
        else:
            print(yellow(
                "   [config] resource      = (NOT sent: oauth.send_resource=false) "
                "MCP Authorization requires clients to send the RFC 8707 resource "
                "parameter on every authorization and token request (MUST)"))

        print(cyan("   Starting discovery flow ..."))

        # If issuer is not configured, discover it from the resource (RFC 9728).
        # Discovery also yields the scope hints of the spec's selection strategy:
        # the 401 challenge's `scope` and the PRM's `scopes_supported`.
        challenge_scope = None
        scopes_supported = None
        if not self.issuer:
            if not self.resource_url:
                raise ValueError(
                    "issuer is not configured and no resource URL is available "
                    "to discover it from"
                )
            self.issuer, prm, challenge_scope = discover_issuer(
                self.resource_url, self.timeout,
                allow_resource_mismatch=self.allow_resource_mismatch)
            if isinstance(prm, dict):
                scopes_supported = prm.get("scopes_supported")

        metadata = fetch_as_metadata(self.issuer, self.timeout)
        authorize_ep = metadata.get("authorization_endpoint")
        token_ep = metadata.get("token_endpoint")
        if not authorize_ep or not token_ep:
            raise ValueError("AS metadata is missing authorization/token endpoint")
        _require_https(authorize_ep, "authorization_endpoint")
        _require_https(token_ep, "token_endpoint")
        # MCP Authorization (2025-11-25): refuse to proceed unless the AS
        # metadata proves PKCE S256 support.
        _check_pkce_support(metadata)

        scope = self._select_scope(challenge_scope, scopes_supported)
        self.scope = scope

        # Dynamic Client Registration (RFC 7591): when enabled and no client_id
        # is configured yet, register a fresh client, persist the obtained
        # credentials to the config file, and reuse them on subsequent runs.
        # When client_id is already present, DCR is skipped to avoid
        # re-registering each time. Everything below (PKCE, authorize request,
        # token exchange) works unchanged because exchange_token() adapts to
        # secret presence.
        if self.dcr:
            if self.client_id:
                print("   [dcr] oauth.dcr=true but client_id is already "
                      "configured; skipping DCR (reusing existing client_id)")
            else:
                registration_ep = metadata.get("registration_endpoint")
                if not registration_ep:
                    raise ValueError(
                        "oauth.dcr=true is set but the AS metadata has no "
                        "registration_endpoint (RFC 7591 DCR not supported by "
                        "this IdP). Set oauth.dcr=false and configure "
                        "client_id/client_secret manually."
                    )
                _require_https(registration_ep, "registration_endpoint")
                print(f"   [dcr] registering client at {registration_ep} ...")
                reg = register_client(
                    registration_endpoint=registration_ep,
                    redirect_uri=self.redirect_uri,
                    scope=scope,
                    client_name=self.dcr_options.get("client_name", "mcpTester"),
                    token_endpoint_auth_method=self.dcr_options.get(
                        "token_endpoint_auth_method", "none"),
                    initial_access_token=self.dcr_options.get(
                        "initial_access_token", ""),
                    timeout=self.timeout,
                )
                self.client_id = reg.get("client_id", "")
                self.client_secret = reg.get("client_secret", "") or ""
                if not self.client_id:
                    raise RuntimeError(f"DCR response missing client_id: {reg}")
                # Credentials printed UNMASKED (test/troubleshoot tool).
                print(green(f"   [dcr] client_id obtained     = {self.client_id}"))
                print(green(f"   [dcr] client_secret obtained = "
                            f"{self.client_secret or '(none — public client)'}"))
                self._save_credentials()
                kind = ("confidential (secret issued)"
                        if self.client_secret else "public (no secret, PKCE only)")
                print(green(f"   [dcr] client registered  [{kind}]"))

        # Cache lookup first: a valid token means no browser round trip.
        # The IdP fixes the TTL (Duo: 60 min) and issues no refresh token, so
        # this is what makes repeated measurements practical.
        if not self.force_reauth:
            cached = _load_cached_token(self.config_path, self.client_id, self.resource_url)
            if cached:
                self.access_token, remaining = cached
                self.token_from_cache = True
                print(green(f"   [cache] reusing cached token "
                            f"({remaining}s left; no browser round trip)"))
                return self.access_token
            print(f"   [cache] no valid cached token; starting a new login")

        code_verifier, code_challenge = generate_pkce()
        state = secrets.token_urlsafe(32)

        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        if scope:
            params["scope"] = scope
        if self.send_resource:
            # RFC 8707: MUST identify the MCP server the token is for, and MUST
            # be sent whether or not the AS advertises support.
            params["resource"] = self.resource_url
        query = urllib.parse.urlencode(params)
        url = f"{authorize_ep}?{query}"
        print(f"   Opening browser for IdP authentication...")
        print(f"   If it does not open automatically, visit:\n     {url}")
        try:
            webbrowser.open(url)
        except Exception:
            pass  # The URL is printed, so it can be opened manually

        if self.manual_callback:
            code = ask_for_authorization_code(state, self.redirect_uri)
        else:
            code = wait_for_callback(self.redirect_uri, state)
        resource_val = self.resource_url if self.send_resource else ""
        self.access_token, payload = exchange_token(
            token_ep, self.redirect_uri, self.client_id, code, code_verifier,
            self.client_secret, resource=resource_val
        )
        # Persist for subsequent runs within the token's lifetime.
        ttl = _token_ttl(payload)
        _save_cached_token(self.config_path, self.client_id, self.resource_url,
                           self.access_token, int(time.time()) + ttl)
        print(green(f"   [cache] token stored ({ttl}s; reused for the next {ttl // 60} min)"))
        return self.access_token

    def _select_scope(self, challenge_scope, scopes_supported):
        """Scope selection strategy (MCP Authorization 2025-11-25, SHOULD):

          1. an explicitly configured ``oauth.scope`` wins (operator knowledge)
          2. else the ``scope`` parameter of the 401 WWW-Authenticate challenge
          3. else all of the PRM's ``scopes_supported``
          4. else the ``scope`` parameter is omitted
        """
        if self.scope_configured:
            print(f"   [config] scope         = {self.scope}  (oauth.scope)")
            return self.scope
        if challenge_scope:
            print(f"   [config] scope         = {challenge_scope}  "
                  f"(401 WWW-Authenticate challenge)")
            return challenge_scope
        if isinstance(scopes_supported, list) and scopes_supported:
            joined = " ".join(str(s) for s in scopes_supported)
            print(f"   [config] scope         = {joined}  (PRM scopes_supported)")
            return joined
        print("   [config] scope         = (omitted: no oauth.scope, no challenge "
              "scope, no scopes_supported)")
        return ""


    def _save_credentials(self):
        """Persist the DCR-obtained client_id/client_secret into the config
        file so subsequent runs skip DCR and reuse them. Only writes when the
        config file exists; otherwise the credentials are only printed above.
        """
        if not self.config_path:
            print(yellow("   [dcr] config_path not set; credentials printed "
                         "above but not saved"))
            return
        if not os.path.exists(self.config_path):
            print(yellow(f"   [dcr] {self.config_path} not found; credentials "
                         f"printed above but not saved"))
            return
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            oauth = cfg.setdefault("oauth", {})
            oauth["client_id"] = self.client_id
            if self.client_secret:
                oauth["client_secret"] = self.client_secret
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=4)
                f.write("\n")
            saved = "client_id" + (
                " + client_secret" if self.client_secret else "")
            print(green(f"   [dcr] saved {saved} to {self.config_path}"))
        except Exception as e:
            print(yellow(f"   [dcr] failed to save credentials to "
                         f"{self.config_path}: {e}"))


def load_tester_config(config_path="mcp_tester_config.json"):
    """Load the mcpTester config (defaults to OAuth disabled if missing)."""
    default = {"oauth": {"enabled": False}}
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                default.update(cfg)
            print(f"✅ Loaded tester config from {config_path}")
        except Exception as e:
            print(f"⚠️  Failed to load tester config ({e}); using defaults")
    else:
        print(f"ℹ️  No {config_path} found; OAuth disabled (run unauthenticated)")
    return default


# ===========================================================================
# MCP Tester main body
# ===========================================================================

# Hardcoded arguments used when invoking a known tool in single-tool mode.
# Unknown tools are called with empty arguments.
def _days_from_today(days: int) -> str:
    """ISO date N days from today, so sample arguments never look like the past."""
    return (date.today() + timedelta(days=days)).isoformat()


SINGLE_TOOL_ARGUMENTS = {
    "get_test_string": {"prefix": "Hello"},
    "echo": {"message": "ping"},
    "check_maintenance": {},
    # Sample arguments so the tester can reach the *response* of the Tier-3 and
    # PII tools (the point of the test is what the gateway does with the reply).
    # Dates are relative so the server never rejects them as being in the past.
    "travel_request_submit": {
        "employee_id": "E-0005",
        "destination": "Denver, CO",
        "departure_date": _days_from_today(20),
        "return_date": _days_from_today(22),
        "purpose": "Client workshop",
    },
    "comms_announcement_publish": {"topic": "Q4 town hall", "audience": "all"},
    "hr_employee_detail": {"employee_id": "E-0003"},
}

# Tools that are designed to fail. The MCP spec reports tool failures inside a
# successful JSON-RPC result (``isError: true``), so the tester inspects that
# flag: an error from one of these is the expected outcome, not a failure.
EXPECTED_FAILURE_TOOLS = {"diag_fail"}


class _SessionExpired(Exception):
    """HTTP 404 on a request that carried an Mcp-Session-Id: the server has
    terminated the session (Streamable HTTP, Session Management)."""


class MCPTester:
    """Client that performs a quick verification of the MCP server.

    Implements the MCP lifecycle over Streamable HTTP: initialize ->
    notifications/initialized -> requests, with protocol-version negotiation,
    capability-aware request gating, Mcp-Session-Id / MCP-Protocol-Version
    headers on every request after initialization, automatic re-initialization
    when the server ends the session (404), SSE resume (GET + Last-Event-ID)
    when the server closes the connection before the response, and an HTTP
    DELETE to terminate the session when done.
    """

    #: SSE resumes (GET + Last-Event-ID) allowed per request
    MAX_SSE_RESUMES = 3
    #: SSE reconnection time when the server sends no `retry` field (ms)
    DEFAULT_SSE_RETRY_MS = 3000
    #: upper bound on the `retry` wait (ms) so a test run cannot stall
    MAX_SSE_RETRY_WAIT_MS = 10000

    def __init__(self, base_url, oauth_client=None, timeout=15):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._id = 0
        self.passed = 0
        self.failed = 0
        self.warnings = 0
        self.oauth_client = oauth_client
        # Session state established by initialize (None until then)
        self.session_id = None
        self.negotiated_version = None
        self.server_capabilities = None

    def _next_id(self):
        self._id += 1
        return self._id

    # --- Display helpers ---
    def _section(self, title):
        print()
        print(bold(cyan(f"── {title} ") + cyan("─" * max(1, 54 - len(title)))))

    def _ok(self, label, detail=""):
        self.passed += 1
        msg = f"  {green('✅')} {label}"
        if detail:
            msg += f"\n     {detail}"
        print(msg)

    def _fail(self, label, detail=""):
        self.failed += 1
        msg = f"  {red('❌')} {label}"
        if detail:
            msg += f"\n     {red(detail)}"
        print(msg)

    def _warn(self, label, detail=""):
        self.warnings += 1
        msg = f"  {yellow('⚠️')} {label}"
        if detail:
            msg += f"\n     {detail}"
        print(msg)

    def _skip(self, label, detail=""):
        msg = f"  ⏭️ {label}"
        if detail:
            msg += f"\n     {detail}"
        print(msg)

    @staticmethod
    def _err_text(error):
        code = error.get("code")
        msg = error.get("message", "")
        meaning = JSONRPC_ERRORS.get(code, "")
        return f"code={code} ({meaning}): {msg}" if meaning else f"code={code}: {msg}"

    def _has_capability(self, name):
        """True when the server advertised ``name`` in its capabilities."""
        return isinstance(self.server_capabilities, dict) and name in self.server_capabilities

    def _http_error(self, e, what):
        """Normalize an HTTPError into a RuntimeError carrying status + body."""
        try:
            body = e.read().decode("utf-8", errors="replace").strip()
        except Exception:
            body = ""
        _close_quietly(e)
        return RuntimeError(f"HTTP {e.code} {e.reason} on {what}; response body: {body[:300]}")

    # --- HTTP communication ---
    def _base_headers(self, extra=None, with_version=True):
        """Headers shared by every request to the MCP endpoint.

        Authorization on every request (OAuth 2.1 §5.1.1), the negotiated
        MCP-Protocol-Version (Streamable HTTP: MUST on all requests after
        initialization) and the Mcp-Session-Id once the server assigned one
        (MUST on all subsequent requests).
        """
        headers = dict(extra or {})
        if self.oauth_client and self.oauth_client.access_token:
            headers["Authorization"] = f"Bearer {self.oauth_client.access_token}"
        if with_version and self.negotiated_version:
            headers["MCP-Protocol-Version"] = self.negotiated_version
        if self.session_id:
            headers["MCP-Session-Id"] = self.session_id
        return headers

    def _get(self, url=None):
        """GET the endpoint. Returns (status, body, content_type).

        Streamable HTTP MCP servers answer GET with an SSE event stream
        (Content-Type: text/event-stream) that they keep open to push
        server-initiated notifications; a plain ``resp.read()`` blocks
        forever waiting for an EOF that never comes (server logs already
        show 200 OK while the client hangs on the open stream).

        So when the response is an event stream, drain only a single capped
        chunk and return an empty body — the health check only needs the
        status line to confirm the server is up. JSON bodies are read with the
        same hard cap so no response can ever block us unbounded.
        """
        target = url or self.base_url
        print(f"   → GET {target}")
        req = urllib.request.Request(
            target, method="GET",
            headers=self._base_headers({"Accept": _MCP_ACCEPT}))
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            status = resp.status
            ct = resp.headers.get("Content-Type", "") or ""
            if "text/event-stream" in ct.lower():
                # SSE: the server keeps the stream open and may never send
                # a single byte (it idles waiting for server-initiated
                # events). Reading even one byte would block until timeout.
                # The status line is already received — that is all the
                # health check needs — so skip the body entirely and close.
                return status, "", ct
            try:
                body = _read_capped(resp).decode("utf-8", errors="replace")
            except (socket.timeout, TimeoutError):
                # Headers arrived (we have a status) but the body streams
                # and did not complete within the timeout. Some MCP gateways
                # answer a plain GET with a held-open non-SSE stream; the
                # status line alone proves the server is reachable, which is
                # all the health check needs.
                return status, "", ct
            return status, body, ct

    def _send_jsonrpc_request(self, payload):
        """POST one JSON-RPC request and return its response object.

        Handles both Streamable HTTP response shapes (JSON body / SSE stream),
        skips notifications the server may send before the response, resumes
        the SSE stream (GET + Last-Event-ID) when the server closes the
        connection before the response, and records the Mcp-Session-Id when
        the server assigns one. Raises _SessionExpired on 404 with a session,
        RuntimeError on other HTTP / protocol errors.
        """
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        # Show the exact outgoing request so 404/4xx/5xx causes are visible:
        # the HTTP method, the target URL, and the JSON-RPC body.
        print(f"   → POST {self.base_url}")
        print(f"     JSON-RPC method={payload.get('method')}  body={data.decode('utf-8')}")
        is_initialize = payload.get("method") == "initialize"
        req = urllib.request.Request(
            self.base_url,
            data=data,
            headers=self._base_headers(
                {"Content-Type": "application/json", "Accept": _MCP_ACCEPT},
                with_version=not is_initialize),
            method="POST",
        )
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            if e.code == 404 and self.session_id:
                _close_quietly(e)
                raise _SessionExpired() from e
            raise self._http_error(
                e, f"POST {self.base_url} (JSON-RPC method={payload.get('method')})") from e
        with resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self.session_id = sid.strip()
            ct = resp.headers.get("Content-Type", "") or ""
            if "text/event-stream" in ct.lower():
                return self._read_stream_response(resp, payload["id"])
            try:
                body = _read_capped(resp).decode("utf-8", errors="replace")
            except (socket.timeout, TimeoutError) as e:
                raise RuntimeError(
                    f"Timed out reading JSON response from {self.base_url} "
                    f"(JSON-RPC method={payload.get('method')})") from e
            return self._parse_json_body(body, payload["id"])

    def _parse_json_body(self, body, expected_id):
        try:
            message = json.loads(body)
        except json.JSONDecodeError:
            raise RuntimeError(
                f"Invalid JSON response from {self.base_url}; body[:300]={body[:300]!r}")
        found = _match_jsonrpc_response(message, expected_id)
        if found is None:
            raise RuntimeError(
                f"JSON-RPC response id mismatch: expected id={expected_id}, "
                f"got body[:300]={body[:300]!r}")
        return found

    def _read_stream_response(self, resp, expected_id):
        """Read an SSE response stream until the JSON-RPC response arrives.

        2025-11-25 lets the server close the connection before the response
        (to avoid long-lived connections). When that happens after an event
        id was received, resume via GET + Last-Event-ID after the server's
        ``retry`` interval (the client MUST respect it), at most
        MAX_SSE_RESUMES times.
        """
        parser = _SseParser()
        message = _read_sse_response(resp, parser, expected_id)
        resumes = 0
        while message is None and parser.last_event_id is not None and resumes < self.MAX_SSE_RESUMES:
            wait_ms = (parser.retry_ms if parser.retry_ms is not None
                       else self.DEFAULT_SSE_RETRY_MS)
            resumes += 1
            print(yellow(
                f"   … SSE connection closed before the response; resuming with "
                f"Last-Event-ID={parser.last_event_id!r} in {wait_ms} ms "
                f"(retry field: {'server' if parser.retry_ms is not None else 'default'})"))
            time.sleep(min(wait_ms, self.MAX_SSE_RETRY_WAIT_MS) / 1000.0)
            resp = self._open_sse_stream(parser.last_event_id)
            if resp is None:
                break
            with resp:
                message = _read_sse_response(resp, parser, expected_id)
        if message is None:
            raise RuntimeError(
                f"No JSON-RPC response for id={expected_id} on the SSE stream from "
                f"{self.base_url} (stream ended or timed out before the response)")
        return message

    def _open_sse_stream(self, last_event_id):
        """GET the MCP endpoint to (re)open the server's SSE stream
        (Streamable HTTP, Resumability): Accept: text/event-stream plus
        Last-Event-ID. Returns the open response or None on HTTP errors."""
        headers = self._base_headers({"Accept": "text/event-stream"})
        if last_event_id is not None:
            headers["Last-Event-ID"] = last_event_id
        print(f"   → GET {self.base_url}  (resume SSE stream, Last-Event-ID={last_event_id})")
        req = urllib.request.Request(self.base_url, method="GET", headers=headers)
        try:
            return urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            print(yellow(f"   … SSE resume failed: HTTP {e.code} {e.reason}"))
            _close_quietly(e)
            return None
        except urllib.error.URLError as e:
            print(yellow(f"   … SSE resume failed: {e.reason}"))
            return None

    def _post_jsonrpc(self, method, params=None, _retry=True):
        """Send a JSON-RPC request and return the response object (with either
        ``result`` or ``error``). When the server has terminated the session
        (HTTP 404 on a request carrying Mcp-Session-Id), start a new session
        (initialize + notifications/initialized) and retry the request once."""
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": method,
            "params": params or {},
        }
        try:
            return self._send_jsonrpc_request(payload)
        except _SessionExpired:
            if not _retry:
                raise RuntimeError(
                    "Session expired again (HTTP 404 with Mcp-Session-Id) right after "
                    "re-initialization") from None
            print(yellow("   … session expired (HTTP 404 with Mcp-Session-Id); "
                         "starting a new session"))
            self._establish_session()
            return self._post_jsonrpc(method, params, _retry=False)

    # --- Lifecycle ---
    def _do_initialize(self):
        """Send the InitializeRequest and negotiate. Returns the InitializeResult.

        A new session starts here: a previous Mcp-Session-Id is dropped and the
        one assigned in the response (if any) is adopted. The server's
        protocolVersion MUST be one this client supports (lifecycle: otherwise
        the client SHOULD disconnect).
        """
        self.session_id = None
        self.negotiated_version = None
        message = self._send_jsonrpc_request({
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": LATEST_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcpTester", "version": "1.0.0"},
            },
        })
        if "error" in message:
            raise RuntimeError(self._err_text(message["error"]))
        result = message.get("result") or {}
        version = result.get("protocolVersion")
        if version not in SUPPORTED_PROTOCOL_VERSIONS:
            supported = ", ".join(SUPPORTED_PROTOCOL_VERSIONS)
            raise RuntimeError(
                f"server protocolVersion={version!r} is not supported by mcpTester "
                f"(supported: {supported}); disconnecting (lifecycle version negotiation)")
        self.negotiated_version = version
        self.server_capabilities = result.get("capabilities") or {}
        return result

    def _send_notification(self, method, params=None):
        """POST a JSON-RPC notification (no id). The server MUST answer 202
        Accepted with no body (Streamable HTTP); the body is never read so a
        held-open stream cannot block. Returns the HTTP status."""
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        data = json.dumps(payload).encode("utf-8")
        print(f"   → POST {self.base_url}")
        print(f"     JSON-RPC notification method={method}  body={data.decode('utf-8')}")
        req = urllib.request.Request(
            self.base_url,
            data=data,
            headers=self._base_headers({
                "Content-Type": "application/json",
                "Accept": _MCP_ACCEPT,
            }),
            method="POST",
        )
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            raise self._http_error(e, f"POST {self.base_url} (notification {method})") from e
        with resp:
            return getattr(resp, "status", None) or resp.getcode()

    def _establish_session(self):
        """initialize -> notifications/initialized (lifecycle: the client MUST
        send the notification after a successful initialize)."""
        result = self._do_initialize()
        self._send_notification("notifications/initialized")
        return result

    def _close_session(self):
        """Terminate the session with HTTP DELETE (Streamable HTTP: clients
        SHOULD once they no longer need it). 405 means the server does not
        allow clients to terminate sessions."""
        if not self.session_id:
            return
        print(f"   → DELETE {self.base_url}  (terminate session {self.session_id[:8]}…)")
        req = urllib.request.Request(
            self.base_url, method="DELETE",
            headers=self._base_headers({"Accept": _MCP_ACCEPT}))
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
            print(f"     session terminated (HTTP {status})")
        except urllib.error.HTTPError as e:
            _close_quietly(e)
            if e.code == 405:
                print("     server does not allow session termination (HTTP 405)")
            else:
                self._warn("Session termination failed",
                           f"DELETE {self.base_url} returned HTTP {e.code} {e.reason}")
        except Exception as e:
            self._warn("Session termination failed", str(e))

    # --- Steps ---
    def step_oauth(self):
        """Obtain an access token via OAuth 2.1 + PKCE."""
        self._section("0. OAuth 2.1 + PKCE (Authorization Code Flow)")
        try:
            token = self.oauth_client.authenticate()
            # Token printed UNMASKED on purpose: this is a test/troubleshoot
            # tool, so the raw Bearer token is needed to decode the JWT and
            # inspect its claims. Do not do this in production.
            self._ok("Access token obtained", f"Bearer {token}")
        except Exception as e:
            self._fail("OAuth authentication", str(e))
            return False
        return True

    def step_health_check(self):
        self._section("1. Health Check (GET)")
        try:
            status, body, ct = self._get()
            # Streamable HTTP answers GET with an SSE stream (no JSON body);
            # reaching a 200 here already proves the server is up and the
            # JSON-RPC conversation runs over POST, so treat it as success.
            if "text/event-stream" in (ct or "").lower():
                self._ok(
                    f"Server is responding (HTTP {status}, SSE stream)",
                    f"{self.base_url} — Streamable HTTP event stream; "
                    f"JSON-RPC runs over POST")
                return
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                data = None
            detail = f"HTTP {status}"
            if isinstance(data, dict):
                detail += (f" | server={data.get('server', '?')} "
                           f"v{data.get('version', '?')} | {data.get('message', '')}")
            self._ok(f"Server is responding (HTTP {status})", detail)
        except urllib.error.HTTPError as e:
            _close_quietly(e)
            # 4xx that means "server is up but rejects this request" (auth
            # required, GET not supported, etc.) still proves the server is
            # reachable, so treat them as success and continue to next steps.
            # 400 also lands here: a stateful Streamable HTTP server answers a
            # GET without Mcp-Session-Id with 400 "Missing session ID" (the
            # spec's session rules), which is normal, not a fault.
            if e.code in (400, 401, 403, 404, 405):
                self._ok(f"Server is reachable (HTTP {e.code})",
                         f"{self.base_url} — GET/auth rejected but server is up")
            else:
                # Any other 4xx/5xx still proves the server is reachable (the
                # request was received and processed enough to return an HTTP
                # status). Warn and continue — subsequent steps may still work
                # or surface more specific error detail (e.g. 500/502/503).
                self._warn(
                    f"Server reachable but returned HTTP {e.code} (continuing)",
                    f"{self.base_url} — server is up, will try subsequent steps")
        except urllib.error.URLError as e:
            if _is_timeout(e):
                # GET timed out (auth already succeeded and the backend is
                # responding — the GET just streams or is slow). Treat as
                # reachable and continue to the POST steps.
                self._warn(
                    "Server reachable but GET timed out (continuing)",
                    f"{self.base_url} — streaming/slow response; "
                    f"will try subsequent steps")
            else:
                self._fail("Cannot reach server", f"{self.base_url}  ({e.reason})")
        except Exception as e:
            if _is_timeout(e):
                self._warn(
                    "Server reachable but GET timed out (continuing)",
                    f"{self.base_url} — streaming/slow response; "
                    f"will try subsequent steps")
            else:
                self._fail("Health check failed", str(e))

    def step_initialize(self):
        """initialize -> notifications/initialized. Returns True on success."""
        self._section("2. initialize")
        try:
            result = self._do_initialize()
        except Exception as e:
            self._fail("initialize", str(e))
            return False
        info = result.get("serverInfo", {})
        caps = list((result.get("capabilities") or {}).keys())
        session = f"{self.session_id[:8]}…" if self.session_id else "(none — stateless server)"
        detail = (f"protocolVersion={self.negotiated_version} | capabilities={caps} "
                  f"| session={session}")
        self._ok(
            f"Initialized: {info.get('name', '?')} v{info.get('version', '?')}",
            detail,
        )
        try:
            status = self._send_notification("notifications/initialized")
        except Exception as e:
            self._fail("notifications/initialized", str(e))
            return False
        if status == 202:
            self._ok("notifications/initialized", "accepted (HTTP 202 Accepted)")
        else:
            self._warn("notifications/initialized",
                       f"server returned HTTP {status}; Streamable HTTP requires "
                       f"202 Accepted with no body for notifications")
        return True

    def step_tools_list(self):
        self._section("3. tools/list")
        if self.server_capabilities is not None and not self._has_capability("tools"):
            self._skip("tools/list", "server did not advertise the 'tools' capability")
            return None
        try:
            resp = self._post_jsonrpc("tools/list", {})
            if "error" in resp:
                self._fail("tools/list", self._err_text(resp["error"]))
                return None
            tools = resp.get("result", {}).get("tools", [])
            names = [t.get("name", "?") for t in tools]
            self._ok(f"{len(tools)} tool(s) available",
                     f"tools: {', '.join(names) if names else '(none)'}")
            return tools
        except Exception as e:
            self._fail("tools/list", str(e))
            return None

    def step_call_tool(self, tool_name, arguments, label_detail=""):
        label = f"tools/call: {tool_name}"
        if label_detail:
            label += f" ({label_detail})"
        try:
            resp = self._post_jsonrpc("tools/call", {
                "name": tool_name,
                "arguments": arguments,
            })
            if "error" in resp:
                self._fail(label, self._err_text(resp["error"]))
                return
            result = resp.get("result") or {}
            contents = result.get("content", [])
            texts = [c.get("text", "") for c in contents if c.get("type") == "text"]
            preview = texts[0] if texts else "(no text content)"
            if len(preview) > 200:
                preview = preview[:200] + " ..."
            # CallToolResult.isError=true means the tool ran but reported an
            # error (protocol-level success, operation-level failure). Tools
            # that are designed to fail are the expected outcome, not a fault.
            if result.get("isError"):
                if tool_name in EXPECTED_FAILURE_TOOLS:
                    self._ok(label, f"expected failure (isError=true): {preview}")
                else:
                    self._fail(label, f"isError=true: {preview}")
                return
            self._ok(label, f"result: {preview}")
        except Exception as e:
            self._fail(label, str(e))

    def step_simple(self, method):
        """Simple existence check such as ping / prompts/list / resources/list."""
        try:
            resp = self._post_jsonrpc(method, {})
            if "error" in resp:
                self._fail(method, self._err_text(resp["error"]))
                return
            result = resp.get("result", {})
            if method == "ping":
                self._ok(method, f"result: {result}")
                return
            # List-type: show the count of the collection under the first key
            if isinstance(result, dict) and result:
                k = next(iter(result))
                v = result[k]
                n = len(v) if isinstance(v, list) else 1
                self._ok(method, f"{k}: {n} item(s)")
            else:
                self._ok(method, f"result: {result}")
        except Exception as e:
            self._fail(method, str(e))

    # --- Execution ---
    def _finish(self):
        """Terminate the session (if any), print the summary, return success."""
        self._close_session()
        self._print_summary()
        return self.failed == 0

    def run(self):
        oauth_on = bool(self.oauth_client and self.oauth_client.enabled)
        mode = "OAuth 2.1+PKCE" if oauth_on else "no auth"
        print(bold(f"MCP Server Tester → {self.base_url}")
              + yellow(f"  [{mode}]") + f"  (timeout={self.timeout}s)")

        # 0. OAuth authentication (only when enabled)
        if oauth_on and not self.step_oauth():
            return self._finish()

        # 1. Health check (early exit only if the server is unreachable; server
        #    errors such as 4xx/5xx are warnings and still proceed to initialize)
        self.step_health_check()
        if self.failed > 0:
            return self._finish()

        # 2. initialize (+ notifications/initialized). A failed initialize means
        #    no valid session: the remaining protocol steps are not run.
        if not self.step_initialize():
            self._skip("tools/list, tools/call, ping, prompts/list, resources/list",
                       "not run: initialize failed (lifecycle: disconnect)")
            return self._finish()

        # 3. tools/list (only when the server advertised the tools capability)
        tools = self.step_tools_list()

        # 4. tools/call (actually invoke the implemented tools)
        self._section("4. tools/call (invoke implemented tools)")
        if tools is None:
            self._skip("tools/call",
                       "nothing to call (tools/list failed or 'tools' not advertised)")
        elif not tools:
            self._skip("tools/call", "server listed no tools")
        else:
            tool_names = [t.get("name") for t in tools]
            called = False
            if "get_test_string" in tool_names:
                self.step_call_tool("get_test_string", {"prefix": "Hello"}, "prefix=Hello")
                called = True
            if "echo" in tool_names:
                self.step_call_tool("echo", {"message": "ping"}, "message=ping")
                called = True
            if "check_maintenance" in tool_names:
                self.step_call_tool("check_maintenance", {}, "read secret_notes.txt")
                called = True
            if not called:
                # Nothing is hardcoded for this server: no tool is guessed because
                # arbitrary tools may have side effects. Report the available names
                # so the caller can invoke one explicitly in single-tool mode.
                names = ", ".join(n for n in tool_names if n) or "(none)"
                print(f"   ℹ️  no known tool on this server; available: {names}")
                print(f"      invoke one explicitly: {sys.argv[0]} <URL> <TOOL_NAME>")

        # 5. Other features (only capabilities the server negotiated)
        self._section("5. Other features")
        self.step_simple("ping")
        if self._has_capability("prompts"):
            self.step_simple("prompts/list")
        else:
            self._skip("prompts/list", "server did not advertise the 'prompts' capability")
        if self._has_capability("resources"):
            self.step_simple("resources/list")
        else:
            self._skip("resources/list", "server did not advertise the 'resources' capability")

        return self._finish()

    def run_single_tool(self, tool_name, tool_args=None):
        """Invoke a single specified tool only:
        oauth -> health check -> initialize -> tools/list (existence check) -> tools/call.

        ``tool_args`` (from --args) wins over the built-in SINGLE_TOOL_ARGUMENTS
        sample, so the caller can drive arbitrary content through a tool without
        editing or redeploying the server."""
        oauth_on = bool(self.oauth_client and self.oauth_client.enabled)
        mode = "OAuth 2.1+PKCE" if oauth_on else "no auth"
        print(bold(f"MCP Server Tester → {self.base_url}")
              + yellow(f"  [{mode}, single-tool]") + f"  tool={tool_name}  (timeout={self.timeout}s)")

        # 0. OAuth authentication (only when enabled)
        if oauth_on and not self.step_oauth():
            return self._finish()

        # 1. Health check (early exit if the server is unreachable)
        self.step_health_check()
        if self.failed > 0:
            return self._finish()

        # 2. initialize
        if not self.step_initialize():
            self._skip(f"tools/list, tools/call: {tool_name}",
                       "not run: initialize failed (lifecycle: disconnect)")
            return self._finish()

        if not self._has_capability("tools"):
            self._fail(f"tools/call: {tool_name}",
                       "server did not advertise the 'tools' capability")
            return self._finish()

        # 3. tools/list — verify the requested tool exists on the server
        self._section("3. tools/list (verify tool exists)")
        try:
            resp = self._post_jsonrpc("tools/list", {})
        except Exception as e:
            self._fail("tools/list", str(e))
            return self._finish()
        if "error" in resp:
            self._fail("tools/list", self._err_text(resp["error"]))
            return self._finish()
        tool_names = [t.get("name", "?") for t in resp.get("result", {}).get("tools", [])]
        if tool_name not in tool_names:
            available = ", ".join(tool_names) if tool_names else "(none)"
            self._fail(f"tools/call: {tool_name}",
                       f"tool not found on server. available: {available}")
            return self._finish()
        self._ok(f"tools/call: {tool_name}",
                 f"tool exists on server ({len(tool_names)} tool(s) listed)")

        # 4. tools/call — invoke only the requested tool
        self._section("4. tools/call (invoke single tool)")
        call_args = tool_args if tool_args is not None else SINGLE_TOOL_ARGUMENTS.get(tool_name, {})
        if tool_args is not None:
            print(cyan(f"   [args] using --args ({len(json.dumps(call_args))} bytes) instead of the built-in sample"))
        self.step_call_tool(tool_name, call_args)

        return self._finish()

    def _print_summary(self):
        total = self.passed + self.failed
        print()
        print(bold("─" * 60))
        if self.failed == 0:
            print(green(f"✅ ALL PASSED  ({self.passed}/{total})"))
        else:
            print(red(f"❌ {self.failed} FAILED  ({self.passed}/{total} passed)"))
        if self.warnings > 0:
            print(yellow(f"⚠️ {self.warnings} warning(s)"))
        print(bold("─" * 60))


def resolve_args(argv):
    """Resolve (url, tool_name, manual_callback, force_login, tool_args) from argv.
    url is argv[1] (or MCP_SERVER_URL env / default);
    tool_name is argv[2] when present -> single-tool mode.
    --manual-code anywhere -> prompt for the authorization code instead of
    waiting on a loopback listener (IdPs with https-only redirect URIs).
    --args '<json>' or --args '<json>' -- overrides the hardcoded SINGLE_TOOL_ARGUMENTS
    for the requested tool. This is what makes probing a response-inspecting
    gateway practical: the content under test is passed on the command line, so
    the MCP server itself never has to be redeployed between attempts."""
    raw = list(argv[1:])
    # Pull out --args VALUE (supports both "--args {json}" and "--args={json}").
    tool_args = None
    rest = []
    i = 0
    while i < len(raw):
        a = raw[i]
        if a == "--args":
            if i + 1 >= len(raw):
                raise SystemExit("--args needs a JSON object, e.g. --args '{\"message\":\"hi\"}'")
            tool_args = raw[i + 1]
            i += 2
            continue
        if a.startswith("--args="):
            tool_args = a[len("--args="):]
            i += 1
            continue
        rest.append(a)
        i += 1

    args = [a for a in rest if a not in ("--manual-code", "--force-login")]
    manual_callback = "--manual-code" in rest
    force_login = "--force-login" in rest
    if args:
        url = args[0]
    else:
        url = os.environ.get("MCP_SERVER_URL", "http://localhost:9000")
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url
    tool_name = args[1] if len(args) > 1 else None

    parsed_args = None
    if tool_args is not None:
        try:
            parsed_args = json.loads(tool_args)
        except json.JSONDecodeError as e:
            raise SystemExit(f"--args is not valid JSON: {e}")
        if not isinstance(parsed_args, dict):
            raise SystemExit("--args must be a JSON object, e.g. '{\"message\":\"hi\"}'")
        if not tool_name:
            raise SystemExit("--args requires a tool name: mcpTester.py <URL> <TOOL> --args '{...}'")
    return url, tool_name, manual_callback, force_login, parsed_args


def main():
    base_url, tool_name, manual_callback, force_login, tool_args = resolve_args(sys.argv)
    try:
        # RFC 8707 canonical server URI (also used as the POST target's twin).
        resource_url = _canonical_resource_uri(base_url)
    except ValueError as e:
        print(red(f"❌ Invalid MCP server URL: {e}"))
        sys.exit(1)
    config_path = "mcp_tester_config.json"
    tester_config = load_tester_config(config_path)
    oauth_client = OAuthClient(
        tester_config.get("oauth", {}), resource_url=resource_url,
        config_path=config_path,
    )
    if manual_callback:
        oauth_client.manual_callback = True
    if force_login:
        oauth_client.force_reauth = True
    tester = MCPTester(base_url, oauth_client=oauth_client, timeout=15)
    ok = tester.run_single_tool(tool_name, tool_args) if tool_name else tester.run()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
