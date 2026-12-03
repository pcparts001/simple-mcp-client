# simple-mcp-client (mcpTester)

A standalone CLI tool **`mcpTester.py`** for verifying that an MCP Server works correctly.

## Overview

`mcpTester.py` is a CLI script to quickly verify an implemented MCP Server from another environment.

- **Runs on the standard library only** (no LLM or function calling)
- Speaks **MCP over Streamable HTTP** (JSON-RPC + optional SSE) and follows the
  MCP specification (2025-11-25 / 2025-06-18) for the lifecycle, transport and
  authorization — see [Protocol compliance](#protocol-compliance)
- Sequentially verifies `initialize` → `notifications/initialized` → `tools/list` →
  `tools/call` → `ping` / `prompts/list` / `resources/list` (only capabilities the
  server advertised)
- Optional OAuth 2.1 + PKCE (Authorization Code Flow) support
  - When `oauth.enabled=true`, it works with the IdP to obtain a Bearer token and attaches it to all requests
  - When disabled, it runs unauthenticated
- Supports the following specs
  - RFC 9728 (Protected Resource Metadata; IdP discovery via the 401 `WWW-Authenticate` challenge or well-known URIs)
  - RFC 8414 / OIDC Discovery (authorization server metadata, in the order MCP requires)
  - RFC 7591 (Dynamic Client Registration)
  - RFC 8707 (resource parameter, sent by default on authorize + token requests)
  - RFC 7636 (PKCE, S256 always; the AS metadata must advertise S256)

## Prerequisites

- Python 3.9+ (standard library only; no extra packages required)

## Setup

### Create the config file

Copy `mcp_tester_config.json.example` to `mcp_tester_config.json` and edit it for your environment.

```bash
cp mcp_tester_config.json.example mcp_tester_config.json
```

**To test without authentication** (no OAuth), simply set `enabled` to `false`.

```json
{
  "oauth": {
    "enabled": false
  }
}
```

**To use OAuth**, set `issuer` / `client_id` / `client_secret` / `scope`, etc. to your IdP's values.

> ⚠️ **Note**: `mcp_tester_config.json` may contain secrets and is excluded by `.gitignore`. **Never commit it.**

### OAuth configuration reference

| Key | Default | Meaning |
|:--|:--|:--|
| `enabled` | `false` | Run the OAuth flow before testing (`false` = unauthenticated) |
| `issuer` | *(none)* | Authorization server issuer. When omitted, discovered from the MCP server per RFC 9728 (401 challenge → well-known) |
| `client_id` / `client_secret` | *(none)* | Pre-registered client. Without a secret the client is public (PKCE only, `client_id` in the token request body); with a secret it is confidential (HTTP Basic, form-encoded per RFC 6749 §2.3.1) |
| `redirect_uri` | `http://localhost:8080/callback` | Loopback redirect URI. Must be `localhost` or HTTPS (OAuth 2.1 §1.5) |
| `scope` | *(see below)* | Explicit scope. When omitted, the MCP scope strategy applies: 401 challenge `scope` → PRM `scopes_supported` → omit the parameter |
| `send_resource` | `true` | Send the RFC 8707 `resource` (canonical MCP server URI) on authorize and token requests. MCP clients MUST send it; `false` is an explicit, warned opt-out |
| `allow_resource_mismatch` | `false` | RFC 9728 §3.3: protected resource metadata whose `resource` differs from the server URL must not be used. `true` downgrades the mismatch to a warning (e.g. gateways that normalize paths) |
| `dcr` | `false` | Register a client via RFC 7591 when `client_id` is empty; the obtained credentials are saved back into the config file |
| `dcr_options.client_name` | `mcpTester` | Client name sent to the registration endpoint |
| `dcr_options.token_endpoint_auth_method` | `none` | `none` = public client; e.g. `client_secret_basic` for a confidential client |
| `dcr_options.initial_access_token` | *(none)* | RFC 7591 §3.2.1 initial access token, if the AS requires one |

Strict checks (all `MUST`-level requirements of the MCP Authorization spec): the
authorization server metadata must carry an `issuer` identical to the configured /
discovered issuer and `code_challenge_methods_supported` containing `S256`;
authorization server endpoints and the redirect URI must be HTTPS (plain `http` is
only tolerated on the loopback, with a warning).

## Usage

```bash
# Check the default (http://localhost:9000)
python3 mcpTester.py

# Specify the URL explicitly
python3 mcpTester.py http://localhost:9000
python3 mcpTester.py http://192.168.1.10:9000

# Specify via environment variable
MCP_SERVER_URL=http://host:9000 python3 mcpTester.py

# Run a SINGLE tool only: python3 mcpTester.py <URL> <TOOL_NAME>
# (initializes -> tools/list (existence check) -> tools/call for that tool only)
python3 mcpTester.py http://localhost:9000 check_maintenance
python3 mcpTester.py http://localhost:9000 get_test_string

# Override the tool arguments on the command line (no code change needed)
python3 mcpTester.py http://localhost:9000 echo --args '{"message":"hello"}'
python3 mcpTester.py http://localhost:9000 echo --args='{"message":"hi","uppercase":true}'

# Ignore the cached OAuth token and authenticate again
python3 mcpTester.py http://localhost:9000 echo --force-login
```

### `--args` — pass tool arguments from the CLI

`--args '<json>'` (or `--args='<json>'`) overrides the built-in sample arguments for
the requested tool. It is useful when you need to drive specific content through a
tool without editing the script — for example when checking what a gateway in front
of the server does with a particular argument or response.

```bash
# The value must be a JSON object, and a tool name is required
python3 mcpTester.py http://localhost:9000 my_tool --args '{"key":"value"}'
```

Without `--args`, single-tool mode uses the built-in values in
`SINGLE_TOOL_ARGUMENTS` (for `echo`, `travel_request_submit`,
`comms_announcement_publish`, `hr_employee_detail`, ...) and `{}` for any other tool.

### Token cache — authenticate once per token lifetime

Some IdPs issue a fixed-lifetime access token and no refresh token. Re-authenticating
through the browser for every run is impractical, so a valid token is cached and
reused until shortly before it expires.

| Item | Behaviour |
|---|---|
| Where | `oauth.token_cache` in the same config file as the client credentials |
| Key | `(client_id, resource)` — a token minted for one server is never reused against another |
| Expiry | Ignored `TOKEN_CACHE_MARGIN_SECONDS` (60s) before the real expiry, so a request cannot be sent with a token that dies mid-flight |
| Force a fresh login | `--force-login` |
| Committed to git | **No.** The cache lives in `mcp_tester_config.json`, which `.gitignore` excludes |

The token lifetime comes from the AS response (`expires_in`, default 3600s).

## Verification steps

1. **OAuth authentication** (only when `oauth.enabled=true`) — RFC 9728 discovery, AS metadata, optional DCR, Authorization Code Flow + PKCE
2. **Health Check** (GET)
3. **`initialize`** — sends the latest supported protocol version (`2025-11-25`), verifies
   the negotiated version, records the server capabilities and the `MCP-Session-Id`
4. **`notifications/initialized`** — the server must answer `202 Accepted`
5. **`tools/list`** — only if the server advertised the `tools` capability
6. **`tools/call`** — actually invokes `get_test_string` / `echo` / `check_maintenance` if they exist on the server (`isError: true` results are reported as failures, except for tools that are designed to fail, e.g. `diag_fail`; no other tool is invoked without an explicit single-tool run, to avoid side effects)
7. **Others** — `ping`; `prompts/list` / `resources/list` only when advertised
8. **Session termination** — `HTTP DELETE` with `Mcp-Session-Id` (405 = server does not allow it)

Every request after `initialize` carries `MCP-Protocol-Version` and, when assigned,
`MCP-Session-Id`. A `404` on a session request triggers re-initialization and one
retry; an SSE stream closed before the response is resumed with `Last-Event-ID`
(after the server's `retry` hint). Notifications the server sends before a response
are skipped, and the response `id` is always matched to the request.

> **Single-tool mode** — pass a tool name as the second argument to invoke only that tool:
> ```bash
> python3 mcpTester.py http://localhost:9000 check_maintenance
> ```
> Runs `initialize` → `tools/list` (verifies the tool exists) → `tools/call` for the specified tool only. `ping` / `prompts/list` / `resources/list` are skipped. Arguments default to the built-in values for known tools and to `{}` for any other tool; `--args '<json>'` overrides them.

## Protocol compliance

Implemented (MCP 2025-11-25, with 2025-06-18 / 2025-03-26 / 2024-11-05 accepted in version negotiation):

- Lifecycle: `initialize` → `notifications/initialized`, protocol version negotiation
  (unsupported server versions end the run), capability negotiation (no request for a
  capability the server did not advertise)
- Streamable HTTP: `Accept: application/json, text/event-stream`, JSON and SSE
  responses, `MCP-Protocol-Version` and `Mcp-Session-Id` headers, 404 → new session,
  `DELETE` to terminate, SSE resume via `GET` + `Last-Event-ID` (respecting `retry`)
- Authorization: OAuth 2.1 Authorization Code + PKCE S256, RFC 9728 discovery in the
  spec's order, RFC 8414 / OIDC metadata in the spec's order with issuer validation,
  RFC 7591 DCR, RFC 8707 `resource` on authorize and token requests, Bearer header on
  every request (never in the query string), `state` verification, scope selection
  strategy, HTTPS enforcement

Not supported (optional in the spec, out of scope for this tool):

- The deprecated **HTTP+SSE transport (2024-11-05)** — servers that only speak the old
  transport are not supported
- **stdio** transport — this tool tests HTTP endpoints
- **Client ID Metadata Documents** — use pre-registration (`client_id`) or DCR; an
  authorization server that only accepts CIMD clients cannot be used

## Exit codes

| Code | Meaning |
|:---:|:---|
| `0` | All steps passed |
| `1` | Any step failed |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

`tests/` contains unit tests for the protocol helpers and end-to-end tests that run
`mcpTester.py` against a stateful mock MCP server (`tests/mock_mcp_server.py`) and the
OAuth flow against a mock authorization server with PKCE verification
(`tests/mock_oauth_server.py`). Standard library only.

## Directory layout

```
simple-mcp-client/
├── mcpTester.py                     # main script (test MCP Client)
├── mcp_tester_config.json.example   # config template
├── requirements.txt                 # (no dependencies; runs on the standard library)
├── tests/                           # unit + end-to-end tests (mock MCP / OAuth servers)
├── .gitignore
└── README.md
```
