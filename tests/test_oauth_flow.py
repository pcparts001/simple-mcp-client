"""MCP Authorization flow tests: OAuthClient (in-process) against a mock
RFC 9728 / RFC 8414 / RFC 7591 authorization server with PKCE verification.

The browser step is replaced by a thread that GETs the printed authorize URL
(no redirect following) and then hits the Location, i.e. the loopback
redirect_uri the tester is listening on.

Run from the project root:  python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mcpTester as m  # noqa: E402
from mock_oauth_server import MockOAuthServer  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class OAuthFlowTest(unittest.TestCase):
    def setUp(self):
        self.mock = MockOAuthServer()
        self.redirect_uri = f"http://127.0.0.1:{free_port()}/callback"

    def tearDown(self):
        self.mock.stop()

    def _drive_browser(self, url):
        opener = m._NO_REDIRECT_OPENER
        try:
            location = opener.open(url, timeout=5).headers.get("Location")
        except urllib.error.HTTPError as e:
            location = e.headers.get("Location")
            e.close()
        for _ in range(200):  # the callback server starts right after open()
            try:
                urllib.request.urlopen(location, timeout=5)
                return
            except urllib.error.URLError:
                time.sleep(0.05)
        raise RuntimeError("loopback callback server never came up")

    def _authenticate(self, config, mock=None):
        mock = mock or self.mock
        client = m.OAuthClient(
            dict(config, enabled=True),
            resource_url=m._canonical_resource_uri(mock.resource),
            timeout=5, config_path="")
        out = io.StringIO()
        orig = m.webbrowser.open
        m.webbrowser.open = lambda url: (threading.Thread(
            target=self._drive_browser, args=(url,), daemon=True).start(), True)[1]
        try:
            with contextlib.redirect_stdout(out):
                token = client.authenticate()
        finally:
            m.webbrowser.open = orig
        return token, client, out.getvalue()

    def _authenticate_error(self, config, mock):
        client = m.OAuthClient(dict(config, enabled=True), resource_url=mock.resource,
                               timeout=5, config_path="")
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(Exception) as cm:
                client.authenticate()
        return str(cm.exception)

    # --- happy path -------------------------------------------------------
    def test_discovery_dcr_pkce_resource_and_challenge_scope(self):
        token, client, out = self._authenticate({"redirect_uri": self.redirect_uri, "dcr": True})
        self.assertEqual(token, "mock-access-token")
        self.assertEqual(client.access_token, "mock-access-token")

        # Discovery: 401 challenge -> PRM -> AS metadata at the RFC 8414
        # path-inserted URL (the only place the mock serves it)
        self.assertEqual(self.mock.gets[0], "/.well-known/oauth-protected-resource/mcp")
        self.assertIn("/.well-known/oauth-authorization-server/tenant1", self.mock.gets)
        self.assertEqual(client.issuer, self.mock.issuer)
        self.assertIn("(401 WWW-Authenticate challenge)", out)

        # RFC 7591 DCR with the selected scope and the redirect URI
        self.assertEqual(len(self.mock.registrations), 1)
        self.assertEqual(self.mock.registrations[0]["redirect_uris"], [self.redirect_uri])
        self.assertEqual(self.mock.registrations[0]["scope"], "mcp:tools")
        self.assertEqual(self.mock.registrations[0]["grant_types"], ["authorization_code"])

        # Authorization request: S256, resource indicator, challenge scope
        (auth,) = self.mock.authorize_requests
        self.assertEqual(auth["client_id"], ["mock-dcr-client"])
        self.assertEqual(auth["code_challenge_method"], ["S256"])
        self.assertEqual(auth["resource"], [self.mock.resource])
        self.assertEqual(auth["scope"], ["mcp:tools"])
        self.assertEqual(auth["redirect_uri"], [self.redirect_uri])

        # Token request: same resource, public client (client_id in body), PKCE verified
        (tok,) = self.mock.token_requests
        self.assertEqual(tok["form"]["resource"], [self.mock.resource])
        self.assertEqual(tok["form"]["client_id"], ["mock-dcr-client"])
        self.assertIsNone(tok["authorization"])
        self.assertNotIn("client_secret", tok["form"])

    def test_configured_scope_wins_over_challenge(self):
        _, _, _ = self._authenticate({"redirect_uri": self.redirect_uri, "dcr": True, "scope": "custom"})
        self.assertEqual(self.mock.authorize_requests[0]["scope"], ["custom"])
        self.assertEqual(self.mock.registrations[0]["scope"], "custom")

    def test_scope_falls_back_to_scopes_supported(self):
        mock = MockOAuthServer(challenge_scope=None)
        try:
            _, _, out = self._authenticate({"redirect_uri": self.redirect_uri, "dcr": True}, mock)
        finally:
            mock.stop()
        self.assertEqual(mock.authorize_requests[0]["scope"], ["mcp:tools mcp:read"])
        self.assertIn("(PRM scopes_supported)", out)

    def test_scope_omitted_when_nothing_known(self):
        mock = MockOAuthServer(challenge_scope=None, scopes_supported=())
        try:
            _, _, out = self._authenticate({"redirect_uri": self.redirect_uri, "dcr": True}, mock)
        finally:
            mock.stop()
        self.assertNotIn("scope", mock.authorize_requests[0])
        self.assertNotIn("scope", mock.registrations[0])
        self.assertIn("(omitted:", out)

    def test_confidential_client_basic_auth_is_form_encoded(self):
        secret = "s3cr et+/="
        token, _, _ = self._authenticate({
            "redirect_uri": self.redirect_uri,
            "client_id": "pre-registered", "client_secret": secret,
            "scope": "mcp:tools",
        })
        self.assertEqual(token, "mock-access-token")
        (tok,) = self.mock.token_requests
        self.assertEqual((tok["basic_user"], tok["basic_pass"]), ("pre-registered", secret))
        self.assertNotIn("client_id", tok["form"])

    def test_send_resource_false_is_an_explicit_opt_out(self):
        mock = MockOAuthServer(require_resource=False)
        try:
            _, _, out = self._authenticate({
                "redirect_uri": self.redirect_uri, "client_id": "pre-registered",
                "scope": "mcp:tools", "send_resource": False,
            }, mock)
        finally:
            mock.stop()
        self.assertNotIn("resource", mock.authorize_requests[0])
        self.assertNotIn("resource", mock.token_requests[0]["form"])
        self.assertIn("NOT sent: oauth.send_resource=false", out)

    # --- refusals required by the spec ------------------------------------
    def test_resource_mismatch_is_rejected_by_default(self):
        mock = MockOAuthServer(prm_resource="https://other.example.com/mcp")
        try:
            err = self._authenticate_error({"redirect_uri": self.redirect_uri}, mock)
        finally:
            mock.stop()
        self.assertIn("resource mismatch", err)
        self.assertIn("exhausted all routes", err)
        self.assertEqual(mock.authorize_requests, [])

    def test_resource_mismatch_tolerated_when_configured(self):
        mock = MockOAuthServer(prm_resource="https://other.example.com/mcp")
        try:
            token, _, out = self._authenticate({
                "redirect_uri": self.redirect_uri, "client_id": "pre-registered",
                "scope": "mcp:tools", "allow_resource_mismatch": True,
            }, mock)
        finally:
            mock.stop()
        self.assertEqual(token, "mock-access-token")
        self.assertIn("tolerated by oauth.allow_resource_mismatch=true", out)

    def test_missing_pkce_metadata_refuses_to_proceed(self):
        mock = MockOAuthServer(pkce_methods=())
        try:
            err = self._authenticate_error({"redirect_uri": self.redirect_uri}, mock)
        finally:
            mock.stop()
        self.assertIn("does not advertise PKCE S256", err)
        self.assertEqual(mock.authorize_requests, [])

    def test_as_metadata_issuer_mismatch_is_rejected(self):
        mock = MockOAuthServer(as_issuer="https://other.example.com")
        try:
            err = self._authenticate_error({"redirect_uri": self.redirect_uri}, mock)
        finally:
            mock.stop()
        self.assertIn("issuer mismatch", err)
        self.assertEqual(mock.authorize_requests, [])

    def test_plain_http_authorization_server_outside_loopback_is_rejected(self):
        client = m.OAuthClient({"enabled": True, "issuer": "http://as.example.com",
                                "client_id": "pre-registered",
                                "redirect_uri": "https://app.example.com/cb"},
                               resource_url="https://h/mcp", timeout=5)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises((ValueError, RuntimeError)) as cm:
                client.authenticate()
        self.assertIn("MUST use https", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
