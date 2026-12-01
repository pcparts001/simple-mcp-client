"""Unit tests for mcpTester's pure helpers (standard-library unittest).

Run from the project root:  python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import mcpTester as m  # noqa: E402


class SseParserTest(unittest.TestCase):
    def test_comments_and_notification_before_response(self):
        p = m._SseParser()
        events = p.feed(": ping\n\nevent: message\r\nid: 7\r\n"
                        'data: {"jsonrpc":"2.0","method":"notifications/message"}\r\n\r\n'
                        'data: {"jsonrpc":"2.0","id":1,"res')
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event"], "message")
        self.assertEqual(p.last_event_id, "7")
        events = p.feed('ult":{}}\r\n\r\nretry: 100\n\n')
        self.assertEqual(m._find_jsonrpc_response(events, 1)["result"], {})
        self.assertEqual(p.retry_ms, 100)

    def test_crlf_split_across_chunks_is_not_a_blank_line(self):
        p = m._SseParser()
        self.assertEqual(p.feed("data: a\r"), [])
        self.assertEqual(p.feed("\n\n"), [{"data": "a", "event": "", "id": None}])

    def test_multiline_data_joined_with_newline(self):
        p = m._SseParser()
        self.assertEqual(p.feed("data: a\ndata: b\n\n")[0]["data"], "a\nb")

    def test_priming_event_sets_last_event_id(self):
        # 2025-11-25: event id + empty data, sent to prime reconnection
        p = m._SseParser()
        events = p.feed("id: 5\ndata:\n\n")
        self.assertEqual(events, [{"data": "", "event": "", "id": "5"}])
        self.assertEqual(p.last_event_id, "5")

    def test_retry_only_block_applies_retry_without_dispatch(self):
        p = m._SseParser()
        self.assertEqual(p.feed("retry: 250\n\n"), [])
        self.assertEqual(p.retry_ms, 250)
        self.assertEqual(p.feed("retry: abc\n\n"), [])
        self.assertEqual(p.retry_ms, 250)

    def test_lone_cr_at_end_waits_for_more(self):
        p = m._SseParser()
        self.assertEqual(p.feed("data: a\r"), [])
        self.assertEqual(p.feed("data: b\r\r"), [])  # trailing lone CR still pending
        self.assertEqual(p.feed("\n"), [{"data": "a\nb", "event": "", "id": None}])

    def test_utf8_multibyte_split_across_chunks(self):
        p = m._SseParser()
        decoder = m.codecs.getincrementaldecoder("utf-8")(errors="replace")
        raw = 'data: {"text":"日本"}\n\n'.encode("utf-8")
        events = []
        for i in range(0, len(raw), 5):
            events += p.feed(decoder.decode(raw[i:i + 5]))
        self.assertEqual(events, [{"data": '{"text":"日本"}', "event": "", "id": None}])


class MatchResponseTest(unittest.TestCase):
    def test_skips_notifications_and_other_ids(self):
        found = m._match_jsonrpc_response([{"method": "x"}, {"id": 2, "result": {}},
                                           {"id": 1, "result": {}}], 1)
        self.assertEqual(found, {"id": 1, "result": {}})

    def test_accepts_error_responses(self):
        self.assertEqual(m._match_jsonrpc_response({"id": 3, "error": {"code": 1}}, 3)["error"]["code"], 1)

    def test_none_when_missing(self):
        self.assertIsNone(m._match_jsonrpc_response({"id": "1", "result": {}}, 1))


class UrlHelpersTest(unittest.TestCase):
    def test_as_metadata_urls_with_path(self):
        self.assertEqual(m._build_as_metadata_urls("https://auth.example.com/tenant1/"), [
            "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
            "https://auth.example.com/.well-known/openid-configuration/tenant1",
            "https://auth.example.com/tenant1/.well-known/openid-configuration",
        ])

    def test_as_metadata_urls_without_path(self):
        self.assertEqual(m._build_as_metadata_urls("https://auth.example.com"), [
            "https://auth.example.com/.well-known/oauth-authorization-server",
            "https://auth.example.com/.well-known/openid-configuration",
        ])

    def test_protected_resource_metadata_url_inserts_well_known(self):
        self.assertEqual(m._build_resource_metadata_url("https://h.ex.com"),
                         "https://h.ex.com/.well-known/oauth-protected-resource")
        self.assertEqual(m._build_resource_metadata_url("https://h.ex.com/a/b/c?q=1"),
                         "https://h.ex.com/.well-known/oauth-protected-resource/a/b/c?q=1")

    def test_canonical_resource_uri(self):
        self.assertEqual(m._canonical_resource_uri("HTTP://Host.Example.com:8443/mcp/?a=1"),
                         "http://host.example.com:8443/mcp?a=1")
        self.assertEqual(m._canonical_resource_uri("https://h.ex.com/"), "https://h.ex.com")
        self.assertEqual(m._canonical_resource_uri("http://[::1]:9000/mcp"), "http://[::1]:9000/mcp")
        with self.assertRaises(ValueError):
            m._canonical_resource_uri("https://h.ex.com/mcp#frag")
        with self.assertRaises(ValueError):
            m._canonical_resource_uri("h.ex.com")

    def test_www_authenticate_params(self):
        h = ('Bearer error="invalid_token", resource_metadata="https://x/.well-known/y", '
             'scope="mcp:tools mcp:read"')
        self.assertEqual(m._parse_www_auth_param(h, "resource_metadata"), "https://x/.well-known/y")
        self.assertEqual(m._parse_www_auth_param(h, "scope"), "mcp:tools mcp:read")
        self.assertEqual(m._parse_www_auth_param("Bearer resource_metadata=https://x/y", "resource_metadata"),
                         "https://x/y")
        self.assertIsNone(m._parse_www_auth_param("Bearer", "scope"))

    def test_require_https(self):
        m._require_https("https://as.example.com/x", "authorization_endpoint")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            m._require_https("http://localhost:8080/cb", "redirect_uri")
        self.assertIn("[warn]", out.getvalue())
        with self.assertRaises(ValueError):
            m._require_https("http://as.example.com/token", "token_endpoint")


class ValidationTest(unittest.TestCase):
    def test_resource_mismatch_strict_raises(self):
        with self.assertRaises(RuntimeError):
            m._validate_resource({"resource": "https://other/mcp"}, "https://h/mcp", via="t")

    def test_resource_mismatch_lenient_warns(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            m._validate_resource({"resource": "https://other/mcp"}, "https://h/mcp", via="t", strict=False)
        self.assertIn("allow_resource_mismatch", out.getvalue())

    def test_resource_match_ok(self):
        m._validate_resource({"resource": "https://h/mcp/"}, "https://h/mcp", via="t")

    def test_as_issuer_must_match(self):
        m._validate_as_issuer({"issuer": "https://as/x/"}, "https://as/x")
        with self.assertRaises(RuntimeError):
            m._validate_as_issuer({"issuer": "https://other"}, "https://as/x")
        with self.assertRaises(RuntimeError):
            m._validate_as_issuer({}, "https://as/x")

    def test_pkce_support_required(self):
        m._check_pkce_support({"code_challenge_methods_supported": ["plain", "S256"]})
        with self.assertRaises(RuntimeError):
            m._check_pkce_support({"code_challenge_methods_supported": ["plain"]})
        with self.assertRaises(RuntimeError):
            m._check_pkce_support({})


class ScopeSelectionTest(unittest.TestCase):
    def _client(self, config):
        return m.OAuthClient(dict(config, enabled=True), resource_url="https://h/mcp")

    def _select(self, client, challenge=None, supported=None):
        with contextlib.redirect_stdout(io.StringIO()):
            return client._select_scope(challenge, supported)

    def test_configured_scope_wins(self):
        self.assertEqual(self._select(self._client({"scope": "custom"}), "a", ["b"]), "custom")

    def test_challenge_scope_then_scopes_supported_then_omit(self):
        c = self._client({})
        self.assertEqual(self._select(c, "a b", ["c"]), "a b")
        self.assertEqual(self._select(c, None, ["c", "d"]), "c d")
        self.assertEqual(self._select(c, None, None), "")

    def test_defaults(self):
        c = self._client({})
        self.assertTrue(c.send_resource)
        self.assertFalse(c.allow_resource_mismatch)
        self.assertFalse(c.scope_configured)


if __name__ == "__main__":
    unittest.main()
