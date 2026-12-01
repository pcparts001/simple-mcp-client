"""End-to-end tests: run mcpTester.py (as a subprocess, from a temp cwd so no
mcp_tester_config.json is picked up) against the Streamable HTTP mock server.

Run from the project root:  python3 -m unittest discover -s tests -v
"""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mock_mcp_server import MockMcpServer  # noqa: E402

MCP_TESTER = os.path.join(ROOT, "mcpTester.py")


def run_tester(mock, *args, timeout=60):
    with tempfile.TemporaryDirectory() as tmp:  # no config file -> OAuth off
        return subprocess.run(
            [sys.executable, MCP_TESTER, mock.url, *args],
            cwd=tmp, capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )


class FullRunTest(unittest.TestCase):
    def setUp(self):
        # Stateful server that expires the session right after tools/list, so
        # the following tools/call hits 404 and must trigger re-initialization.
        self.mock = MockMcpServer(expire_session_on_tools_list=True)
        self.proc = run_tester(self.mock)

    def tearDown(self):
        self.mock.stop()

    def test_all_passed(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stdout + self.proc.stderr)
        self.assertIn("ALL PASSED", self.proc.stdout)

    def test_initialized_notification_sent_after_initialize(self):
        notifications = self.mock.messages("notifications/initialized")
        self.assertEqual(len(notifications), 2)  # initial session + after re-init
        for n in notifications:  # a notification carries no id
            self.assertNotIn("id", n)

    def test_session_and_version_headers_on_every_later_request(self):
        posts = self.mock.requests_with("POST")
        init = [r for r in posts if r["message"]["method"] == "initialize"]
        later = [r for r in posts if r["message"]["method"] != "initialize"]
        self.assertEqual(len(init), 2)
        # initialized x2, tools/list, tools/call x4 (one of them the 404), ping
        self.assertEqual(len(later), 8)
        for r in later:
            self.assertIn("mcp-session-id", r["headers"], r["message"]["method"])
            self.assertEqual(r["headers"]["mcp-protocol-version"], "2025-11-25")
        for r in init:
            self.assertNotIn("mcp-protocol-version", r["headers"])

    def test_sse_notification_before_response_is_skipped(self):
        # tools/list returned 5 tools although a logging notification preceded
        # the response on the SSE stream
        self.assertIn("✅ 5 tool(s) available", self.proc.stdout)

    def test_404_triggers_reinitialization_and_retry(self):
        self.assertIn("session expired (HTTP 404 with Mcp-Session-Id); starting a new session", self.proc.stdout)
        self.assertIn("✅ tools/call: get_test_string", self.proc.stdout)

    def test_capability_gating(self):
        self.assertIn("⏭️ prompts/list", self.proc.stdout)
        self.assertIn("⏭️ resources/list", self.proc.stdout)
        self.assertEqual(self.mock.messages("prompts/list"), [])
        self.assertEqual(self.mock.messages("resources/list"), [])

    def test_session_terminated_with_delete(self):
        deletes = self.mock.requests_with("DELETE")
        self.assertEqual(len(deletes), 1)
        self.assertIn("mcp-session-id", deletes[0]["headers"])
        self.assertIn("session terminated (HTTP 200)", self.proc.stdout)


class SingleToolTest(unittest.TestCase):
    def test_sse_resume_with_last_event_id(self):
        mock = MockMcpServer(close_before_response=True)
        try:
            proc = run_tester(mock, "echo")
        finally:
            mock.stop()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("resuming with Last-Event-ID='1' in 100 ms (retry field: server)", proc.stdout)
        self.assertIn("✅ tools/call: echo", proc.stdout)
        resumes = [r for r in mock.requests_with("GET") if r["headers"].get("last-event-id")]
        self.assertEqual(len(resumes), 1)
        self.assertEqual(resumes[0]["headers"]["last-event-id"], "1")
        self.assertIn("mcp-session-id", resumes[0]["headers"])

    def test_is_error_is_a_failure(self):
        mock = MockMcpServer()
        try:
            proc = run_tester(mock, "fail")
        finally:
            mock.stop()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("isError=true: boom", proc.stdout)

    def test_designed_failure_tool_is_expected(self):
        mock = MockMcpServer()
        try:
            proc = run_tester(mock, "diag_fail")
        finally:
            mock.stop()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("expected failure (isError=true): boom", proc.stdout)

    def test_negotiated_older_version_is_sent_in_header(self):
        mock = MockMcpServer(protocol_version="2024-11-05")
        try:
            proc = run_tester(mock, "echo")
            versions = {r["headers"].get("mcp-protocol-version") for r in mock.requests_with("POST")
                        if r["message"] and r["message"]["method"] != "initialize"}
        finally:
            mock.stop()
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertEqual(versions, {"2024-11-05"})
        self.assertIn("protocolVersion=2024-11-05", proc.stdout)

    def test_unsupported_version_disconnects(self):
        mock = MockMcpServer(protocol_version="1999-01-01")
        try:
            proc = run_tester(mock)
            later = [r for r in mock.requests_with("POST")
                     if r["message"] and r["message"]["method"] != "initialize"]
        finally:
            mock.stop()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is not supported by mcpTester", proc.stdout)
        self.assertIn("⏭️ tools/list, tools/call, ping, prompts/list, resources/list", proc.stdout)
        self.assertEqual(later, [])  # nothing else is sent after the failed initialize

    def test_tools_capability_not_advertised(self):
        mock = MockMcpServer(capabilities=(), allow_delete=False)
        try:
            proc = run_tester(mock, "echo")
        finally:
            mock.stop()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("server did not advertise the 'tools' capability", proc.stdout)
        self.assertEqual(mock.messages("tools/list"), [])
        self.assertIn("server does not allow session termination (HTTP 405)", proc.stdout)

    def test_all_capabilities_are_exercised(self):
        mock = MockMcpServer(capabilities=("tools", "prompts", "resources"))
        try:
            proc = run_tester(mock)  # full run, not single-tool
        finally:
            mock.stop()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("✅ prompts/list", proc.stdout)
        self.assertIn("✅ resources/list", proc.stdout)
        self.assertEqual(len(mock.messages("prompts/list")), 1)
        self.assertEqual(len(mock.messages("resources/list")), 1)


if __name__ == "__main__":
    unittest.main()
