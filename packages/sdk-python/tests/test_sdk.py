"""Unit and live-gateway integration tests for the NEXORA GUARD Python SDK."""

from __future__ import annotations

import json
import os
import unittest

import httpx

from nexora_guard import NexoraClient, NexoraError


class TestNexoraSdkUnit(unittest.TestCase):
    def test_validates_required_constructor_args(self) -> None:
        with self.assertRaises(ValueError):
            NexoraClient("", "key")
        with self.assertRaises(ValueError):
            NexoraClient("http://localhost:8080", "")

    def test_non_json_error_response_raises_nexora_error(self) -> None:
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(502, text="<html>Bad Gateway</html>")

        with NexoraClient("http://gateway.local", "ngk_test") as client:
            client._client = httpx.Client(transport=httpx.MockTransport(handler))
            with self.assertRaises(NexoraError) as ctx:
                client.list_tools()
            self.assertEqual(ctx.exception.status_code, 502)
            self.assertIn("Bad Gateway", str(ctx.exception))

    def test_wait_for_approval_approved_and_rejected(self) -> None:
        calls = {"count": 0}

        def handler(req: httpx.Request) -> httpx.Response:
            calls["count"] += 1
            body = json.loads(req.content.decode("utf-8"))
            if "approvalId" not in body:
                return httpx.Response(202, json={"ok": False, "decision": "pending_approval", "approvalId": "apr_123"})
            return httpx.Response(200, json={"ok": True, "decision": "allowed", "approvalId": body["approvalId"]})

        with NexoraClient("http://gateway.local", "ngk_test") as client:
            client._client = httpx.Client(transport=httpx.MockTransport(handler))
            res = client.call_tool(
                session_id="s1",
                server_id="notes",
                tool_name="delete_note",
                args={"noteId": "n1"},
                wait_for_approval=True,
                check_approval_status=lambda _id: "approved",
                poll_interval_sec=0.01,
                max_wait_sec=1.0,
            )
            self.assertEqual(res["status"], 200)
            self.assertEqual(res["decision"], "allowed")
            self.assertEqual(calls["count"], 2)

            rej = client.call_tool(
                session_id="s1",
                server_id="notes",
                tool_name="delete_note",
                args={"noteId": "n2"},
                wait_for_approval=True,
                check_approval_status=lambda _id: "rejected",
                poll_interval_sec=0.01,
                max_wait_sec=1.0,
            )
            self.assertEqual(rej["status"], 403)
            self.assertEqual(rej["decision"], "rejected")

    def test_timeout_and_network_error_mapping(self) -> None:
        def timeout_handler(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out")

        with NexoraClient("http://gateway.local", "ngk_test") as client:
            client._client = httpx.Client(transport=httpx.MockTransport(timeout_handler))
            with self.assertRaises(NexoraError) as ctx:
                client.call_tool(session_id="s1", server_id="notes", tool_name="search", args={})
            self.assertEqual(ctx.exception.status_code, 408)

        def conn_handler(_req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        with NexoraClient("http://gateway.local", "ngk_test") as client:
            client._client = httpx.Client(transport=httpx.MockTransport(conn_handler))
            with self.assertRaises(NexoraError) as ctx:
                client.list_tools()
            self.assertEqual(ctx.exception.status_code, 0)


class TestNexoraSdkLive(unittest.TestCase):
    def test_live_docker_gateway_rejects_invalid_credentials_and_handles_timeout(self) -> None:
        base_url = os.environ.get("NEXORA_LIVE_URL", "http://127.0.0.1:8080")
        with NexoraClient(base_url, "invalid-test-api-key-000000") as client:
            with self.assertRaises(NexoraError) as ctx:
                client.list_tools()
            self.assertEqual(ctx.exception.status_code, 401)

            unauth = client.call_tool(
                session_id="py-sdk-unauth",
                server_id="notes",
                tool_name="search",
                args={"query": "hello"},
            )
            self.assertEqual(unauth["status"], 401)
            self.assertIn("error", unauth)

        # Unreachable port -> clean NexoraError(status_code=0)
        with NexoraClient("http://127.0.0.1:1", "unused", timeout=0.5) as dead:
            with self.assertRaises(NexoraError) as ctx3:
                dead.list_tools()
            self.assertEqual(ctx3.exception.status_code, 0)

    def test_live_authenticated_mcp_roundtrip_if_configured(self) -> None:
        base_url = os.environ.get("NEXORA_AUTH_URL")
        api_key = os.environ.get("NEXORA_AUTH_KEY")
        if not base_url or not api_key:
            self.skipTest("Set NEXORA_AUTH_URL and NEXORA_AUTH_KEY for authenticated live MCP check")

        with NexoraClient(base_url, api_key, timeout=10.0) as client:
            tools_res = client.list_tools()
            self.assertIn("tools", tools_res)
            self.assertTrue(any(t.get("serverId") == "notes" for t in tools_res["tools"]))

            ok_res = client.call_tool(
                session_id="py-sdk-live-session",
                server_id="notes",
                tool_name="search",
                args={"query": "welcome"},
            )
            self.assertEqual(ok_res["status"], 200)
            self.assertTrue(ok_res.get("ok"))
            self.assertEqual(ok_res.get("decision"), "allowed")

            # Mutating tool triggers human approval (202 pending_approval)
            apr_res = client.call_tool(
                session_id="py-sdk-live-session",
                server_id="notes",
                tool_name="delete_note",
                args={"noteId": "py-sdk-note-1"},
            )
            self.assertEqual(apr_res["status"], 202)
            self.assertEqual(apr_res.get("decision"), "pending_approval")
            self.assertTrue(bool(apr_res.get("approvalId")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
