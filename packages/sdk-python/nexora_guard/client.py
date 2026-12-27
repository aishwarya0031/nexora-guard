"""Python SDK for NEXORA GUARD (backed by httpx)."""

from __future__ import annotations

import time
from typing import Any, Callable, Optional

import httpx


class NexoraError(Exception):
    def __init__(self, message: str, status_code: int, body: Optional[dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body or {}


def _safe_json(res: httpx.Response) -> dict[str, Any]:
    try:
        data = res.json()
        return data if isinstance(data, dict) else {"data": data}
    except ValueError:
        return {"error": res.text[:240] or f"HTTP {res.status_code}"}


class NexoraClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 15.0) -> None:
        if not base_url:
            raise ValueError("base_url is required")
        if not api_key:
            raise ValueError("api_key is required")
        self.base_url = base_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        self._client = httpx.Client(timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "NexoraClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def list_tools(self) -> dict[str, Any]:
        try:
            res = self._client.get(
                f"{self.base_url}/api/tools",
                headers={"Authorization": self._headers["Authorization"]},
            )
        except httpx.TimeoutException as exc:
            raise NexoraError("Request timed out", 408) from exc
        except httpx.RequestError as exc:
            raise NexoraError(f"Network error: {exc}", 0) from exc
        data = _safe_json(res)
        if res.status_code >= 400:
            raise NexoraError(str(data.get("error", f"HTTP {res.status_code}")), res.status_code, data)
        return data

    def call_tool(
        self,
        *,
        session_id: str,
        server_id: str,
        tool_name: str,
        args: Optional[dict[str, Any]] = None,
        approval_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        wait_for_approval: bool = False,
        check_approval_status: Optional[Callable[[str], str]] = None,
        poll_interval_sec: float = 2.0,
        max_wait_sec: float = 60.0,
    ) -> dict[str, Any]:
        def _invoke(apr_id: Optional[str]) -> tuple[int, dict[str, Any]]:
            payload: dict[str, Any] = {
                "sessionId": session_id,
                "serverId": server_id,
                "toolName": tool_name,
                "args": args or {},
            }
            if apr_id:
                payload["approvalId"] = apr_id
            if metadata:
                payload["metadata"] = metadata
            try:
                res = self._client.post(f"{self.base_url}/v1/tool-calls", headers=self._headers, json=payload)
            except httpx.TimeoutException as exc:
                raise NexoraError("Request timed out", 408) from exc
            except httpx.RequestError as exc:
                raise NexoraError(f"Network error: {exc}", 0) from exc
            return res.status_code, _safe_json(res)

        status, data = _invoke(approval_id)
        if status == 202 and wait_for_approval and check_approval_status and data.get("approvalId"):
            pending_id = str(data["approvalId"])
            deadline = time.monotonic() + max_wait_sec
            while time.monotonic() < deadline:
                time.sleep(poll_interval_sec)
                st = check_approval_status(pending_id)
                if st == "approved":
                    r_status, r_data = _invoke(pending_id)
                    return {"status": r_status, **r_data}
                if st in ("rejected", "expired"):
                    return {"status": 403, "ok": False, "decision": st, "approvalId": pending_id}
            raise NexoraError("Timed out waiting for human approval", 408, data)

        return {"status": status, **data}
