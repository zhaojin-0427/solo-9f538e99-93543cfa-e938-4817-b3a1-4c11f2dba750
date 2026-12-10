"""Tiny stdlib HTTP client for the ownet service (used by self-checks)."""

from __future__ import annotations

import http.client
import json
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterator


class ClientError(RuntimeError):
    def __init__(self, status: int, payload: Any):
        self.status = status
        self.payload = payload
        reason = payload.get("reason") if isinstance(payload, dict) else None
        super().__init__(f"HTTP {status} reason={reason} payload={payload}")


@dataclass
class BatchStream:
    resp: http.client.HTTPResponse

    def lines(self) -> Iterator[dict]:
        for raw in self.resp:
            line = raw.strip()
            if not line:
                continue
            yield json.loads(line.decode("utf-8"))

    def close(self) -> None:
        self.resp.close()


class OwnetClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8080", timeout: float = 60.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _conn(self) -> http.client.HTTPConnection:
        u = urllib.parse.urlparse(self.base_url)
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=self.timeout)

    def request(self, method: str, path: str, body: bytes | None = None,
                headers: dict[str, str] | None = None,
                raw_response: bool = False):
        conn = self._conn()
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            if raw_response:
                return resp.status, dict(resp.getheaders()), data
            ctype = resp.getheader("Content-Type", "")
            if "application/json" in ctype:
                try:
                    payload = json.loads(data.decode("utf-8"))
                except json.JSONDecodeError:
                    payload = {"_raw": data.decode("utf-8", "replace")}
            else:
                payload = data
            if resp.status >= 400:
                raise ClientError(resp.status, payload)
            return resp.status, payload
        finally:
            conn.close()

    def get_json(self, path: str) -> Any:
        _status, payload = self.request("GET", path)
        return payload

    def health(self) -> dict:
        return self.get_json("/healthz")

    def system(self) -> dict:
        return self.get_json("/v1/system")

    def list_libraries(self) -> dict:
        return self.get_json("/v1/libraries")

    def library(self, name: str) -> dict:
        return self.get_json(f"/v1/libraries/{urllib.parse.quote(name)}")

    def delete_library(self, name: str) -> dict:
        return self.request("DELETE", f"/v1/libraries/{urllib.parse.quote(name)}")[1]

    def publish_package(self, name: str, package: bytes,
                         method: str = "PUT") -> dict:
        path = f"/v1/libraries/{urllib.parse.quote(name)}"
        if method == "POST":
            path += "/package"
        status, payload = self.request(
            method, path, body=package,
            headers={"Content-Type": "application/octet-stream"})
        assert status in (200, 201), (status, payload)
        return payload

    def compile_publish(self, name: str, entries: list[dict],
                        compress: bool = False) -> dict:
        q = "?compress=1" if compress else ""
        body = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
        status, payload = self.request(
            "POST", f"/v1/libraries/{urllib.parse.quote(name)}/compile{q}",
            body=body, headers={"Content-Type": "application/json; charset=utf-8"})
        assert status in (200, 201), (status, payload)
        return payload

    def compile_only(self, entries: list[dict], compress: bool = False) -> bytes:
        q = "?compress=1" if compress else ""
        body = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
        status, _headers, data = self.request(
            "POST", f"/v1/compile{q}", body=body,
            headers={"Content-Type": "application/json; charset=utf-8"},
            raw_response=True)
        assert status == 200, status
        return data

    def lookup(self, name: str, ip: str) -> dict:
        q = urllib.parse.urlencode({"ip": ip})
        return self.get_json(f"/v1/libraries/{urllib.parse.quote(name)}/lookup?{q}")

    def lookup_post(self, name: str, ip: str) -> dict:
        body = json.dumps({"ip": ip}).encode("utf-8")
        _status, payload = self.request(
            "POST", f"/v1/libraries/{urllib.parse.quote(name)}/lookup",
            body=body, headers={"Content-Type": "application/json"})
        return payload

    def batch_open(self, name: str, ips: list[str],
                   pace_ms: float | None = None) -> BatchStream:
        """Open a streaming batch and return a line iterator (does not read
        the body yet).  The caller owns the connection via ``BatchStream``."""
        payload: dict[str, Any] = {"ips": ips}
        if pace_ms is not None:
            payload["pace_ms"] = pace_ms
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        conn = self._conn()
        headers = {"Content-Type": "application/json; charset=utf-8",
                   "Content-Length": str(len(body)),
                   "Accept": "application/x-ndjson"}
        conn.request("POST",
                     f"/v1/libraries/{urllib.parse.quote(name)}/batch",
                     body=body, headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            data = resp.read()
            try:
                raise ClientError(resp.status, json.loads(data.decode("utf-8")))
            except json.JSONDecodeError:
                raise ClientError(resp.status, data.decode("utf-8", "replace"))
        # Keep conn alive: BatchStream closes resp which closes the conn?
        # http.client response close does not close connection unless... we
        # attach conn to the stream so it can be closed explicitly.
        stream = BatchStream(resp)
        stream._conn = conn  # type: ignore[attr-defined]
        orig_close = stream.close

        def close_with_conn() -> None:
            orig_close()
            conn.close()

        stream.close = close_with_conn  # type: ignore[method-assign]
        return stream

    def cut(self, name: str, cidr: str, publish_as: str | None = None,
            compress: bool = False) -> tuple[int, dict | bytes]:
        body = json.dumps({"cidr": cidr, "publish_as": publish_as,
                           "compress": compress}).encode("utf-8")
        status, _headers, data = self.request(
            "POST", f"/v1/libraries/{urllib.parse.quote(name)}/cut",
            body=body, headers={"Content-Type": "application/json"},
            raw_response=True)
        if status >= 400:
            try:
                return status, json.loads(data.decode("utf-8"))
            except json.JSONDecodeError:
                return status, data
        if publish_as:
            return status, json.loads(data.decode("utf-8"))
        return status, data
