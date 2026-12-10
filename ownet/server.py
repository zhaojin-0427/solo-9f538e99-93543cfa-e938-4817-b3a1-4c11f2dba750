"""HTTP service for the ownet ownership database.

Endpoints (all JSON except the two package binary routes):

* ``GET  /healthz``                         liveness + pid
* ``GET  /``                                 service index
* ``GET  /v1/system``                        pid / RSS / volume accounting
* ``GET  /v1/libraries``                    list libraries + volume usage
* ``PUT  /v1/libraries/{name}``             publish/replace raw OWNETPK1 bytes
* ``POST /v1/libraries/{name}/package``     same, explicit route
* ``POST /v1/libraries/{name}/compile``      compile JSON spec and publish
* ``POST /v1/compile``                       compile spec, return package bytes
* ``GET  /v1/libraries/{name}``              stats + disk usage (404 if unknown)
* ``DELETE /v1/libraries/{name}``            take offline
* ``GET  /v1/libraries/{name}/lookup?ip=``   single longest-prefix lookup
* ``POST /v1/libraries/{name}/lookup``       single lookup (JSON body)
* ``POST /v1/libraries/{name}/batch``        streaming NDJSON batch (pinned rev)
* ``POST /v1/libraries/{name}/cut``          cut a CIDR sub-package

Every validation failure is HTTP 422 with a stable ``reason`` and never
mutates the registry or the process.  Unknown libraries are HTTP 404.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse, parse_qs, unquote

from . import format as fmt
from .compiler import CompileError, compile_entries
from .cut import cut_package
from .store import LibraryNotFound, Registry, rss_bytes, rss_peak_bytes

LOG = logging.getLogger("ownet.server")

SERVICE_VERSION = "1.0.0"


class OwnetServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], registry: Registry):
        super().__init__(addr, OwnetHandler)
        self.registry = registry


class OwnetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: OwnetServer  # type: ignore[assignment]

    # -- logging -----------------------------------------------------------
    def log_message(self, fmt_msg: str, *args) -> None:  # noqa: A003
        LOG.info("%s - %s", self.address_string(), fmt_msg % args)

    # -- response helpers --------------------------------------------------
    def _send_bytes(self, status: int, body: bytes, content_type: str,
                    extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in extra_headers or []:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status: int, obj: dict | list) -> None:
        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def send_error_json(self, status: int, reason: str, message: str,
                        extra: dict | None = None) -> None:
        obj = {
            "error": "not_found" if status == 404 else "request_failed",
            "reason": reason,
            "message": message,
            "pid": os.getpid(),
        }
        if extra:
            obj.update(extra)
        self.send_json(status, obj)

    # -- request body ------------------------------------------------------
    def read_body(self) -> bytes:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            return b""
        try:
            length = int(length_header)
        except ValueError as exc:
            raise fmt.PackageError("bad_parameter", "invalid Content-Length") from exc
        if length < 0:
            raise fmt.PackageError("bad_parameter", "invalid Content-Length")
        if length > fmt.MAX_PACKAGE_UPLOAD:
            raise fmt.PackageError(
                fmt.REASON_PACKAGE_TOO_LARGE,
                f"request body is {length} bytes; limit {fmt.MAX_PACKAGE_UPLOAD}",
            )
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1 << 20))
            if not chunk:
                raise fmt.PackageError("truncated", "request body ended prematurely")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def read_json(self) -> Any:
        raw = self.read_body()
        if not raw:
            raise fmt.PackageError("bad_parameter", "JSON request body is required")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise fmt.PackageError("bad_parameter", f"invalid JSON body: {exc}") from exc

    # -- routing -----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        name: str | None = None
        try:
            if path == "/healthz":
                self._healthz()
                return
            if path == "/" or path == "/index.html":
                self._index()
                return
            if path == "/v1/system":
                self._system()
                return
            if path == "/v1/libraries":
                if method == "GET":
                    self._list_libraries()
                else:
                    self.send_error_json(405, "method_not_allowed",
                                          f"{method} not allowed on /v1/libraries")
                return

            parts = [unquote(p) for p in path.split("/") if p != ""]
            # /v1/libraries/{name}[/{action}]
            if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "libraries":
                name = parts[2]
                action = parts[3] if len(parts) >= 4 else ""
                self._library_route(method, name, action, parts[4:], query)
                return

            if path == "/v1/compile" and method == "POST":
                self._compile_only(query)
                return

            self.send_error_json(404, "route_not_found", f"no route for {method} {path}")
        except LibraryNotFound:
            self.send_error_json(
                404, "library_not_found",
                f"library {name or '<unknown>'!r} does not exist or is offline",
            )
        except fmt.PackageError as exc:
            LOG.warning("422 %s %s: %s", method, path, exc.reason)
            self.send_error_json(422, exc.reason, exc.message)
        except CompileError as exc:
            LOG.warning("422 compile %s: %s", method, exc.reason)
            self.send_error_json(422, exc.reason, exc.message,
                                 {"cidr": exc.cidr} if exc.cidr else None)
        except Exception as exc:  # noqa: BLE001 - never crash a worker on a request
            LOG.exception("unhandled error on %s %s", method, path)
            try:
                self.send_error_json(500, "internal_error", str(exc))
            except Exception:
                pass

    # -- basic handlers ----------------------------------------------------
    def _healthz(self) -> None:
        self.send_json(200, {
            "ok": True,
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "pid": os.getpid(),
            "time": int(time.time()),
        })

    def _index(self) -> None:
        self.send_json(200, {
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "endpoints": [
                "GET /healthz",
                "GET /v1/system",
                "GET /v1/libraries",
                "PUT /v1/libraries/{name}",
                "POST /v1/libraries/{name}/compile",
                "POST /v1/compile",
                "GET /v1/libraries/{name}",
                "DELETE /v1/libraries/{name}",
                "GET /v1/libraries/{name}/lookup?ip=",
                "POST /v1/libraries/{name}/lookup",
                "POST /v1/libraries/{name}/batch",
                "POST /v1/libraries/{name}/cut",
            ],
            "docs": "See README.md in the project root for the OWNETPK1 format.",
        })

    def _system(self) -> None:
        info = self.server.registry.system_info(os.getpid())
        info["pid"] = os.getpid()
        self.send_json(200, info)

    def _list_libraries(self) -> None:
        reg = self.server.registry
        libs = [s.public_info() for s in reg.list()]
        self.send_json(200, {
            "libraries": libs,
            "count": len(libs),
            "volume_used_bytes": reg.volume_used(),
            "volume_limit_bytes": 16 * 1024 * 1024,
            "rss_bytes": rss_bytes(),
            "rss_peak_bytes": rss_peak_bytes(),
            "rss_limit_bytes": 80 * 1024 * 1024,
            "pid": os.getpid(),
        })

    # -- library routes ----------------------------------------------------
    def _library_route(self, method: str, name: str, action: str,
                       extra: list[str], query: dict[str, list[str]]) -> None:
        reg = self.server.registry

        if action == "" and method == "PUT":
            self._publish_raw(name)
            return
        if action == "" and method == "POST":
            # POST to the collection item is treated as raw package publish
            # as well (some clients prefer POST over PUT).
            self._publish_raw(name)
            return
        if action == "" and method == "GET":
            snap = reg.get(name)
            info = snap.public_info()
            info["volume_used_bytes"] = reg.volume_used()
            info["volume_limit_bytes"] = 16 * 1024 * 1024
            info["pid"] = os.getpid()
            self.send_json(200, info)
            return
        if action == "" and method == "DELETE":
            existed = reg.delete(name)
            if not existed:
                raise LibraryNotFound(name)
            self.send_json(200, {"name": name, "offline": True, "pid": os.getpid()})
            return
        if action == "" and method not in ("GET", "PUT", "POST", "DELETE"):
            self.send_error_json(405, "method_not_allowed",
                                 f"method {method} not allowed for library")
            return

        if action == "package" and method == "POST":
            self._publish_raw(name)
            return
        if action == "compile" and method == "POST":
            self._compile_and_publish(name, query)
            return
        if action == "lookup" and method == "GET":
            ip = query.get("ip", [None])[0]
            if ip is None:
                raise fmt.PackageError("bad_parameter", "missing required query param 'ip'")
            self._single_lookup(name, ip)
            return
        if action == "lookup" and method == "POST":
            body = self.read_json()
            ip = body.get("ip") if isinstance(body, dict) else None
            if ip is None:
                raise fmt.PackageError("bad_parameter", "JSON body must contain 'ip'")
            self._single_lookup(name, str(ip))
            return
        if action == "batch" and method == "POST":
            self._batch(name)
            return
        if action == "cut" and method == "POST":
            self._cut(name)
            return

        self.send_error_json(404, "route_not_found",
                            f"no route for {method} /v1/libraries/{name}/{action}")

    def _publish_raw(self, name: str) -> None:
        data = self.read_body()
        if not data:
            raise fmt.PackageError("bad_parameter", "package body is empty")
        snap = self.server.registry.publish(name, data)
        info = snap.public_info()
        info["pid"] = os.getpid()
        self.send_json(201, {"published": True, **info})

    def _compile_spec(self) -> list:
        body = self.read_json()
        if isinstance(body, list):
            return body
        if isinstance(body, dict) and isinstance(body.get("entries"), list):
            return body["entries"]
        raise fmt.PackageError(
            "bad_parameter", "JSON body must be an entries array or {'entries': [...]}")

    def _compile_and_publish(self, name: str,
                            query: dict[str, list[str]] | None = None) -> None:
        entries = self._compile_spec()
        compress = self._compress_flag(query)
        data, meta = compile_entries(entries, compress=compress)
        snap = self.server.registry.publish(name, data)
        self.send_json(201, {"published": True, "compiled": True,
                             **snap.public_info(), "compile": meta,
                             "pid": os.getpid()})

    def _compile_only(self, query: dict[str, list[str]]) -> None:
        entries = self._compile_spec()
        compress = self._compress_flag(query)
        data, meta = compile_entries(entries, compress=compress)
        sha = hashlib.sha256(data).hexdigest()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Package-Sha256", sha)
        self.send_header("X-Package-Entries", str(meta["entries"]))
        self.send_header("X-Package-Holes", str(meta["holes"]))
        self.send_header("X-Package-Compressed", "1" if compress else "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _compress_flag(self, query: dict[str, list[str]] | None = None) -> bool:
        if query is not None:
            v = query.get("compress", [""])[0].lower()
            return v in ("1", "true", "yes", "zlib")
        # JSON body may carry {"compress": true}; re-reading is impossible, so
        # callers that need compression via the publish route use the query.
        return False

    def _single_lookup(self, name: str, ip_text: str) -> None:
        snap = self.server.registry.get(name)
        addr = fmt.parse_ip(ip_text)
        result = build_result(snap, ip_text, addr)
        self.send_json(200, result)

    # -- batch streaming ---------------------------------------------------
    def _batch(self, name: str) -> None:
        snap = self.server.registry.get(name)  # pin the snapshot for the stream
        raw = self.read_body()
        ips, pace_ms = parse_batch_body(raw, self.headers.get("Content-Type", ""),
                                         self.headers.get("X-Batch-Pace-Ms"))
        # Validate every address BEFORE sending response headers so bad params
        # still produce a clean 422.  Parsed objects are discarded; the stream
        # re-parses each IP, keeping per-request memory flat for huge batches.
        for ip_text in ips:
            fmt.parse_ip(ip_text)

        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Library-Name", name)
        self.send_header("X-Library-Revision", str(snap.revision))
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        pace = max(0.0, min(5000.0, float(pace_ms or 0))) / 1000.0
        writer = ChunkedWriter(self.wfile)
        try:
            for index, ip_text in enumerate(ips):
                addr = fmt.parse_ip(ip_text)
                result = build_result(snap, ip_text, addr)
                result["type"] = "result"
                result["index"] = index
                writer.write_json(result)
                if pace and index + 1 < len(ips):
                    time.sleep(pace)
            writer.write_json({
                "type": "done",
                "count": len(ips),
                "name": name,
                "revision": snap.revision,
                "pid": os.getpid(),
            })
            writer.finish()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            LOG.info("batch client disconnected for %s at revision %s",
                     name, snap.revision)
        except OSError as exc:
            LOG.warning("batch stream error: %s", exc)

    # -- cut ---------------------------------------------------------------
    def _cut(self, name: str) -> None:
        snap = self.server.registry.get(name)
        body = self.read_json()
        if not isinstance(body, dict) or not isinstance(body.get("cidr"), str):
            raise fmt.PackageError("bad_parameter",
                                   "JSON body must contain string 'cidr'")
        cidr = body["cidr"]
        compress = bool(body.get("compress", False))
        data, meta = cut_package(snap.pkg, cidr, compress=compress)
        publish_as = body.get("publish_as")
        if publish_as:
            new_snap = self.server.registry.publish(str(publish_as), data)
            self.send_json(201, {"published": True, "cut": meta,
                                 **new_snap.public_info(), "pid": os.getpid()})
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Cut-Cidr", meta["cut_cidr"])
        self.send_header("X-Cut-Within-Entries", str(meta["within_entries"]))
        self.send_header("X-Cut-Ancestor", meta["ancestor_anchor"] or "")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


SERVICE_NAME = "ownet-ipdb"


class ChunkedWriter:
    """Minimal HTTP/1.1 chunked writer for NDJSON records."""

    def __init__(self, wfile):
        self._w = wfile

    def write_json(self, obj: dict) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        line += b"\n"
        self._w.write(f"{len(line):X}\r\n".encode("ascii") + line + b"\r\n")
        self._w.flush()

    def finish(self) -> None:
        self._w.write(b"0\r\n\r\n")
        self._w.flush()


def build_result(snap, ip_text: str, addr) -> dict:
    family = addr.version
    raw = addr.packed
    max_bits = fmt.IPV4_MAX_BITS if family == 4 else fmt.IPV6_MAX_BITS
    result = {
        "name": snap.name,
        "revision": snap.revision,
        "ip": ip_text,
        "family": family,
    }
    match = snap.pkg.lookup(family, raw)
    if match is None:
        result.update(found=False, kind="no_cover")
        return result
    depth, is_hole, value_id = match
    addr_int = int.from_bytes(raw, "big")
    mask = ((1 << depth) - 1) << (max_bits - depth)
    network_int = addr_int & mask
    cidr = fmt.cidr_text(family, network_int, depth)
    result["cidr"] = cidr
    result["prefix_len"] = depth
    if is_hole:
        result.update(found=False, kind="hole")
    else:
        result.update(found=True, kind="label", label=snap.pkg.label(value_id))
    return result


def parse_batch_body(raw: bytes, content_type: str, pace_header: str | None):
    """Return ``(ips: list[str], pace_ms: float)`` from a batch request."""
    pace_ms = pace_header
    text = raw.decode("utf-8", errors="strict") if raw else ""
    ips: list[str] = []
    pace: float | None = None

    if text.strip():
        try:
            obj = json.loads(text)
            if isinstance(obj, list):
                ips = [_ip_from_item(x) for x in obj]
            elif isinstance(obj, dict):
                if "ips" not in obj or not isinstance(obj["ips"], list):
                    raise fmt.PackageError(
                        "bad_parameter", "batch JSON must contain an 'ips' list")
                ips = [_ip_from_item(x) for x in obj["ips"]]
                if obj.get("pace_ms") is not None:
                    pace = obj["pace_ms"]
            else:
                raise fmt.PackageError("bad_parameter", "unsupported batch JSON body")
        except json.JSONDecodeError:
            # NDJSON / plain lines.
            for lineno, line in enumerate(text.splitlines(), 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    item = line
                ips.append(_ip_from_item(item, lineno))

    if not ips:
        raise fmt.PackageError("bad_parameter", "batch request contains no IPs")
    if len(ips) > 1_000_000:
        raise fmt.PackageError("bad_parameter", "batch too large (max 1,000,000 IPs)")

    if pace is None and pace_header is not None:
        try:
            pace = float(pace_header)
        except ValueError as exc:
            raise fmt.PackageError("bad_parameter", "invalid X-Batch-Pace-Ms") from exc
    if pace is not None:
        try:
            pace = float(pace)
        except (TypeError, ValueError) as exc:
            raise fmt.PackageError("bad_parameter", "pace_ms must be a number") from exc
        if pace < 0 or pace > 5000:
            raise fmt.PackageError("bad_parameter", "pace_ms must be within [0, 5000]")
    return ips, pace or 0.0


def _ip_from_item(item, lineno: int | None = None) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict) and isinstance(item.get("ip"), str):
        return item["ip"]
    where = f" on line {lineno}" if lineno else ""
    raise fmt.PackageError("bad_parameter", f"each batch item must be an IP string{where}")


def serve(host: str, port: int, data_dir: str) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )
    registry = Registry(data_dir)
    loaded = registry.load_from_disk()
    LOG.info("ownet service starting on %s:%d pid=%s data=%s loaded=%d errors=%s",
             host, port, os.getpid(), data_dir, loaded, registry.load_errors)
    httpd = OwnetServer((host, port), registry)
    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        LOG.info("shutdown requested")
    finally:
        httpd.server_close()
    return 0
