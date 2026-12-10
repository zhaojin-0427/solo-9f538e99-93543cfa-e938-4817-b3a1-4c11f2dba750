#!/usr/bin/env python3
"""End-to-end self-check for the ownet dual-stack IP ownership service.

The script is the reproducible verification entry point required by the
project.  It:

* creates a private output directory (``--output-dir``; default
  ``mktemp -d /tmp/solo-check.XXXXXXXX``) holding fixture copies, per-case
  batch output and logs, and removes it on success unless ``--keep``;
* starts the real HTTP service as a subprocess on a free loopback port with a
  private data volume inside the output directory;
* verifies every bad package / bad spec returns 422 with the documented
  reason and leaves PID + online libraries untouched;
* publishes the attached 200,000-entry dual-stack sample (package <= 4 MiB)
  and compares streaming batch results against an independent reference trie
  (including a 200k-query batch with per-case JSONL output);
* verifies hole-not-fallback and longest-prefix semantics;
* cuts the /16 sample (<= 128 KiB), publishes it into a fresh library and
  proves in-subnet lookup equivalence with the source;
* exercises version pinning: replace / offline / bad package while a paced
  batch stream is suspended mid-flight; the old stream finishes on the
  opening revision while new requests see the new state;
* restarts the service against the same volume and proves online libraries
  survive;
* measures resident RSS (<= 80 MiB) and volume usage (<= 16 MiB);
* optionally runs ``docker compose`` verification with ``--with-docker``.

A markdown + JSON report is always written to ``<repo>/verification/``.

Exit code is 0 only when every required check passes.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import random
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ownet.client import ClientError, OwnetClient  # noqa: E402
from ownet.format import load_package  # noqa: E402

WORKSPACE_SAMPLES = REPO_ROOT / "samples"
VERIFICATION_DIR = REPO_ROOT / "verification"

VOLUME_LIMIT = 16 * 1024 * 1024
RSS_LIMIT = 80 * 1024 * 1024
GOOD_PKG_LIMIT = 4 * 1024 * 1024
CUT_PKG_LIMIT = 128 * 1024
CUT_CIDR = "10.42.0.0/16"


# ---------------------------------------------------------------------------
# Tiny test harness
# ---------------------------------------------------------------------------

class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.metrics: dict[str, Any] = {}
        self.started = time.time()

    def check(self, name: str, fn) -> bool:
        t0 = time.time()
        try:
            detail = fn() or ""
            ok = True
            err = None
        except AssertionError as exc:
            ok = False
            detail = str(exc)
            err = traceback.format_exc(limit=3)
        except Exception as exc:  # noqa: BLE001
            ok = False
            detail = f"{type(exc).__name__}: {exc}"
            err = traceback.format_exc(limit=4)
        rec = {"name": name, "ok": ok, "detail": detail,
               "duration_ms": int((time.time() - t0) * 1000)}
        if err:
            rec["trace"] = err
        self.checks.append(rec)
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {name} ({rec['duration_ms']} ms) {detail if not ok else ''}",
              flush=True)
        if not ok and err:
            print(err, flush=True)
        return ok

    def summary(self) -> dict:
        passed = sum(1 for c in self.checks if c["ok"])
        failed = sum(1 for c in self.checks if not c["ok"])
        return {"total": len(self.checks), "passed": passed, "failed": failed}


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def wait_health(client: OwnetClient, timeout: float = 40.0) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            return client.health()
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(0.3)
    raise RuntimeError(f"service did not become healthy: {last}")


# ---------------------------------------------------------------------------
# Independent reference trie built from the attached spec JSONL
# ---------------------------------------------------------------------------

class RefTrie:
    def __init__(self) -> None:
        self.root = {4: {}, 6: {}}

    def insert(self, cidr: str, value: dict) -> None:
        import ipaddress
        net = ipaddress.ip_network(cidr, strict=True)
        node = self.root[net.version]
        bits = f"{int(net.network_address):0{net.max_prefixlen}b}"[: net.prefixlen]
        for bit in bits:
            node = node.setdefault(bit, {})
        node["v"] = value

    def lookup(self, ip: str) -> dict | None:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        node = self.root[addr.version]
        bits = f"{int(addr):0{addr.max_prefixlen}b}"
        best = node.get("v")
        for bit in bits:
            nxt = node.get(bit)
            if nxt is None:
                break
            node = nxt
            if "v" in node:
                best = node["v"]
        return best


def expected_tuple(exp: dict | None) -> tuple[bool, str | None, str | None]:
    """Map a spec entry value to (found, kind, label)."""
    if exp is None:
        return False, "no_cover", None
    if exp.get("hole"):
        return False, "hole", None
    return True, "label", exp.get("label")


def result_matches(result: dict, exp: dict | None) -> str | None:
    found, kind, label = expected_tuple(exp)
    if bool(result.get("found")) != found:
        return f"found mismatch: service={result.get('found')} expected={found} ip={result.get('ip')}"
    if result.get("kind") != kind:
        return f"kind mismatch: service={result.get('kind')} expected={kind} ip={result.get('ip')}"
    if found and result.get("label") != label:
        return f"label mismatch ip={result.get('ip')}: service={result.get('label')!r} expected={label!r}"
    if kind in ("hole", "label"):
        if result.get("cidr") != exp["cidr"]:
            return f"cidr mismatch ip={result.get('ip')}: service={result.get('cidr')} expected={exp['cidr']}"
        if result.get("prefix_len") != _prefix(exp["cidr"]):
            return f"prefix_len mismatch ip={result.get('ip')}"
    return None


def _prefix(cidr: str) -> int:
    return int(cidr.split("/", 1)[1])


# ---------------------------------------------------------------------------
# Streaming batch reader with a queue (lets the main thread interleave ops)
# ---------------------------------------------------------------------------

class BatchReader(threading.Thread):
    def __init__(self, stream) -> None:
        super().__init__(daemon=True)
        self.stream = stream
        self.q: queue.Queue = queue.Queue()
        self.results: list[dict] = []
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            for obj in self.stream.lines():
                self.results.append(obj)
                self.q.put(obj)
        except Exception as exc:  # noqa: BLE001
            self.error = exc
        finally:
            self.q.put(None)  # sentinel

    def first_result(self, timeout: float = 15.0) -> dict:
        obj = self.q.get(timeout=timeout)
        if obj is None:
            raise RuntimeError(f"batch stream ended before any result; error={self.error}")
        return obj

    def drain(self, timeout: float = 60.0) -> list[dict]:
        while True:
            obj = self.q.get(timeout=timeout)
            if obj is None:
                break
        if self.error is not None:
            raise self.error
        return self.results


# ---------------------------------------------------------------------------
# Main check sequence
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="ownet end-to-end self-check")
    parser.add_argument("--output-dir", default=None,
                        help="private working directory (default: mktemp -d /tmp/solo-check.XXXXXX)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the auto-created temp directory after the run")
    parser.add_argument("--port", type=int, default=0,
                        help="service port (default: free ephemeral port)")
    parser.add_argument("--batch-size", type=int, default=200_000,
                        help="large streaming batch size against the 200k library")
    parser.add_argument("--quick", action="store_true",
                        help="reduce large batch/probe sizes for fast smoke runs")
    parser.add_argument("--with-docker", action="store_true",
                        help="also verify docker compose if docker is available")
    args = parser.parse_args()

    auto_dir = args.output_dir is None
    if args.output_dir:
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        out_dir = Path(__import__("tempfile").mkdtemp(prefix="solo-check.", dir="/tmp"))
    data_dir = out_dir / "data"
    fixtures_dir = out_dir / "fixtures"
    cases_dir = out_dir / "cases"
    data_dir.mkdir(exist_ok=True)
    fixtures_dir.mkdir(exist_ok=True)
    cases_dir.mkdir(exist_ok=True)

    report = Report()
    report.metrics["output_dir"] = str(out_dir)
    report.metrics["auto_temp"] = auto_dir
    print(f"[selfcheck] output directory: {out_dir}", flush=True)

    server_proc: subprocess.Popen | None = None
    client: OwnetClient | None = None
    pid_before = None
    final_ok = False
    results_payload: dict[str, Any] = {}

    try:
        # ---- 0. Attached artifacts + private copies ----------------------
        def c_artifacts() -> str:
            good = WORKSPACE_SAMPLES / "good" / "good_dual_stack_200k.ownpkg"
            cut = WORKSPACE_SAMPLES / "cut" / "cut_10_42_0_0_16.ownpkg"
            bad_dir = WORKSPACE_SAMPLES / "bad"
            assert good.exists(), f"missing {good}; run scripts/generate_samples.py"
            assert cut.exists(), f"missing {cut}"
            bad_files = sorted(bad_dir.glob("*.ownpkg"))
            assert len(bad_files) >= 12, f"expected >=12 bad packages, got {len(bad_files)}"
            shutil.copy2(good, fixtures_dir / good.name)
            shutil.copy2(cut, fixtures_dir / cut.name)
            for p in bad_files:
                shutil.copy2(p, fixtures_dir / p.name)
            for d in ("bad_specs",):
                src = WORKSPACE_SAMPLES / d
                dst = fixtures_dir / d
                if src.exists():
                    shutil.copytree(src, dst, dirs_exist_ok=True)
            gsize = good.stat().st_size
            csize = cut.stat().st_size
            assert gsize <= GOOD_PKG_LIMIT, f"good package {gsize} > 4 MiB"
            assert csize <= CUT_PKG_LIMIT, f"cut package {csize} > 128 KiB"
            report.metrics["good_package_bytes"] = gsize
            report.metrics["cut_package_bytes"] = csize
            return f"good={gsize}B (<=4MiB), cut={csize}B (<=128KiB), bad={len(bad_files)}"
        report.check("01 attached sample artifacts and size limits", c_artifacts)

        bad_manifest = json.loads((WORKSPACE_SAMPLES / "bad" / "manifest.json").read_text())
        good_manifest = json.loads((WORKSPACE_SAMPLES / "good" / "manifest.json").read_text())
        cut_manifest = json.loads((WORKSPACE_SAMPLES / "cut" / "manifest.json").read_text())
        bad_spec_manifest = json.loads(
            (WORKSPACE_SAMPLES / "bad_specs" / "manifest.json").read_text())

        # ---- 1. Start service -------------------------------------------
        port = args.port or free_port()
        env = os.environ.copy()
        env["OWNET_DATA_DIR"] = str(data_dir)
        env["PYTHONUNBUFFERED"] = "1"
        env.setdefault("MALLOC_ARENA_MAX", "2")
        server_log = open(out_dir / "server.log", "wb")  # noqa: SIM115
        server_proc = subprocess.Popen(
            [sys.executable, "-m", "ownet.cli", "serve",
             "--host", "127.0.0.1", "--port", str(port),
             "--data-dir", str(data_dir)],
            cwd=str(REPO_ROOT), env=env, stdout=server_log, stderr=subprocess.STDOUT)
        base_url = f"http://127.0.0.1:{port}"
        client = OwnetClient(base_url, timeout=120)

        def c_start() -> str:
            h = wait_health(client)
            assert h["ok"] is True
            assert h["pid"] == server_proc.pid, (h["pid"], server_proc.pid)
            return f"pid={h['pid']} port={port}"
        report.check("02 service starts and /healthz reports subprocess pid", c_start)
        pid_before = client.health()["pid"]

        def c_idle_rss() -> str:
            sysinfo = client.system()
            rss = sysinfo["rss_bytes"]
            report.metrics["idle_rss_bytes"] = rss
            assert rss <= RSS_LIMIT, f"idle RSS {rss} > 80 MiB"
            return f"rss={rss/1024/1024:.1f} MiB"
        report.check("03 idle resident memory under 80 MiB", c_idle_rss)

        # ---- 2. Bad binary packages -> 422 + reason, no state change ----
        def c_bad_packages() -> str:
            results = []
            for item in bad_manifest["packages"]:
                fname = Path(item["file"]).name
                data = (fixtures_dir / fname).read_bytes()
                try:
                    client.publish_package("badprobe", data)
                    raise AssertionError(f"{fname}: accepted but expected 422")
                except ClientError as exc:
                    assert exc.status == 422, f"{fname}: status {exc.status}"
                    reason = exc.payload.get("reason")
                    expected = item["expected_reason"]
                    assert reason == expected, (
                        f"{fname}: reason={reason!r} expected={expected!r} payload={exc.payload}")
                    results.append(f"{fname}:{reason}")
            # The rejected name must not exist; PID unchanged.
            try:
                client.library("badprobe")
                raise AssertionError("badprobe library exists after rejected uploads")
            except ClientError as exc:
                assert exc.status == 404
            assert client.health()["pid"] == pid_before
            return f"{len(results)} bad packages all 422 with exact reasons; state unchanged"
        report.check("04 all 12 structural bad packages rejected (422 + reason)", c_bad_packages)

        # ---- 3. Bad semantic specs -> 422, no library created ----------
        def c_bad_specs() -> str:
            for item in bad_spec_manifest["specs"]:
                fname = Path(item["file"]).name
                spec = json.loads((WORKSPACE_SAMPLES / "bad_specs" / fname).read_text())
                try:
                    client.compile_publish("semprobe", spec["entries"])
                    raise AssertionError(f"{fname}: accepted but expected 422")
                except ClientError as exc:
                    assert exc.status == 422, f"{fname}: status {exc.status}"
                    assert exc.payload.get("reason") == item["expected_reason"], (
                        f"{fname}: {exc.payload.get('reason')} != {item['expected_reason']}")
            # Malformed JSON body and missing fields.
            for raw, label in [(b"{not json", "malformed-json"),
                               (json.dumps({"nope": []}).encode(), "missing-entries")]:
                try:
                    client.request("POST", "/v1/libraries/semprobe2/compile",
                                   body=raw,
                                   headers={"Content-Type": "application/json"})
                    raise AssertionError(f"{label}: accepted")
                except ClientError as exc:
                    assert exc.status == 422, (label, exc.status, exc.payload)
            try:
                client.library("semprobe")
                raise AssertionError("semprobe exists")
            except ClientError as exc:
                assert exc.status == 404
            assert client.health()["pid"] == pid_before
            return "6 semantic specs + malformed bodies -> 422; no libraries created"
        report.check("05 host-bits/conflict/empty-label/bad-cidr rejected at compile", c_bad_specs)

        # ---- 4. Publish the 200k good sample ----------------------------
        good_pkg = (fixtures_dir / good_manifest["package"]).read_bytes()

        def c_publish_good() -> str:
            info = client.publish_package("dual", good_pkg)
            assert info["entries"] == good_manifest["entry_count"] == 200_000
            assert info["holes"] == good_manifest["holes"] == 5
            assert info["label_entries"] == 199_995
            assert info["package_bytes"] == len(good_pkg) <= GOOD_PKG_LIMIT
            assert info["revision"] == 1
            stats = client.library("dual")
            assert stats["entries"] == 200_000
            assert stats["volume_used_bytes"] >= len(good_pkg)
            assert client.health()["pid"] == pid_before
            return (f"dual rev1 entries={info['entries']} holes={info['holes']} "
                    f"bytes={info['package_bytes']} nodes={info['nodes']}")
        report.check("06 publish 200k dual-stack good package by name", c_publish_good)

        # ---- 5. Build independent reference from attached spec JSONL ------
        ref = RefTrie()
        spec_path = WORKSPACE_SAMPLES / "good" / good_manifest["spec_jsonl"]
        spec_entries: list[dict] = []
        with open(spec_path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    e = json.loads(line)
                    spec_entries.append(e)
                    ref.insert(e["cidr"], e)
        assert len(spec_entries) == 200_000

        # Cross-check the manifest's minted probes against our reference.
        def c_manifest_probes() -> str:
            checked = 0
            for p in good_manifest["probes"]:
                exp = ref.lookup(p["ip"])
                mine = expected_tuple(exp)
                man = p["expected"]
                assert expected_tuple(man) == mine, (
                    f"manifest probe {p['ip']} disagrees with reference trie")
                # Service single lookup must agree too.
                res = client.lookup("dual", p["ip"])
                mismatch = result_matches(res, exp)
                assert mismatch is None, mismatch
                checked += 1
            return f"{checked} manifest probes match reference and service"
        report.check("07 manifest edge/spread probes (single lookup) all match",
                     c_manifest_probes)

        # ---- 6. Hole semantics explicit -----------------------------------
        def c_hole_semantics() -> str:
            for ip, cidr in [("192.168.200.1", "192.168.200.0/24"),
                             ("192.168.200.254", "192.168.200.0/24"),
                             ("172.16.5.200", "172.16.5.0/24")]:
                r = client.lookup("dual", ip)
                assert r["found"] is False and r["kind"] == "hole", r
                assert r["cidr"] == cidr, (r["cidr"], cidr)
                assert "label" not in r
            # Parent labels exist and would match if fallback happened.
            assert client.lookup("dual", "192.168.1.1")["label"] == "v4-c192-001"
            assert client.lookup("dual", "172.16.6.1")["label"] == "v4-c17216-006"
            return "hole hits return miss at hole CIDR without parent fallback"
        report.check("08 exemption hole returns miss and does not fall back", c_hole_semantics)

        # ---- 7. Streaming batch correctness + scale ----------------------
        quick = args.quick
        batch_n = 2000 if quick else args.batch_size
        rng = random.Random(20261210)
        batch_ips: list[str] = []
        # Mix: deterministic hosts from sampled entries + random addresses.
        sample_step = max(1, len(spec_entries) // (batch_n // 2))
        for i in range(0, len(spec_entries), sample_step):
            if len(batch_ips) >= batch_n // 2:
                break
            e = spec_entries[i]
            net = __import__("ipaddress").ip_network(e["cidr"], strict=True)
            if net.prefixlen == net.max_prefixlen:
                host = net.network_address
            else:
                host = net.network_address + rng.randint(1, min(254, net.num_addresses - 2))
            batch_ips.append(str(host))
        while len(batch_ips) < batch_n:
            if rng.random() < 0.5:
                a = rng.randint(0, 0xFFFFFFFF)
                batch_ips.append(str(__import__("ipaddress").IPv4Address(a)))
            else:
                a = rng.getrandbits(128)
                batch_ips.append(str(__import__("ipaddress").IPv6Address(a)))
        rng.shuffle(batch_ips)
        batch_ips = batch_ips[:batch_n]

        batch_out = open(cases_dir / f"batch_dual_{batch_n}.jsonl", "w", encoding="utf-8")
        mismatch_out = open(cases_dir / "mismatches.jsonl", "w", encoding="utf-8")

        def c_big_batch() -> str:
            t0 = time.time()
            stream = client.batch_open("dual", batch_ips)
            reader = BatchReader(stream)
            reader.start()
            first = reader.first_result()
            assert first["revision"] == 1 and first["name"] == "dual"
            results = reader.drain()
            reader.stream.close()
            elapsed = time.time() - t0
            assert reader.error is None, reader.error
            done = [r for r in results if r.get("type") == "done"]
            recs = [r for r in results if r.get("type") == "result"]
            assert len(recs) == batch_n, f"got {len(recs)} results for {batch_n} ips"
            assert done and done[-1]["count"] == batch_n and done[-1]["revision"] == 1
            mismatches = 0
            for r in recs:
                exp = ref.lookup(r["ip"])
                batch_out.write(json.dumps(r, ensure_ascii=False) + "\n")
                mm = result_matches(r, exp)
                if mm:
                    mismatches += 1
                    mismatch_out.write(json.dumps({"result": r, "expected": exp},
                                                 ensure_ascii=False) + "\n")
            batch_out.close()
            mismatch_out.close()
            assert mismatches == 0, f"{mismatches} mismatches (see cases/mismatches.jsonl)"
            report.metrics[f"batch_{batch_n}_seconds"] = round(elapsed, 2)
            return (f"{batch_n} streamed results in {elapsed:.1f}s, all match reference; "
                    f"per-case output in cases/")
        report.check(f"09 streaming batch {batch_n} queries vs independent trie", c_big_batch)

        def c_rss_after_batch() -> str:
            sysinfo = client.system()
            rss = sysinfo["rss_bytes"]
            peak = sysinfo["rss_peak_bytes"]
            report.metrics["rss_after_200k_batch_bytes"] = rss
            report.metrics["rss_peak_bytes"] = peak
            assert rss <= RSS_LIMIT, f"RSS {rss} > 80 MiB"
            assert peak <= RSS_LIMIT, f"RSS peak {peak} > 80 MiB"
            return f"rss={rss/1024/1024:.1f} MiB peak={peak/1024/1024:.1f} MiB"
        report.check("10 resident/peak RSS stays within 80 MiB under 200k batch",
                     c_rss_after_batch)

        # ---- 8. Cut /16 -> empty repo -> equivalence ---------------------
        cut_pkg = (fixtures_dir / cut_manifest["package"]).read_bytes()

        def c_publish_cut() -> str:
            info = client.publish_package("cut16", cut_pkg)
            assert info["package_bytes"] == cut_manifest["bytes"] <= CUT_PKG_LIMIT
            assert info["entries"] == cut_manifest["cut_meta"]["entries"] == 770
            return f"cut16 published: {info['package_bytes']}B, entries={info['entries']}"
        report.check("11 publish cut /16 package into fresh library", c_publish_cut)

        cut_ips: list[str] = []
        for c in range(256):
            for h in (1, 7, 99, 128, 200, 254):
                cut_ips.append(f"10.42.{c}.{h}")
        cut_ips += ["10.42.0.0", "10.42.255.255", "10.42.99.10", "10.42.99.200",
                    "10.42.7.1", "10.42.7.200"]
        if args.quick:
            cut_ips = cut_ips[::8]

        def c_cut_equivalence() -> str:
            s_src = client.batch_open("dual", cut_ips)
            src_reader = BatchReader(s_src)
            src_reader.start()
            src_res = [r for r in src_reader.drain() if r.get("type") == "result"]
            src_reader.stream.close()
            s_cut = client.batch_open("cut16", cut_ips)
            cut_reader = BatchReader(s_cut)
            cut_reader.start()
            cut_res = [r for r in cut_reader.drain() if r.get("type") == "result"]
            cut_reader.stream.close()
            assert len(src_res) == len(cut_res) == len(cut_ips)
            diffs = 0
            for a, b in zip(src_res, cut_res):
                key = ("found", "kind", "cidr", "prefix_len", "label")
                ta = tuple(a.get(k) for k in key)
                tb = tuple(b.get(k) for k in key)
                if ta != tb:
                    diffs += 1
                    print(f"  CUT DIFF {a['ip']}: source={ta} cut={tb}", flush=True)
            assert diffs == 0, f"{diffs} subnet lookup differences"
            return f"{len(cut_ips)} in-subnet probes identical between source and cut"
        report.check("12 cut sub-package lookup equivalence inside /16", c_cut_equivalence)

        def c_cut_api_reproducible() -> str:
            status, data = client.cut("dual", CUT_CIDR)
            assert status == 200 and isinstance(data, bytes)
            assert hashlib_sha(data) == cut_manifest["sha256"], (
                "cut endpoint bytes differ from attached cut sample")
            # cut + publish_as route
            status2, payload = client.cut("dual", CUT_CIDR, publish_as="cutapi")
            assert status2 == 201 and payload["name"] == "cutapi"
            r = client.lookup("cutapi", "10.42.99.10")
            assert r["found"] and r["label"] == "cut-deep-42-99-lo", r
            # cut of a CIDR with no entries -> 422 (client returns the tuple)
            bad_status, bad_payload = client.cut("dual", "198.51.100.0/24")
            assert bad_status == 422, (bad_status, bad_payload)
            assert isinstance(bad_payload, dict) and bad_payload["reason"] == "bad_parameter", \
                bad_payload
            return "cut API reproduces attached bytes; publish_as works; empty cut 422"
        report.check("13 cut endpoint reproducibility and publish_as", c_cut_api_reproducible)

        # ---- 9. Version pinning during suspension -----------------------
        def c_pin_replace() -> str:
            client.compile_publish("pin", [
                {"cidr": "10.99.0.0/16", "label": "PIN-OLD"}])
            ips = [f"10.99.{i // 250}.{i % 250 + 1}" for i in range(120)]
            stream = client.batch_open("pin", ips, pace_ms=40)
            reader = BatchReader(stream)
            reader.start()
            first = reader.first_result()
            assert first["revision"] == 1 and first["label"] == "PIN-OLD", first
            # Suspended window: bad upload (422, state untouched)...
            bad_data = (fixtures_dir / "bad_magic.ownpkg").read_bytes()
            try:
                client.publish_package("pin", bad_data)
                raise AssertionError("bad package to pin accepted")
            except ClientError as exc:
                assert exc.status == 422 and exc.payload["reason"] == "bad_magic"
            assert client.library("pin")["revision"] == 1
            # ...then same-name replacement to revision 2.
            info = client.compile_publish("pin", [
                {"cidr": "10.99.0.0/16", "label": "PIN-NEW"}])
            assert info["revision"] == 2
            new_lookup = client.lookup("pin", "10.99.0.1")
            assert new_lookup["revision"] == 2 and new_lookup["label"] == "PIN-NEW", new_lookup
            results = reader.drain()
            reader.stream.close()
            recs = [r for r in results if r.get("type") == "result"]
            done = [r for r in results if r.get("type") == "done"][-1]
            assert len(recs) == 120
            assert all(r["revision"] == 1 for r in recs), "stream changed revision"
            assert all(r.get("label") == "PIN-OLD" for r in recs), "old stream saw new label"
            assert done["revision"] == 1 and done["count"] == 120
            after = client.lookup("pin", "10.99.5.5")
            assert after["revision"] == 2 and after["label"] == "PIN-NEW"
            return "paced stream pinned to rev1 through bad upload + rev2 swap; new requests rev2"
        report.check("14 batch pinned to opening revision across replace + bad package",
                     c_pin_replace)

        def c_pin_delete() -> str:
            client.compile_publish("gone", [
                {"cidr": "10.88.0.0/16", "label": "GONE-OLD"}])
            ips = [f"10.88.{i // 250}.{i % 250 + 1}" for i in range(100)]
            stream = client.batch_open("gone", ips, pace_ms=40)
            reader = BatchReader(stream)
            reader.start()
            first = reader.first_result()
            assert first["revision"] == 1 and first["label"] == "GONE-OLD"
            assert client.delete_library("gone")["offline"] is True
            try:
                client.library("gone")
                raise AssertionError("gone still visible after delete")
            except ClientError as exc:
                assert exc.status == 404
            results = reader.drain()
            reader.stream.close()
            recs = [r for r in results if r.get("type") == "result"]
            done = [r for r in results if r.get("type") == "done"][-1]
            assert len(recs) == 100
            assert all(r["revision"] == 1 and r.get("label") == "GONE-OLD" for r in recs)
            assert done["revision"] == 1
            try:
                client.lookup("gone", "10.88.0.1")
                raise AssertionError("lookup after delete should 404")
            except ClientError as exc:
                assert exc.status == 404 and exc.payload["reason"] == "library_not_found"
            # Re-publish under the same name is a fresh online library.
            info = client.compile_publish("gone", [
                {"cidr": "10.88.0.0/16", "label": "GONE-NEW"}])
            assert info["revision"] == 1
            assert client.lookup("gone", "10.88.0.1")["label"] == "GONE-NEW"
            return "paced stream survives offline; post-delete requests 404; republish fresh"
        report.check("15 batch pinned across offline; unknown library -> 404", c_pin_delete)

        # Unknown library stats/lookup/batch all 404 with stable reason.
        def c_unknown_404() -> str:
            for method, path in [
                ("GET", "/v1/libraries/ghost"),
                ("GET", "/v1/libraries/ghost/lookup?ip=1.2.3.4"),
            ]:
                try:
                    client.request(method, path)
                    raise AssertionError(path)
                except ClientError as exc:
                    assert exc.status == 404 and exc.payload["reason"] == "library_not_found"
            try:
                client.batch_open("ghost", ["1.1.1.1"])
                raise AssertionError("batch ghost")
            except ClientError as exc:
                assert exc.status == 404 and exc.payload["reason"] == "library_not_found"
            return "stats/lookup/batch on unknown name all 404 library_not_found"
        report.check("16 unknown library returns 404 with reason", c_unknown_404)

        # ---- 10. Volume hygiene -----------------------------------------
        def c_volume_hygiene() -> str:
            used = dir_size(data_dir)
            report.metrics["volume_used_before_restart_bytes"] = used
            assert used <= VOLUME_LIMIT, f"volume {used} > 16 MiB"
            pkg_files = list((data_dir / "libraries").rglob("*.pkg"))
            tmp = list((data_dir / "libraries").rglob(".*tmp*"))
            assert not tmp, f"staging temp files left: {tmp}"
            for lib_dir in (data_dir / "libraries").iterdir():
                pkgs = list(lib_dir.glob("*.pkg"))
                assert len(pkgs) == 1, f"{lib_dir.name} has {len(pkgs)} pkg files (old rev not GC'd)"
            names = client.list_libraries()["libraries"]
            assert {n["name"] for n in names} == {"dual", "cut16", "cutapi", "pin", "gone"}, \
                [n["name"] for n in names]
            return f"volume={used/1024/1024:.2f} MiB (<=16); one pkg per library; no temps"
        report.check("17 volume peak accounting and old-revision GC", c_volume_hygiene)

        # ---- 11. CLI smoke -----------------------------------------------
        def c_cli() -> str:
            spec = cases_dir / "cli_spec.json"
            spec.write_text(json.dumps({"entries": [
                {"cidr": "10.77.0.0/16", "label": "CLI-LIB"},
                {"cidr": "10.77.1.0/24", "hole": True}]}), encoding="utf-8")
            out_pkg = cases_dir / "cli.ownpkg"
            p = subprocess.run([sys.executable, "-m", "ownet.cli", "compile",
                                "--spec", str(spec), "--out", str(out_pkg)],
                               cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
            assert p.returncode == 0, p.stderr
            pkg = load_package(out_pkg.read_bytes())
            assert pkg.header.entry_count == 2
            p2 = subprocess.run([sys.executable, "-m", "ownet.cli", "inspect",
                                str(out_pkg)], cwd=str(REPO_ROOT),
                               capture_output=True, text=True, timeout=60)
            assert p2.returncode == 0 and '"entry_count": 2' in p2.stdout
            cut_out = cases_dir / "cli_cut.ownpkg"
            p3 = subprocess.run([sys.executable, "-m", "ownet.cli", "cut",
                                 "--in", str(fixtures_dir / good_manifest["package"]),
                                 "--cidr", CUT_CIDR, "--out", str(cut_out)],
                                cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120)
            assert p3.returncode == 0, p3.stderr
            assert cut_out.stat().st_size <= CUT_PKG_LIMIT
            return "CLI compile/inspect/cut all work"
        report.check("18 CLI compile/inspect/cut smoke", c_cli)

        # ---- 12. Restart persistence -------------------------------------
        restart_probes = {
            "dual": [("192.168.200.1", "hole"), ("10.42.99.10", "label"),
                     ("2001:db8:eeee:42::1", "label")],
            "cut16": [("10.42.7.1", "label"), ("10.42.200.5", None)],
            "cutapi": [("10.42.99.128", "label")],
            "pin": [("10.99.0.1", "label")],
            "gone": [("10.88.0.1", "label")],
        }

        def c_restart() -> str:
            nonlocal server_proc
            assert server_proc is not None
            server_proc.terminate()
            try:
                server_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server_proc.kill()
                server_proc.wait(timeout=10)
            server_log.close()
            log_fh = open(out_dir / "server-restart.log", "wb")
            server_proc = subprocess.Popen(
                [sys.executable, "-m", "ownet.cli", "serve",
                 "--host", "127.0.0.1", "--port", str(port),
                 "--data-dir", str(data_dir)],
                cwd=str(REPO_ROOT), env=env, stdout=log_fh, stderr=subprocess.STDOUT)
            h = wait_health(client)
            assert h["pid"] != pid_before, "pid did not change after restart"
            lst = client.list_libraries()
            names = {n["name"] for n in lst["libraries"]}
            expected = {"dual", "cut16", "cutapi", "pin", "gone"}
            assert expected <= names, f"after restart names={names}"
            sysinfo = client.system()
            assert sysinfo["load_errors"] == [], sysinfo["load_errors"]
            for name, probes in restart_probes.items():
                for ip, kind in probes:
                    r = client.lookup(name, ip)
                    if kind == "hole":
                        assert r["kind"] == "hole", (name, ip, r)
                    elif kind == "label":
                        assert r["found"] is True, (name, ip, r)
            # pin must still be revision 2, gone revision 1 (re-published).
            assert client.library("pin")["revision"] == 2
            assert client.library("gone")["revision"] == 1
            report.metrics["restarted_pid"] = h["pid"]
            return f"restarted pid={h['pid']}; {len(names)} libraries restored; lookups consistent"
        report.check("19 restart from same volume restores online libraries", c_restart)

        def c_post_restart_rss() -> str:
            # A medium batch after restart.
            ips = [f"10.5.{i // 256}.{i % 256}" for i in range(20000)]
            stream = client.batch_open("dual", ips)
            reader = BatchReader(stream)
            reader.start()
            res = reader.drain()
            reader.stream.close()
            recs = [r for r in res if r.get("type") == "result"]
            assert len(recs) == 20000 and reader.error is None
            sysinfo = client.system()
            rss = sysinfo["rss_bytes"]
            peak = sysinfo["rss_peak_bytes"]
            report.metrics["rss_after_restart_batch_bytes"] = rss
            report.metrics["rss_peak_overall_bytes"] = peak
            assert rss <= RSS_LIMIT and peak <= RSS_LIMIT
            return f"post-restart 20k batch ok; rss={rss/1024/1024:.1f} MiB peak={peak/1024/1024:.1f} MiB"
        report.check("20 post-restart batch + RSS budget", c_post_restart_rss)

        def c_volume_final() -> str:
            used = dir_size(data_dir)
            report.metrics["volume_used_final_bytes"] = used
            assert used <= VOLUME_LIMIT, f"final volume {used} > 16 MiB"
            return f"final volume={used/1024/1024:.2f} MiB (<=16)"
        report.check("21 final volume usage within 16 MiB", c_volume_final)

        # ---- 13. Optional Docker Compose ---------------------------------
        if args.with_docker:
            def c_docker() -> str:
                docker = shutil.which("docker")
                if not docker:
                    return "docker CLI not installed; skipped (compose files delivered)"
                ver = subprocess.run([docker, "compose", "version"],
                                     capture_output=True, text=True, timeout=30)
                if ver.returncode != 0:
                    return f"docker compose unavailable: {ver.stderr.strip()[:200]}; skipped"
                log = open(out_dir / "docker.log", "wb")
                docker_env = os.environ.copy()
                docker_env["OWNET_PORT"] = "18081"
                up = subprocess.run([docker, "compose", "up", "--build", "-d"],
                                    cwd=str(REPO_ROOT), env=docker_env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=600)
                log.write(up.stdout or b"")
                if up.returncode != 0:
                    raise AssertionError(
                        f"compose up failed: {(up.stdout or b'')[-800:].decode('utf-8','replace')}")
                dc = OwnetClient("http://127.0.0.1:18081", timeout=30)
                h = wait_health(dc, timeout=180)
                dc.compile_publish("docker-smoke", [{"cidr": "10.0.0.0/8", "label": "D"}])
                r = dc.lookup("docker-smoke", "10.1.2.3")
                assert r["label"] == "D"
                down = subprocess.run([docker, "compose", "down", "-v"],
                                      cwd=str(REPO_ROOT), env=docker_env,
                                      capture_output=True, timeout=120)
                log.write(down.stdout + down.stderr)
                return f"compose stack healthy pid={h['pid']} and lookup ok"
            report.check("22 docker compose build/up/query/down", c_docker)
        else:
            report.check("22 docker compose (optional, pass --with-docker)",
                          lambda: "skipped: --with-docker not given; compose files are in repo root")

        final_ok = report.summary()["failed"] == 0

    finally:
        # ---- Teardown server --------------------------------------------
        if server_proc is not None and server_proc.poll() is None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server_proc.kill()
        try:
            server_log.close()  # type: ignore[name-defined]
        except Exception:
            pass

        summary = report.summary()
        payload = {
            "tool": "scripts/selfcheck.py",
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(report.started)),
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "duration_seconds": round(time.time() - report.started, 1),
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "output_dir": str(out_dir),
            "summary": summary,
            "metrics": report.metrics,
            "checks": report.checks,
            "success": final_ok,
        }
        results_payload = payload
        (out_dir / "results.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        md = render_markdown(payload)
        (out_dir / "summary.md").write_text(md, encoding="utf-8")

        VERIFICATION_DIR.mkdir(exist_ok=True)
        (VERIFICATION_DIR / "results.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        (VERIFICATION_DIR / "selfcheck-report.md").write_text(md, encoding="utf-8")
        print("\n" + md, flush=True)
        print(f"\n[selfcheck] report written to {VERIFICATION_DIR / 'selfcheck-report.md'}",
              flush=True)

        if auto_dir and not args.keep:
            shutil.rmtree(out_dir, ignore_errors=True)
            print(f"[selfcheck] removed private temp directory {out_dir}", flush=True)
        else:
            print(f"[selfcheck] working directory retained at {out_dir}", flush=True)

    return 0 if final_ok else 1


def hashlib_sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            try:
                total += (Path(root) / fn).stat().st_size
            except OSError:
                pass
    return total


def render_markdown(p: dict) -> str:
    s = p["summary"]
    lines = [
        "# Ownet self-check report",
        "",
        f"- Result: **{'PASS' if p['success'] else 'FAIL'}** "
        f"({s['passed']}/{s['total']} checks passed, {s['failed']} failed)",
        f"- Duration: {p['duration_seconds']}s",
        f"- Python: {p['python']} on {p['platform']}",
        f"- Output directory: `{p['output_dir']}`",
        "",
        "## Metrics",
        "",
    ]
    for k, v in p["metrics"].items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Checks", "",
              "| # | Check | Result | ms | Detail |",
              "|---|-------|--------|----|--------|"]
    for i, c in enumerate(p["checks"], 1):
        detail = (c.get("detail") or "").replace("|", "\\|").replace("\n", " ")[:220]
        lines.append(f"| {i} | {c['name']} | {'✅' if c['ok'] else '❌'} | "
                     f"{c['duration_ms']} | {detail} |")
    if not p["success"]:
        lines += ["", "## Failures", ""]
        for c in p["checks"]:
            if not c["ok"]:
                lines.append(f"### {c['name']}")
                lines.append("```")
                lines.append(c.get("trace", c.get("detail", ""))[-4000:])
                lines.append("```")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
