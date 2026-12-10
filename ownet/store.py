"""On-disk library registry and immutable in-memory snapshots.

Layout inside the data volume::

    <data_dir>/
      libraries/
        <name>/
          <revision>.pkg        # current package file (only current revision)
          current.json          # atomic pointer: name/revision/file/sha256/...

Publishing validates the package *before* any filesystem mutation, so a 422
never touches PID state or existing libraries.  Replacing a name writes the
new package and pointer atomically and unlinks the old file; in-flight batch
streams keep holding their :class:`Snapshot` (which owns the validated body
bytes), so version swaps and deletes do not perturb an open stream.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path

from . import format as fmt

NAME_RE = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

VOLUME_LIMIT_BYTES = 16 * 1024 * 1024
RSS_LIMIT_BYTES = 80 * 1024 * 1024


class LibraryNotFound(KeyError):
    pass


@dataclass
class Snapshot:
    name: str
    revision: int
    sha256: str
    pkg: fmt.Package
    file_path: Path
    package_bytes: int
    published_at: float

    def public_info(self) -> dict:
        h = self.pkg.header
        return {
            "name": self.name,
            "revision": self.revision,
            "sha256": self.sha256,
            "format_version": 1,
            "package_bytes": self.package_bytes,
            "entries": h.entry_count,
            "label_entries": h.label_count,
            "holes": h.hole_count,
            "nodes": h.node_count,
            "strings": h.string_count,
            "compressed": h.compressed,
            "published_at": int(self.published_at),
            "file": str(self.file_path),
        }


def validate_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise fmt.PackageError(
            "bad_parameter",
            "library name must be 1-64 chars: letters, digits, '.', '_', '-' "
            "and start with a letter or digit",
        )
    return name


def rss_bytes() -> int:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def rss_peak_bytes() -> int:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def directory_size(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            fp = Path(root) / fn
            try:
                total += fp.stat().st_size
            except OSError:
                pass
    return total


class Registry:
    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.libs_dir = self.data_dir / "libraries"
        self.libs_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._active: dict[str, Snapshot] = {}
        self.started_at = time.time()
        self.load_errors: list[str] = []

    # -- persistence -------------------------------------------------------
    def load_from_disk(self) -> int:
        """Load every library whose current.json pointer exists."""
        count = 0
        if not self.libs_dir.exists():
            return 0
        for lib_dir in sorted(self.libs_dir.iterdir()):
            pointer = lib_dir / "current.json"
            if not lib_dir.is_dir() or not pointer.exists():
                continue
            try:
                meta = json.loads(pointer.read_text(encoding="utf-8"))
                name = validate_name(meta["name"])
                revision = int(meta["revision"])
                rel_file = meta["file"]
                pkg_path = lib_dir / rel_file
                data = pkg_path.read_bytes()
                pkg = fmt.load_package(data)
                sha = hashlib.sha256(data).hexdigest()
                if sha != meta.get("sha256"):
                    raise fmt.PackageError("checksum_mismatch", "pointer sha256 mismatch")
                snap = Snapshot(
                    name=name,
                    revision=revision,
                    sha256=sha,
                    pkg=pkg,
                    file_path=pkg_path,
                    package_bytes=len(data),
                    published_at=float(meta.get("published_at", time.time())),
                )
                with self._lock:
                    self._active[name] = snap
                count += 1
            except Exception as exc:  # noqa: BLE001 - one bad lib must not kill boot
                self.load_errors.append(f"{lib_dir.name}: {exc}")
        return count

    # -- queries -----------------------------------------------------------
    def get(self, name: str) -> Snapshot:
        with self._lock:
            snap = self._active.get(name)
        if snap is None:
            raise LibraryNotFound(name)
        return snap

    def peek(self, name: str) -> Snapshot | None:
        with self._lock:
            return self._active.get(name)

    def list(self) -> list[Snapshot]:
        with self._lock:
            return [self._active[n] for n in sorted(self._active)]

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._active)

    def volume_used(self) -> int:
        return directory_size(self.data_dir)

    def system_info(self, pid: int) -> dict:
        return {
            "service": "ownet-ipdb",
            "version": "1.0.0",
            "pid": pid,
            "uptime_seconds": int(time.time() - self.started_at),
            "rss_bytes": rss_bytes(),
            "rss_peak_bytes": rss_peak_bytes(),
            "rss_limit_bytes": RSS_LIMIT_BYTES,
            "data_dir": str(self.data_dir),
            "volume_used_bytes": self.volume_used(),
            "volume_limit_bytes": VOLUME_LIMIT_BYTES,
            "libraries": len(self._active),
            "load_errors": self.load_errors,
        }

    # -- mutations ---------------------------------------------------------
    def publish(self, name: str, data: bytes) -> Snapshot:
        name = validate_name(name)
        if len(data) > fmt.MAX_PACKAGE_UPLOAD:
            raise fmt.PackageError(
                fmt.REASON_PACKAGE_TOO_LARGE,
                f"package upload is {len(data)} bytes, limit "
                f"{fmt.MAX_PACKAGE_UPLOAD}",
            )
        # Fully validate BEFORE touching the filesystem or the active map.
        pkg = fmt.load_package(data)
        sha = hashlib.sha256(data).hexdigest()

        with self._lock:
            old = self._active.get(name)
            revision = (old.revision + 1) if old else 1
            lib_dir = self.libs_dir / name
            lib_dir.mkdir(parents=True, exist_ok=True)

            pkg_name = f"{revision}.pkg"
            pkg_path = lib_dir / pkg_name
            tmp_pkg = lib_dir / f".{pkg_name}.tmp-{os.getpid()}-{threading.get_ident()}"
            try:
                with open(tmp_pkg, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_pkg, pkg_path)

                pointer = {
                    "name": name,
                    "revision": revision,
                    "file": pkg_name,
                    "sha256": sha,
                    "published_at": time.time(),
                    "format_version": fmt.FORMAT_VERSION,
                }
                tmp_ptr = lib_dir / f".current.json.tmp-{os.getpid()}-{threading.get_ident()}"
                with open(tmp_ptr, "w", encoding="utf-8") as fh:
                    json.dump(pointer, fh, ensure_ascii=False)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_ptr, lib_dir / "current.json")
                _fsync_dir(lib_dir)
                _fsync_dir(self.libs_dir)

                snap = Snapshot(
                    name=name,
                    revision=revision,
                    sha256=sha,
                    pkg=pkg,
                    file_path=pkg_path,
                    package_bytes=len(data),
                    published_at=pointer["published_at"],
                )
                self._active[name] = snap

                # Remove the previous revision's file now that the pointer
                # moved.  In-flight streams already own their parsed body in
                # memory and never reopen the path.
                if old is not None and old.file_path != pkg_path:
                    try:
                        old.file_path.unlink()
                    except FileNotFoundError:
                        pass
                return snap
            except BaseException:
                # Best-effort cleanup of staging files; active state untouched
                # because the swap above is the last step.
                for tmp in (tmp_pkg,):
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
                raise

    def delete(self, name: str) -> bool:
        name = validate_name(name)
        with self._lock:
            snap = self._active.pop(name, None)
            if snap is None:
                return False
            lib_dir = self.libs_dir / name
            try:
                pointer = lib_dir / "current.json"
                if pointer.exists():
                    pointer.unlink()
                if snap.file_path.exists():
                    snap.file_path.unlink()
                # Remove any leftover staging/revision files and the dir.
                if lib_dir.exists():
                    for child in lib_dir.iterdir():
                        try:
                            if child.is_file():
                                child.unlink()
                        except OSError:
                            pass
                    try:
                        lib_dir.rmdir()
                    except OSError:
                        pass
                _fsync_dir(self.libs_dir)
            except OSError:
                # State map already dropped; disk cleanup is best effort.
                pass
            return True


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
