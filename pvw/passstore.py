"""Thin wrapper around a `pass` store: metadata without decrypting, plus read/write."""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional


class PassError(RuntimeError):
    pass


@dataclass(frozen=True)
class PassMeta:
    path: str
    sha: str  # sha256 of the encrypted .gpg file (changes on every edit)
    mtime: float  # last commit time (or file mtime when not in git)


def _sha256_file(fp: str) -> str:
    h = hashlib.sha256()
    with open(fp, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class PassStore:
    def __init__(self, root: str):
        self.root = os.path.abspath(os.path.expanduser(root))
        self._history: Optional[Dict[str, tuple]] = None
        if not os.path.isdir(self.root):
            raise PassError(f"password store not found: {self.root}")

    # ------------------------------------------------------------ metadata
    def _env(self) -> Dict[str, str]:
        return {**os.environ, "PASSWORD_STORE_DIR": self.root}

    def _run(self, argv: List[str], stdin: Optional[bytes] = None) -> bytes:
        p = subprocess.run(argv, input=stdin, capture_output=True, env=self._env())
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", "replace").strip()[:300]
            raise PassError(f"{argv[0]} {argv[1]} failed: {err or p.returncode}")
        return p.stdout

    def _git_history(self) -> Dict[str, tuple]:
        """path -> (last change epoch, last status letter) from a single git log."""
        if self._history is not None:
            return self._history
        hist: Dict[str, tuple] = {}
        if os.path.exists(os.path.join(self.root, ".git")):  # dir, or file for worktrees
            argv = ["git", "-C", self.root, "-c", "core.quotePath=false", "log",
                    "--no-renames", "--format=%x00%ct", "--name-status", "--", "*.gpg"]
            try:
                out = subprocess.run(argv, capture_output=True, check=True).stdout
            except (OSError, subprocess.CalledProcessError):
                out = b""
            ts = 0.0
            for line in out.decode("utf-8", "replace").splitlines():
                if line.startswith("\x00"):
                    ts = float(line[1:] or 0)
                elif "\t" in line:
                    status, name = line.split("\t", 1)
                    key = name[:-4] if name.endswith(".gpg") else name
                    hist.setdefault(key, (ts, status[:1]))
        self._history = hist
        return hist

    def scan(self) -> Dict[str, PassMeta]:
        hist = self._git_history()
        out: Dict[str, PassMeta] = {}
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            for fn in filenames:
                if not fn.endswith(".gpg"):
                    continue
                fp = os.path.join(dirpath, fn)
                path = os.path.relpath(fp, self.root)[:-4].replace(os.sep, "/")
                mtime = hist.get(path, (os.path.getmtime(fp), ""))[0]
                out[path] = PassMeta(path, _sha256_file(fp), mtime)
        return out

    def deleted_at(self, path: str) -> Optional[float]:
        ts, status = self._git_history().get(path, (0.0, ""))
        return ts if status == "D" else None

    def sha(self, path: str) -> str:
        return _sha256_file(os.path.join(self.root, path + ".gpg"))

    def exists(self, path: str) -> bool:
        return os.path.isfile(os.path.join(self.root, path + ".gpg"))

    # ------------------------------------------------------------ content
    def show(self, path: str) -> str:
        raw = self._run(["pass", "show", path])
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as ex:  # never round-trip mangled bytes
            raise PassError(f"{path}: not valid UTF-8, sync it by hand") from ex

    def write(self, path: str, text: str) -> str:
        """Insert/overwrite an entry; returns the new file sha."""
        self._run(["pass", "insert", "--multiline", "--force", path], text.encode("utf-8"))
        self._history = None
        return self.sha(path)

    def remove(self, path: str) -> None:
        self._run(["pass", "rm", "--force", path])
        self._history = None

    def move(self, src: str, dst: str) -> str:
        self._run(["pass", "mv", "--force", src, dst])
        self._history = None
        return self.sha(dst)
