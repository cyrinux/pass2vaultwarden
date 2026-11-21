"""Thin wrapper around the `bw` CLI. Item JSON goes through stdin, never argv."""

from __future__ import annotations

import base64
import json
import os
import subprocess
from typing import Dict, List, Optional

import pass2vaultwarden as p2v


class VaultError(RuntimeError):
    pass


_PW_ENV = "PVW_BW_PASSWORD"


class Vault:
    def __init__(self, env: Dict[str, str]):
        self._env = env
        self._folders: Optional[Dict[str, str]] = None

    # ------------------------------------------------------------ session
    @classmethod
    def open(cls, password_cmd: Optional[str] = None, verbose: bool = False) -> "Vault":
        """Reuse BW_SESSION, unlock with `password_cmd`, or prompt interactively."""
        env = os.environ.copy()
        if env.get("BW_SESSION"):
            vault = cls(env)
        elif password_cmd:
            vault = cls({**env, "BW_SESSION": _unlock_with_command(env, password_cmd)})
        else:
            ok, session_env, msg = p2v.ensure_bw_session(verbose)
            if not ok:
                raise VaultError(msg or "cannot unlock the vault")
            vault = cls(session_env)
        vault.sync()
        status = vault.status()
        if status.get("status") != "unlocked":
            raise VaultError(f"vault is {status.get('status')}; run `bw login` first")
        return vault

    def _bw(self, args: List[str], payload: Optional[dict] = None) -> bytes:
        stdin = None
        if payload is not None:
            stdin = base64.b64encode(json.dumps(payload).encode("utf-8"))
        p = subprocess.run(
            ["bw", *args, "--nointeraction"], input=stdin, capture_output=True, env=self._env
        )
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", "replace").strip()[:300] or f"exit {p.returncode}"
            raise VaultError(f"bw {' '.join(args[:2])} failed: {err}")
        return p.stdout

    def _json(self, args: List[str], payload: Optional[dict] = None):
        out = self._bw(args, payload)
        try:
            return json.loads(out.decode("utf-8", "replace"))
        except ValueError as ex:
            raise VaultError(f"bw {' '.join(args[:2])}: invalid JSON") from ex

    def status(self) -> dict:
        return self._json(["status"])

    def server(self) -> str:
        return str(self.status().get("serverUrl") or "")

    def account(self) -> str:
        return str(self.status().get("userId") or "")

    def sync(self) -> None:
        self._bw(["sync"])

    # ------------------------------------------------------------ reads
    def items(self) -> List[dict]:
        return self._json(["list", "items"])

    def trash(self) -> List[dict]:
        return self._json(["list", "items", "--trash"])

    def folders(self) -> Dict[str, str]:
        """folder id -> folder name (nested folders use '/')."""
        if self._folders is None:
            rows = self._json(["list", "folders"])
            self._folders = {r["id"]: r["name"] for r in rows if r.get("id")}
        return dict(self._folders)

    # ------------------------------------------------------------ writes
    def ensure_folder(self, name: str) -> Optional[str]:
        if not name:
            return None
        for fid, fname in self.folders().items():
            if fname == name:
                return fid
        created = self._json(["create", "folder"], {"name": name})
        self._folders = {**self.folders(), created["id"]: name}
        return created["id"]

    def create_item(self, item: dict) -> dict:
        return self._json(["create", "item"], item)

    def edit_item(self, item: dict) -> dict:
        return self._json(["edit", "item", item["id"]], item)

    def trash_item(self, item_id: str) -> None:
        """Soft delete (recoverable from the vault trash for 30 days)."""
        self._bw(["delete", "item", item_id])

    def delete_folder(self, folder_id: str) -> None:
        self._bw(["delete", "folder", folder_id])
        self._folders = {k: v for k, v in self.folders().items() if k != folder_id}


def _unlock_with_command(env: Dict[str, str], password_cmd: str) -> str:
    """Run e.g. `pass show bitwarden/master`, hand the result to bw via an env var."""
    p = subprocess.run(password_cmd, shell=True, capture_output=True, env=env)
    if p.returncode != 0 or not p.stdout.strip():
        raise VaultError("--bw-password-cmd failed or returned nothing")
    password = p.stdout.decode("utf-8", "replace").splitlines()[0]
    unlock_env = {**env, _PW_ENV: password}
    u = subprocess.run(
        ["bw", "unlock", "--passwordenv", _PW_ENV, "--raw", "--nointeraction"],
        capture_output=True,
        env=unlock_env,
    )
    session = u.stdout.decode("utf-8", "replace").strip()
    if u.returncode != 0 or not session:
        raise VaultError("bw unlock failed (wrong password, or run `bw login` first)")
    return session
