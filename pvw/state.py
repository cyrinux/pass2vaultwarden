"""Sync state: which pass path is linked to which vault item, as of the last sync.

Contains NO secrets: only paths, item ids, the sha256 of the *encrypted* .gpg
file and the vault revision date. It lets later runs skip decrypting entries
that did not change on either side, and tells deletions from creations.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import asdict, dataclass
from typing import Dict


@dataclass(frozen=True)
class Link:
    path: str
    item_id: str
    pass_sha: str
    vault_rev: str


def default_state_path(store_root: str, server: str) -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    key = hashlib.sha256(f"{os.path.abspath(store_root)}|{server}".encode()).hexdigest()[:16]
    return os.path.join(base, "pvw", f"state-{key}.json")


def load(path: str) -> Dict[str, Link]:
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as ex:
        raise RuntimeError(f"cannot read state file {path}: {ex}") from ex
    links = raw.get("links", []) if isinstance(raw, dict) else []
    return {
        d["path"]: Link(d["path"], d["item_id"], d["pass_sha"], d["vault_rev"])
        for d in links
        if isinstance(d, dict) and {"path", "item_id", "pass_sha", "vault_rev"} <= d.keys()
    }


def save(path: str, links: Dict[str, Link]) -> None:
    """Atomic write, mode 0600."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    payload = {"version": 1, "links": [asdict(v) for _, v in sorted(links.items())]}
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".state-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
