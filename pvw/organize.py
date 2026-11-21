"""Suggest and apply a tidy folder layout for the vault: <Scope>/<Category>.

The plan is a JSON file the user can review/edit before applying. It holds
item ids, names and folders only — no secrets.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
from dataclasses import asdict, dataclass, replace
from typing import Callable, Dict, List, Optional

from .categories import OTHER, Config, categorize, scope_of
from .llm import Hint, Ollama
from .categories import host_of
from .vaultfmt import is_supported, link_of

PLAN_VERSION = 1


@dataclass(frozen=True)
class Move:
    item_id: str
    pass_entry: str
    name: str
    folder: str
    new_folder: str
    new_name: str
    category: str
    source: str  # rule | llm | default | keep

    @property
    def changes(self) -> bool:
        return (self.folder, self.name) != (self.new_folder, self.new_name)


def clean_name(name: str) -> str:
    out = re.sub(r"\s+", " ", name).strip()
    if re.fullmatch(r"www\.[a-z0-9.-]+\.[a-z]{2,}", out, re.I):
        out = out[4:]
    return out or name


def _uris(item: dict) -> List[str]:
    return [u.get("uri") for u in (item.get("login") or {}).get("uris") or [] if u.get("uri")]


def suggest(items: List[dict], folders: Dict[str, str], cfg: Config,
            llm: Optional[Ollama] = None, progress=None,
            rename: bool = True) -> List[Move]:
    moves: List[Move] = []
    for item in items:
        if not is_supported(item) or item.get("organizationId"):
            continue
        folder = folders.get(item.get("folderId") or "", "")
        name = item.get("name") or ""
        path = link_of(item) or (f"{folder}/{name}" if folder else name)
        cat = categorize(path, name, _uris(item), cfg)
        new_name = clean_name(name) if rename else name
        moves.append(Move(item["id"], link_of(item), name, folder, "", new_name,
                          cat or OTHER, "rule" if cat else "default"))
    if llm is not None:
        moves = _ask_llm(moves, items, folders, cfg, llm, progress)
    return [replace(m, new_folder=f"{scope_of(m.pass_entry, m.folder, cfg)}/{m.category}")
            for m in moves]


def _ask_llm(moves: List[Move], items: List[dict], folders: Dict[str, str],
             cfg: Config, llm: Ollama, progress) -> List[Move]:
    by_id = {i["id"]: i for i in items}
    todo = [(n, m) for n, m in enumerate(moves) if m.source == "default"]
    hints = []
    for n, m in todo:
        uris = _uris(by_id[m.item_id])
        host = host_of(uris[0]) if uris else ""
        folder = posixpath.dirname(m.pass_entry) if m.pass_entry else m.folder
        hints.append(Hint(n, m.name, host, folder))
    answers = llm.classify(hints, cfg.categories, progress) if hints else {}
    return [replace(m, category=answers[n], source="llm") if n in answers and answers[n] != OTHER
            else m for n, m in enumerate(moves)]


# ------------------------------------------------------------------ plan file


def write_plan(path: str, moves: List[Move]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)  # also when overwriting an existing plan
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"version": PLAN_VERSION, "moves": [asdict(m) for m in moves]},
                  f, indent=1, ensure_ascii=False)


def read_plan(path: str) -> List[Move]:
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict) or raw.get("version") != PLAN_VERSION:
        raise ValueError("not a pvw organize plan (wrong version)")
    keys = set(Move.__dataclass_fields__)
    moves = []
    for n, d in enumerate(raw.get("moves") or []):
        if not isinstance(d, dict) or set(d) != keys or not all(isinstance(v, str) for v in d.values()):
            raise ValueError(f"plan entry #{n} is malformed")
        if "\n" in d["new_folder"] + d["new_name"] or not d["new_name"].strip():
            raise ValueError(f"plan entry #{n}: invalid new folder/name")
        moves.append(Move(**d))
    return moves


# ------------------------------------------------------------------ apply


@dataclass(frozen=True)
class Applied:
    move: Move
    ok: bool
    message: str
    new_path: str = ""
    revision: str = ""


def apply_move(move: Move, items: Dict[str, dict], vault, store=None) -> Applied:
    """Move one item (and, with `store`, its pass entry) to the planned place."""
    item = items.get(move.item_id)
    if item is None:
        return Applied(move, False, "item no longer exists")
    folder_id = vault.ensure_folder(move.new_folder)
    updated = {**item, "name": move.new_name, "folderId": folder_id}
    new_path = ""
    current = link_of(item)  # trust the live link, not the (editable) plan file
    if store is not None and current and store.exists(current):
        new_path = f"{move.new_folder}/{move.new_name.replace('/', '_')}"
        if new_path != current:
            if store.exists(new_path):
                return Applied(move, False, f"pass entry {new_path} already exists")
            store.move(current, new_path)
            fields = [f for f in item.get("fields") or [] if f.get("name") != "pass_entry"]
            updated = {**updated, "fields": [{"name": "pass_entry", "value": new_path,
                                              "type": 0, "linkedId": None}] + fields}
    edited = vault.edit_item(updated)
    return Applied(move, True, "moved", new_path, edited.get("revisionDate") or "")


def apply_plan(moves: List[Move], items: Dict[str, dict], vault, store=None,
               on_done: Optional[Callable[[Applied], None]] = None) -> List[Applied]:
    results = []
    for move in moves:
        if not move.changes:
            continue
        try:
            res = apply_move(move, items, vault, store)
        except Exception as ex:
            res = Applied(move, False, str(ex)[:300])
        results.append(res)
        if on_done:
            on_done(res)
    return results


def empty_folders(items: List[dict], folders: Dict[str, str]) -> Dict[str, str]:
    used = {i.get("folderId") for i in items}
    # keep parents of used nested folders (Bitwarden shows "A/B" under "A")
    used_names = {folders[f] for f in used if f in folders}
    parents = {n.rsplit("/", k)[0] for n in used_names for k in range(1, n.count("/") + 1)}
    return {fid: n for fid, n in folders.items()
            if fid not in used and n not in parents}
