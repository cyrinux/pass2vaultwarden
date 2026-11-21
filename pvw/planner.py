"""Compute what to do to bring pass and the vault in sync (no side effects).

Decryption is injected (`read_pass`) and only called for pairs where at least
one side changed since the last recorded sync (or always with `full=True`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from .passfmt import Entry, diff, parse_pass_text
from .passstore import PassMeta
from .state import Link
from .vaultfmt import (
    entry_from_item,
    is_legacy_attachment,
    is_supported,
    kind_of,
    link_of,
    parse_date,
)

SYNCED, RECORD, FORGET = "synced", "record", "forget"
PUSH, PULL, CONFLICT = "push", "pull", "conflict"
CREATE_VAULT, CREATE_PASS, RENAME_VAULT = "create-vault", "create-pass", "rename-vault"
TRASH_VAULT, DELETE_PASS = "trash-vault", "delete-pass"
MANUAL, SKIP, ERROR = "manual", "skip", "error"
DESTRUCTIVE = {TRASH_VAULT, DELETE_PASS}
PREFERENCES = ("newest", "pass", "vault", "ask")


@dataclass(frozen=True)
class Action:
    kind: str
    path: str
    item_id: str = ""
    changed: Tuple[str, ...] = ()
    reason: str = ""
    old_path: str = ""
    link_needed: bool = False
    pass_sha: str = ""  # sha of the pass file the plan was computed from
    keep_vault_rev: str = ""  # rename: vault changed too, keep comparing next run
    item: Optional[dict] = field(default=None, repr=False, compare=False)
    from_pass: Optional[Entry] = field(default=None, repr=False, compare=False)
    from_vault: Optional[Entry] = field(default=None, repr=False, compare=False)
    pass_text: Optional[str] = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class Snapshot:
    pass_index: Dict[str, PassMeta]
    items: List[dict]
    trash: List[dict]
    folders: Dict[str, str]
    links: Dict[str, Link]


@dataclass(frozen=True)
class Options:
    prefer: str = "ask"
    full: bool = False
    metadata_only: bool = False  # never decrypt; report "changed?" instead


ReadPass = Callable[[str], str]
DeletedAt = Callable[[str], Optional[float]]


def item_location(item: dict, folders: Dict[str, str]) -> str:
    folder = folders.get(item.get("folderId") or "", "")
    name = (item.get("name") or "").strip()
    return f"{folder}/{name}" if folder else name


def resolve(pass_changed: bool, vault_changed: bool, pass_t: float, vault_t: float, prefer: str) -> str:
    if pass_changed and not vault_changed:
        return PUSH
    if vault_changed and not pass_changed:
        return PULL
    if prefer == "pass":
        return PUSH
    if prefer == "vault":
        return PULL
    if prefer == "ask":
        return CONFLICT
    return PUSH if pass_t > vault_t else PULL


# --------------------------------------------------------------- pairing


@dataclass
class _Pairing:
    pairs: Dict[str, Optional[dict]]
    link_needed: Set[str]
    extra: List[Action]
    handled_ids: Set[str] = field(default_factory=set)


def _pair(snap: Snapshot, live: Dict[str, dict]) -> _Pairing:
    by_link: Dict[str, List[dict]] = {}
    for item in live.values():
        if link_of(item):
            by_link.setdefault(link_of(item), []).append(item)
    pairs: Dict[str, Optional[dict]] = {}
    extra: List[Action] = []
    for path, items in by_link.items():
        known = snap.links.get(path)
        ranked = sorted(items, key=lambda i: i.get("revisionDate") or "", reverse=True)
        # the item synced last time wins over a newer duplicate (restored copy, re-import)
        primary = next((i for i in ranked if known and i["id"] == known.item_id), ranked[0])
        pairs[path] = primary
        extra.extend(
            Action(MANUAL, path, i["id"], reason="duplicate vault item for this pass entry")
            for i in ranked if i is not primary
        )
    for path, link in snap.links.items():
        if path in pairs:
            continue
        item = live.get(link.item_id)
        pairs[path] = item if item is not None and not link_of(item) else None
    return _Pairing(pairs, set(), extra)


def _detect_renames(snap: Snapshot, pairing: _Pairing) -> List[Action]:
    gone = {
        link.pass_sha: path
        for path, link in snap.links.items()
        if path not in snap.pass_index and pairing.pairs.get(path) is not None
    }
    actions: List[Action] = []
    for path, meta in snap.pass_index.items():
        old = gone.pop(meta.sha, None) if path not in pairing.pairs else None
        if old is None:
            continue
        item = pairing.pairs.pop(old)
        prev = snap.links[old]
        vault_moved_on = (item.get("revisionDate") or "") != prev.vault_rev
        actions.append(Action(
            RENAME_VAULT, path, item["id"], old_path=old, item=item, pass_sha=meta.sha,
            keep_vault_rev=prev.vault_rev if vault_moved_on else "",
            reason=f"renamed in pass from {old}" + (" (vault changed too)" if vault_moved_on else "")))
        pairing.handled_ids.add(item["id"])
        pairing.pairs[path] = None  # handled: keep out of pass-only list
    return actions


def _match_by_name(snap: Snapshot, live: Dict[str, dict], pairing: _Pairing) -> None:
    paired_ids = {i["id"] for i in pairing.pairs.values() if i} | pairing.handled_ids
    for item in live.values():
        if link_of(item) or item["id"] in paired_ids:
            continue
        loc = item_location(item, snap.folders)
        if loc in snap.pass_index and loc not in pairing.pairs:
            pairing.pairs[loc] = item
            pairing.link_needed.add(loc)
            paired_ids.add(item["id"])


# --------------------------------------------------------------- evaluation


def _evaluate_both(path: str, item: dict, meta: PassMeta, link: Optional[Link],
                   linked: bool, opts: Options, read_pass: ReadPass) -> Action:
    rev = item.get("revisionDate") or ""
    base = dict(path=path, item_id=item["id"], item=item, link_needed=not linked,
                pass_sha=meta.sha)
    if is_legacy_attachment(item):
        if link and link.pass_sha != meta.sha:
            return Action(MANUAL, reason="pass changed; vault item is a migrated attachment", **base)
        return Action(SYNCED if link else RECORD, reason="attachment (not compared)", **base)
    pass_changed = link is None or link.pass_sha != meta.sha or link.item_id != item["id"]
    vault_changed = link is None or link.vault_rev != rev
    if not (pass_changed or vault_changed or opts.full or not linked):
        return Action(SYNCED, **base)
    if opts.metadata_only:
        kind = resolve(pass_changed, vault_changed, meta.mtime, parse_date(rev), opts.prefer)
        why = "never compared" if link is None else "changed since last sync"
        return Action(kind, changed=("?",), reason=why, **base)
    try:
        text = read_pass(path)
    except Exception as ex:  # decryption problems must not abort the whole run
        return Action(ERROR, reason=str(ex)[:200], **base)
    from_pass = parse_pass_text(path, text, kind=kind_of(item))
    from_vault = entry_from_item(item, path)
    changed = diff(from_pass, from_vault)
    if not changed:
        return Action(RECORD, reason="identical", **base)
    if link is not None and link.item_id != item["id"]:
        kind, reason = CONFLICT, "linked to another vault item than last sync"
    else:
        kind = resolve(pass_changed, vault_changed, meta.mtime, parse_date(rev), opts.prefer)
        reason = "both sides changed" if pass_changed and vault_changed else ""
    return Action(kind, changed=changed, reason=reason, from_pass=from_pass,
                  from_vault=from_vault, pass_text=text, **base)


def _evaluate_missing_item(path: str, meta: PassMeta, link: Link,
                           trash: Dict[str, dict]) -> Action:
    where = "trashed" if link.item_id in trash else "deleted"
    if link.pass_sha == meta.sha:
        return Action(DELETE_PASS, path, link.item_id, reason=f"{where} in vault",
                      pass_sha=meta.sha)
    return Action(CREATE_VAULT, path, reason=f"vault item {where} but pass changed since")


def _evaluate_missing_pass(path: str, item: dict, link: Optional[Link],
                           deleted_at: DeletedAt) -> Action:
    rev = item.get("revisionDate") or ""
    base = dict(path=path, item_id=item["id"], item=item)
    if link is not None:
        if link.vault_rev == rev:
            return Action(TRASH_VAULT, reason="deleted in pass", **base)
        return Action(CREATE_PASS, reason="deleted in pass but vault changed since",
                      from_vault=entry_from_item(item, path), **base)
    deleted = deleted_at(path)
    if deleted and deleted > parse_date(rev):
        return Action(TRASH_VAULT, reason="deleted in pass (git history)", **base)
    return Action(CREATE_PASS, reason="missing in pass", from_vault=entry_from_item(item, path), **base)


# --------------------------------------------------------------- leftovers

_UNSAFE = re.compile(r"[\x00-\x1f]")


def _target_path(item: dict, folders: Dict[str, str], taken: Set[str]) -> str:
    folder = folders.get(item.get("folderId") or "", "")
    name = _UNSAFE.sub("", (item.get("name") or "unnamed").replace("/", "_")).strip(" .")
    base = f"{folder.strip('/')}/{name or 'unnamed'}" if folder else (name or "unnamed")
    candidate, n = base, 2
    while candidate in taken:
        candidate, n = f"{base} ({n})", n + 1
    taken.add(candidate)
    return candidate


def _leftovers(snap: Snapshot, live: Dict[str, dict], pairing: _Pairing) -> List[Action]:
    actions: List[Action] = []
    trash_by_link = {link_of(i): i for i in snap.trash if link_of(i)}
    for path, meta in sorted(snap.pass_index.items()):
        if path in pairing.pairs:
            continue
        trashed = trash_by_link.get(path)
        if trashed and parse_date(trashed.get("deletedDate")) > meta.mtime:
            actions.append(Action(DELETE_PASS, path, trashed["id"], reason="trashed in vault",
                                  pass_sha=meta.sha))
        else:
            actions.append(Action(CREATE_VAULT, path, reason="new in pass"))
    paired_ids = {i["id"] for i in pairing.pairs.values() if i} | pairing.handled_ids
    taken = set(snap.pass_index) | set(pairing.pairs)
    for item in sorted(live.values(), key=lambda i: item_location(i, snap.folders)):
        if item["id"] in paired_ids or link_of(item) or item.get("organizationId"):
            continue
        if is_legacy_attachment(item):
            actions.append(Action(MANUAL, item_location(item, snap.folders), item["id"],
                                  reason="attachment note without pass link"))
            continue
        path = _target_path(item, snap.folders, taken)
        actions.append(Action(CREATE_PASS, path, item["id"], item=item, link_needed=True,
                              reason="new in vault", from_vault=entry_from_item(item)))
    return actions


def plan(snap: Snapshot, opts: Options, read_pass: ReadPass, deleted_at: DeletedAt,
         progress: Optional[Callable[[int, int], None]] = None) -> List[Action]:
    # organization (shared) items are never touched: others own them
    live = {i["id"]: i for i in snap.items
            if is_supported(i) and not i.get("deletedDate") and not i.get("organizationId")}
    skipped = [
        Action(SKIP, item_location(i, snap.folders), i["id"], reason="unsupported item type")
        for i in snap.items if not is_supported(i)
    ]
    pairing = _pair(snap, live)
    actions = _detect_renames(snap, pairing)
    _match_by_name(snap, live, pairing)
    trash = {i["id"]: i for i in snap.trash}
    todo = [(p, i) for p, i in sorted(pairing.pairs.items())
            if not any(a.path == p for a in actions)]
    for n, (path, item) in enumerate(todo, 1):
        if progress:
            progress(n, len(todo))
        meta, link = snap.pass_index.get(path), snap.links.get(path)
        if meta and item:
            linked = path not in pairing.link_needed
            actions.append(_evaluate_both(path, item, meta, link, linked, opts, read_pass))
        elif meta and link:
            actions.append(_evaluate_missing_item(path, meta, link, trash))
        elif item:
            actions.append(_evaluate_missing_pass(path, item, link, deleted_at))
        else:
            actions.append(Action(FORGET, path, reason="gone on both sides"))
    return pairing.extra + actions + _leftovers(snap, live, pairing) + skipped
