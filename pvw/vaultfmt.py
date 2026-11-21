"""Convert Bitwarden/Vaultwarden item JSON <-> `Entry` (pure, no I/O).

Never mutates the item passed in: every writer returns a new dict.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .passfmt import LINK_FIELD, URI_ALT_RE, Entry, infer_uris

TYPE_LOGIN, TYPE_NOTE = 1, 2
FIELD_TEXT, FIELD_HIDDEN, FIELD_BOOL, FIELD_LINKED = 0, 1, 2, 3
LEGACY_NOTE_MARKER = "⚠️ Entrée traitée comme pièce jointe"
SECRETISH_RE = re.compile(r"(pass|secret|token|key|pin|puk|code|seed|hmac)", re.I)
HISTORY_MAX = 5


def link_of(item: dict) -> str:
    for f in item.get("fields") or []:
        if isinstance(f, dict) and f.get("name") == LINK_FIELD:
            return str(f.get("value") or "")
    return ""


def is_supported(item: dict) -> bool:
    return item.get("type") in (TYPE_LOGIN, TYPE_NOTE)


def is_legacy_attachment(item: dict) -> bool:
    """Secure notes created by the migration wrapper (content not comparable)."""
    if item.get("type") != TYPE_NOTE:
        return False
    notes = item.get("notes") or ""
    return bool(item.get("attachments")) or notes.startswith(LEGACY_NOTE_MARKER)


def kind_of(item: dict) -> str:
    return "note" if item.get("type") == TYPE_NOTE else "login"


def _value(f: dict) -> str:
    v = f.get("value")
    return "" if v is None else str(v)


def entry_from_item(item: dict, path: str = "") -> Entry:
    """Normalized view of a vault item. URI inference mirrors the pass side."""
    if item.get("type") == TYPE_NOTE:
        return Entry(kind="note", notes=item.get("notes") or "")
    login = item.get("login") or {}
    uris: List[str] = [u.get("uri") for u in login.get("uris") or [] if u.get("uri")]
    fields: List[Tuple[str, str]] = []
    for f in item.get("fields") or []:
        name = f.get("name") or ""
        if name == LINK_FIELD or f.get("type") == FIELD_LINKED:
            continue
        if URI_ALT_RE.match(name):
            uris.append(_value(f))
        elif _value(f).strip():
            fields.append((name, _value(f)))
    if not uris and path:
        uris = list(infer_uris(path))
    return Entry(
        kind="login",
        password=login.get("password") or "",
        username=login.get("username") or "",
        uris=tuple(uris),
        totp=login.get("totp") or "",
        notes=item.get("notes") or "",
        fields=tuple(fields),
    )


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _field(name: str, value: str, ftype: int) -> dict:
    return {"name": name, "value": value, "type": ftype, "linkedId": None}


def _fields_for(item: dict, e: Entry, link: Optional[str]) -> List[dict]:
    old = [f for f in item.get("fields") or [] if isinstance(f, dict)]
    types: Dict[str, int] = {f.get("name"): f.get("type", FIELD_TEXT) for f in old}
    current_link = link if link is not None else link_of(item)
    head = [_field(LINK_FIELD, current_link, FIELD_TEXT)] if current_link else []
    if e.kind == "note":  # pass only holds the note body: keep every other field
        return head + [copy.deepcopy(f) for f in old if f.get("name") != LINK_FIELD]
    # linked fields and empty-valued fields cannot live in pass: keep them as-is
    kept = [copy.deepcopy(f) for f in old
            if f.get("name") != LINK_FIELD
            and (f.get("type") == FIELD_LINKED or not _value(f).strip())]
    body = [
        _field(k, v, types.get(k, FIELD_HIDDEN if SECRETISH_RE.search(k) else FIELD_TEXT))
        for k, v in e.fields
    ]
    return head + kept + body


def _history(login: dict, item: dict, new_password: str) -> List[dict]:
    history = list(item.get("passwordHistory") or [])
    old = login.get("password")
    if old and old != new_password:
        history = [{"lastUsedDate": _now(), "password": old}] + history
    return history[:HISTORY_MAX]


def item_with_entry(item: dict, e: Entry, link: Optional[str] = None) -> dict:
    """New item dict carrying `e`'s content (keeps id, folder, history, match rules)."""
    new = copy.deepcopy(item)
    new["fields"] = _fields_for(item, e, link)
    if e.kind == "note":
        new["notes"] = e.notes
        return new
    login = copy.deepcopy(item.get("login") or {})
    matches = {u.get("uri"): u.get("match") for u in login.get("uris") or []}
    new["passwordHistory"] = _history(login, item, e.password)
    if login.get("password") != (e.password or None):
        login["passwordRevisionDate"] = _now()
    login.update(
        password=e.password or None,
        username=e.username or None,
        totp=e.totp or None,
        uris=[{"match": matches.get(u), "uri": u} for u in e.uris],
    )
    new["login"] = login
    new["notes"] = e.notes or None
    return new


def item_with_link(item: dict, path: str) -> dict:
    """Same item, with its `pass_entry` link field set to `path`."""
    rest = [f for f in item.get("fields") or [] if f.get("name") != LINK_FIELD]
    return {**copy.deepcopy(item), "fields": [_field(LINK_FIELD, path, FIELD_TEXT)] + rest}


def new_item(e: Entry, path: str, folder_id: Optional[str]) -> dict:
    """Template for `bw create item` from a pass entry."""
    name = path.rsplit("/", 1)[-1]
    base = {
        "organizationId": None,
        "collectionIds": None,
        "folderId": folder_id,
        "name": name,
        "favorite": False,
        "reprompt": 0,
        "fields": [],
    }
    if e.kind == "note":
        skeleton = {**base, "type": TYPE_NOTE, "secureNote": {"type": 0}, "notes": ""}
    else:
        skeleton = {**base, "type": TYPE_LOGIN, "login": {"uris": []}, "notes": None}
    return item_with_entry(skeleton, e, link=path)


def parse_date(value: Optional[str]) -> float:
    """Bitwarden ISO date -> epoch seconds (0 when missing)."""
    if not value:
        return 0.0
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0
