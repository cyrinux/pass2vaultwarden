"""Parse / render pass entries to a normalized `Entry` (pure, no I/O).

Parsing follows the same conventions as `pass2vaultwarden.py` (first line is
the password, `login:`/`url:`/`otp:` keys, multi-line `key:` blocks go to the
notes) so that items created by the migration compare equal. Two additions:

* a leading empty line followed by metadata means "empty password";
* a trailing ``notes: |`` block holds notes verbatim (used when notes contain
  lines that would otherwise be parsed as fields).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import List, Optional, Tuple

from pass2vaultwarden import (
    EMAIL_KEYS,
    KV_RE,
    OTP_KEYS,
    OTPAUTH_RE,
    URL_KEYS,
    URL_LINE_RE,
    USERNAME_KEYS,
    infer_uri_from_entry,
    is_begin_end_block,
)

LINK_FIELD = "pass_entry"
ATTACHMENT_SIZE = 1024
NOTES_BLOCK_RE = re.compile(r"^notes:\s*\|\s*$", re.IGNORECASE)
URI_ALT_RE = re.compile(r"^uri_alt_\d+$")

Fields = Tuple[Tuple[str, str], ...]


@dataclass(frozen=True)
class Entry:
    """Normalized credential. `repr` never shows secret values."""

    kind: str  # "login" | "note"
    password: str = ""
    username: str = ""
    uris: Tuple[str, ...] = ()
    totp: str = ""
    notes: str = ""
    fields: Fields = ()

    def __repr__(self) -> str:  # never leak secrets in logs/tracebacks
        return f"Entry(kind={self.kind!r}, <redacted>)"


COMPARED = ("password", "username", "uris", "totp", "notes", "fields")


def classify(text: str, size_limit: int = ATTACHMENT_SIZE) -> str:
    """Same rule as the migration: PEM blocks, empty or big entries are notes."""
    if is_begin_end_block(text) or not text.strip():
        return "note"
    if len(text.encode("utf-8")) > size_limit:
        return "note"
    return "login"


def _looks_like_metadata(line: str) -> bool:
    if OTPAUTH_RE.search(line) or URL_LINE_RE.match(line) or NOTES_BLOCK_RE.match(line):
        return True
    return bool(KV_RE.match(line))


def _split_notes_block(lines: List[str]) -> Tuple[List[str], Optional[str]]:
    for i, line in enumerate(lines):
        if NOTES_BLOCK_RE.match(line):
            body = [ln[2:] if ln.startswith("  ") else ln.lstrip() for ln in lines[i + 1 :]]
            return lines[:i], "\n".join(body).strip("\n")
    return lines, None


def _password_index(lines: List[str]) -> Optional[int]:
    """Index of the password line, -1 for an explicit empty password, None if no content."""
    nonempty = [i for i, ln in enumerate(lines) if ln.strip()]
    if not nonempty:
        return None
    first = nonempty[0]
    if first > 0 and lines[0] == "" and _looks_like_metadata(lines[first]):
        return -1
    return first


def _read_kv_block(rest: List[str], i: int) -> Tuple[str, int]:
    cont: List[str] = []
    while i < len(rest) and rest[i][:1] in (" ", "\t"):
        cont.append(rest[i].lstrip(" \t"))
        i += 1
    return "\n".join(cont), i


def _parse_metadata(rest: List[str]) -> dict:
    out: dict = {"username": "", "email": "", "uris": [], "totp": "", "fields": [], "notes": []}
    i = 0
    while i < len(rest):
        line = rest[i]
        i += 1
        m = OTPAUTH_RE.search(line)
        if m and not out["totp"]:
            out["totp"] = m.group(1).strip()
            continue
        murl = URL_LINE_RE.match(line)
        if murl:
            out["uris"].append(murl.group(1).strip())
            continue
        mkv = KV_RE.match(line)
        if not mkv:
            out["notes"].append(line)
            continue
        k_raw, value = mkv.group(1).strip(), mkv.group(2).rstrip("\n")
        if value.strip() == "" and i < len(rest) and rest[i][:1] in (" ", "\t"):
            block, i = _read_kv_block(rest, i)
            out["notes"].extend([f"[{k_raw}]", block])
            continue
        _assign(out, k_raw, value.strip())
    return out


def _assign(out: dict, k_raw: str, v: str) -> None:
    k = k_raw.lower()
    if not v:
        return
    if k in USERNAME_KEYS and not out["username"]:
        out["username"] = v
    elif k in EMAIL_KEYS and not out["email"]:
        out["email"] = v
    elif k in URL_KEYS:
        out["uris"].append(v)
    elif k in OTP_KEYS and not out["totp"]:
        out["totp"] = v
    else:
        out["fields"].append((k_raw, v))


def parse_pass_text(
    path: str, text: str, kind: Optional[str] = None, infer_uri: bool = True
) -> Entry:
    """Parse decrypted pass content. `kind` forces login/note (from the linked item)."""
    kind = kind or classify(text)
    if kind == "note":
        return Entry(kind="note", notes=text)
    head, block = _split_notes_block(text.splitlines())
    idx = _password_index(head)
    password = "" if idx is None or idx == -1 else head[idx]
    if idx == -1:
        rest = head[1:]
    else:
        rest = [] if idx is None else head[idx + 1 :]
    meta = _parse_metadata(rest)
    username, email = meta["username"], meta["email"]
    fields = list(meta["fields"])
    if not username and email:
        username = email
    elif email and email != username:
        fields.append(("email", email))
    notes = "\n".join(meta["notes"]).strip("\n")
    if block:
        notes = f"{notes}\n{block}" if notes else block
    uris = tuple(meta["uris"])
    if not uris and infer_uri:
        uris = infer_uris(path)
    return Entry("login", password, username, uris, meta["totp"], notes, tuple(fields))


def infer_uris(path: str) -> Tuple[str, ...]:
    inferred = infer_uri_from_entry(path)
    return (inferred,) if inferred else ()


def _notes_safe_inline(notes: str) -> bool:
    for line in notes.split("\n"):
        if line[:1] in (" ", "\t") or NOTES_BLOCK_RE.match(line):
            return False
        if KV_RE.match(line) or URL_LINE_RE.match(line) or OTPAUTH_RE.search(line):
            return False
    return True


def render_pass_text(e: Entry) -> str:
    """Render an Entry into pass format; parse_pass_text(render(e)) == e."""
    if e.kind == "note":
        return e.notes if e.notes.endswith("\n") else e.notes + "\n"
    lines = [e.password]
    if e.username:
        lines.append(f"login: {e.username}")
    lines.extend(f"url: {u}" for u in e.uris)
    if e.totp:
        is_uri = e.totp.lower().startswith("otpauth://")
        lines.append(e.totp if is_uri else f"otp: {e.totp}")
    for k, v in e.fields:
        if "\n" in v:
            lines.append(f"{k}:")
            lines.extend(f"  {ln}" for ln in v.split("\n"))
        elif v.strip():
            lines.append(f"{k}: {v}")
    notes_inline = e.notes.strip() and _notes_safe_inline(e.notes)
    if e.notes.strip() and notes_inline and e.password:
        lines.extend(e.notes.split("\n"))
    elif e.notes.strip():
        lines.append("notes: |")
        lines.extend(f"  {ln}" if ln else "" for ln in e.notes.split("\n"))
    if not e.password and len(lines) == 1:
        lines.append("notes: |")  # keep an otherwise empty login non-empty
    return "\n".join(lines) + "\n"


def representable(e: Entry) -> bool:
    """True when the entry survives render -> parse unchanged (safe to write to pass).

    Not representable: multi-line or `otpauth://` field values, field names with a
    colon or a reserved key (url, login, otp, ...), which pass would reinterpret.
    """
    back = parse_pass_text("", render_pass_text(e), kind=e.kind, infer_uri=False)
    return diff(back, e) == ()


_USER_LINE_RE = re.compile(r"^(\s*(?:login|user|username|name)\s*:\s*)(.*?)\s*$", re.I)


def replace_username(text: str, new_username: str) -> Optional[str]:
    """Swap the value of the first login/user line (keeps everything else)."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        m = _USER_LINE_RE.match(line)
        if m and i > (_password_index(lines) or 0):
            if not new_username:
                return "\n".join(lines[:i] + lines[i + 1 :])
            return "\n".join(lines[:i] + [m.group(1) + new_username] + lines[i + 1 :])
    idx = _password_index(lines)
    if idx is None or idx == -1 or not new_username:
        return None
    return "\n".join(lines[: idx + 1] + [f"login: {new_username}"] + lines[idx + 1 :])


def patch_text(path: str, text: str, target: Entry, changed: Tuple[str, ...]) -> Optional[str]:
    """Minimal edit of `text` so it parses as `target`; None when not possible.

    Prefers line patches (password / username), then a full re-render, but only
    when the existing file is already in canonical form (nothing to lose).
    """
    patched: Optional[str] = text
    for name in changed:
        if patched is None:
            break
        if name == "password":
            patched = replace_password(patched, target.password)
        elif name == "username":
            patched = replace_username(patched, target.username)
        else:
            patched = None
    if patched is not None and not diff(parse_pass_text(path, patched, kind=target.kind), target):
        return patched
    current = parse_pass_text(path, text, kind=target.kind, infer_uri=False)
    canonical_file = render_pass_text(current).rstrip("\n") == text.rstrip("\n")
    if canonical_file and representable(target):
        return render_pass_text(target)
    return None


def replace_password(text: str, new_password: str) -> Optional[str]:
    """Swap only the password line, keeping the rest of the file verbatim."""
    lines = text.split("\n")
    idx = _password_index(lines)
    if idx is None or idx == -1 or not new_password:
        return None
    return "\n".join(lines[:idx] + [new_password] + lines[idx + 1 :])


# ---------------------------------------------------------------- comparison


def _canon_uri(u: str) -> str:
    u = u.strip()
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/]*)(.*)$", u)
    if m:
        u = m.group(1).lower() + m.group(2).lower() + m.group(3)
    return u.rstrip("/")


def _canon_notes(notes: str) -> str:
    return "\n".join(ln.rstrip() for ln in notes.strip().splitlines())


def canonical(e: Entry) -> Entry:
    if e.kind == "note":
        return Entry(kind="note", notes=_canon_notes(e.notes))
    uris = tuple(dict.fromkeys(_canon_uri(u) for u in e.uris if u.strip()))
    fields = tuple(
        sorted((k.strip(), v.strip()) for k, v in e.fields if k.strip() and v.strip())
    )
    return replace(
        e,
        username=e.username.strip(),
        uris=uris,
        totp=e.totp.strip(),
        notes=_canon_notes(e.notes),
        fields=fields,
    )


def diff(a: Entry, b: Entry) -> Tuple[str, ...]:
    """Names of the fields that differ (never the values)."""
    ca, cb = canonical(a), canonical(b)
    if ca.kind != cb.kind:
        return ("kind",)
    return tuple(name for name in COMPARED if getattr(ca, name) != getattr(cb, name))
