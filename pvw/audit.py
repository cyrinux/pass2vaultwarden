"""Vault hygiene report. Passwords are compared through an HMAC keyed with a
random per-run key, so nothing derived from a secret is printed or stored."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Tuple
from urllib.parse import urlsplit

from .vaultfmt import TYPE_LOGIN, parse_date

COMMON = {
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "azerty",
    "abc123", "111111", "1234567", "password1", "123123", "000000", "iloveyou",
    "admin", "root", "toor", "changeme", "welcome", "letmein", "motdepasse",
    "soleil", "doudou", "loulou", "chouchou", "secret", "test", "default",
}


@dataclass(frozen=True)
class Report:
    reused: List[List[str]] = field(default_factory=list)
    weak: List[Tuple[str, str]] = field(default_factory=list)
    duplicates: List[List[str]] = field(default_factory=list)
    no_password: List[str] = field(default_factory=list)
    no_uri: List[str] = field(default_factory=list)
    insecure_uri: List[str] = field(default_factory=list)
    stale: List[Tuple[str, int]] = field(default_factory=list)
    empty_folders: List[str] = field(default_factory=list)


def estimate_bits(pw: str) -> float:
    """Crude entropy estimate: charset size x length, penalising repetition."""
    if not pw:
        return 0.0
    pools = [(r"[a-z]", 26), (r"[A-Z]", 26), (r"[0-9]", 10), (r"[^a-zA-Z0-9]", 33)]
    charset = sum(size for rx, size in pools if re.search(rx, pw))
    unique_ratio = len(set(pw)) / len(pw)
    return len(pw) * math.log2(max(charset, 2)) * min(1.0, 0.5 + unique_ratio)


def weakness(pw: str, min_length: int, min_bits: float) -> str:
    if pw.lower() in COMMON or re.fullmatch(r"(.)\1+|\d{1,8}", pw):
        return "common/trivial"
    if len(pw) < min_length:
        return "too short"
    if estimate_bits(pw) < min_bits:
        return "low variety"
    return ""


def _host(uri: str) -> str:
    try:
        return (urlsplit(uri if "://" in uri else f"https://{uri}").hostname or "").lower()
    except ValueError:  # malformed URI (e.g. "http://[abc")
        return ""


def _private(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return host in ("localhost",) or host.endswith((".lan", ".local", ".home", ".internal"))


def _site(host: str) -> str:
    parts = host.removeprefix("www.").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def run(items: List[dict], folders: Dict[str, str], *, min_length: int = 12,
        min_bits: float = 60.0, stale_days: int = 730) -> Report:
    key = os.urandom(32)
    by_pw: Dict[str, List[str]] = defaultdict(list)
    by_account: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    weak, no_pw, no_uri, insecure, stale = [], [], [], [], []
    now = time.time()
    for item in items:
        if item.get("type") != TYPE_LOGIN or item.get("deletedDate"):
            continue
        folder = folders.get(item.get("folderId") or "", "")
        loc = f"{folder}/{item.get('name')}" if folder else str(item.get("name"))
        login = item.get("login") or {}
        pw = login.get("password") or ""
        hosts = [_host(u.get("uri") or "") for u in login.get("uris") or []]
        hosts = [h for h in hosts if h]
        if not pw:
            no_pw.append(loc)
        else:
            by_pw[hmac.new(key, pw.encode(), hashlib.sha256).hexdigest()].append(loc)
            why = weakness(pw, min_length, min_bits)
            if why:
                weak.append((loc, why))
            changed = parse_date(login.get("passwordRevisionDate") or item.get("revisionDate"))
            age = int((now - changed) / 86400) if changed else 0
            if age > stale_days:
                stale.append((loc, age))
        if not hosts:
            no_uri.append(loc)
        for u in login.get("uris") or []:
            uri = u.get("uri") or ""
            if uri.lower().startswith("http://") and not _private(_host(uri)):
                insecure.append(loc)
                break
        user = (login.get("username") or "").strip().lower()
        for site in {_site(h) for h in hosts}:
            by_account[(site, user)].append(loc)
    used = {i.get("folderId") for i in items}
    return Report(
        reused=sorted((sorted(v) for v in by_pw.values() if len(v) > 1), key=len, reverse=True),
        weak=sorted(weak),
        duplicates=sorted(sorted(v) for v in by_account.values() if len(v) > 1),
        no_password=sorted(no_pw),
        no_uri=sorted(no_uri),
        insecure_uri=sorted(insecure),
        stale=sorted(stale, key=lambda x: -x[1]),
        empty_folders=sorted(n for fid, n in folders.items() if fid not in used),
    )
