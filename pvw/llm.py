"""Optional local LLM (Ollama) to categorise items the rules could not place.

Privacy: only the item name, its URI host and its pass directory are sent,
never usernames, passwords, notes or fields. Non-local hosts are refused
unless explicitly allowed.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import urllib.request
from dataclasses import dataclass
from typing import Dict, List, Sequence
from urllib.parse import urlsplit

DEFAULT_MODEL = "qwen2.5:1.5b"
DEFAULT_HOST = "http://127.0.0.1:11434"
BATCH = 25

SYSTEM = (
    "You sort password-manager entries into folders. For each entry you get its "
    "name, web host and the folder path it came from. Answer with the single best "
    "category from the allowed list; use 'Other' when unsure."
)


class LLMError(RuntimeError):
    pass


@dataclass(frozen=True)
class Hint:
    """The only data that ever leaves the process for the LLM."""

    idx: int
    name: str
    host: str
    folder: str


def _is_local(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {ipaddress.ip_address(i[4][0]) for i in infos}
    return bool(addrs) and all(a.is_loopback or a.is_private for a in addrs)


class Ollama:
    def __init__(self, host: str = "", model: str = DEFAULT_MODEL,
                 allow_remote: bool = False, timeout: float = 120.0):
        self.base = (host or os.environ.get("OLLAMA_HOST") or DEFAULT_HOST).rstrip("/")
        if "://" not in self.base:
            self.base = f"http://{self.base}"
        self.model, self.timeout = model, timeout
        hostname = urlsplit(self.base).hostname or ""
        if not allow_remote and not _is_local(hostname):
            raise LLMError(f"refusing non-local Ollama host {hostname!r} (use --llm-allow-remote)")

    def _post(self, path: str, payload: dict) -> dict:
        req = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never via a proxy
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (OSError, ValueError) as ex:
            raise LLMError(f"ollama request failed: {ex}") from ex

    def _batch(self, hints: Sequence[Hint], categories: List[str]) -> Dict[int, str]:
        schema = {
            "type": "object",
            "properties": {"results": {"type": "array", "items": {
                "type": "object",
                "properties": {"idx": {"type": "integer"},
                               "category": {"type": "string", "enum": categories}},
                "required": ["idx", "category"]}}},
            "required": ["results"],
        }
        listing = "\n".join(
            json.dumps({"idx": h.idx, "name": h.name, "host": h.host, "folder": h.folder})
            for h in hints)
        prompt = f"Allowed categories: {', '.join(categories)}\nEntries:\n{listing}"
        reply = self._post("/api/chat", {
            "model": self.model, "stream": False, "format": schema,
            "options": {"temperature": 0},
            "messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": prompt}],
        })
        try:
            results = json.loads(reply["message"]["content"])["results"]
        except (KeyError, TypeError, ValueError) as ex:
            raise LLMError("unexpected reply from the model") from ex
        wanted = {h.idx for h in hints}
        return {
            r["idx"]: r["category"]
            for r in results
            if isinstance(r, dict) and r.get("idx") in wanted and r.get("category") in categories
        }

    def classify(self, hints: Sequence[Hint], categories: List[str],
                 progress=None) -> Dict[int, str]:
        out: Dict[int, str] = {}
        for start in range(0, len(hints), BATCH):
            out.update(self._batch(hints[start:start + BATCH], categories))
            if progress:
                progress(min(start + BATCH, len(hints)), len(hints))
        return out
