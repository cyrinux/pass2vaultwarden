"""Apply a sync plan. State is saved after every successful step."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, replace
from typing import Callable, Dict, List, Optional

from . import planner as P
from .passfmt import diff, parse_pass_text, render_pass_text, replace_password
from .passstore import PassStore
from .state import Link
from .vault import Vault
from .vaultfmt import item_with_entry, item_with_link, link_of, new_item

NOTE_MAX = 10000  # Bitwarden secure note size limit (characters)

# decide(action) -> kind to execute (PUSH/PULL for conflicts), or None to skip
Decide = Callable[[P.Action], Optional[str]]


@dataclass(frozen=True)
class Result:
    action: P.Action
    status: str  # done | skipped | failed
    message: str = ""


class Executor:
    def __init__(self, store: PassStore, vault: Vault, links: Dict[str, Link], *,
                 allow_delete: bool, decide: Decide,
                 save: Callable[[Dict[str, Link]], None]):
        self.store, self.vault = store, vault
        self.links = dict(links)
        self.allow_delete = allow_delete
        self.decide, self.save = decide, save

    # ----------------------------------------------------------- helpers
    def _link(self, path: str, item: dict) -> None:
        link = Link(path, item["id"], self.store.sha(path), item.get("revisionDate") or "")
        self.links = {**self.links, path: link}
        self.save(self.links)

    def _unlink(self, *paths: str) -> None:
        self.links = {k: v for k, v in self.links.items() if k not in paths}
        self.save(self.links)

    def _ensure_link_field(self, item: dict, path: str) -> dict:
        if link_of(item) == path:
            return item
        return self.vault.edit_item(item_with_link(item, path))

    # ----------------------------------------------------------- handlers
    def _record(self, a: P.Action) -> str:
        item = self._ensure_link_field(a.item, a.path) if a.item else None
        if item:
            self._link(a.path, item)
        return "state recorded"

    def _push(self, a: P.Action) -> str:
        edited = self.vault.edit_item(item_with_entry(a.item, a.from_pass, link=a.path))
        self._link(a.path, edited)
        return f"vault updated ({', '.join(a.changed)})"

    def _pull(self, a: P.Action) -> str:
        text = None
        if a.changed == ("password",) and a.pass_text is not None:
            text = replace_password(a.pass_text, a.from_vault.password)
        kind = a.from_vault.kind
        if text is None or diff(parse_pass_text(a.path, text, kind=kind), a.from_vault):
            text = render_pass_text(a.from_vault)
        self.store.write(a.path, text)
        self._link(a.path, self._ensure_link_field(a.item, a.path))
        return f"pass updated ({', '.join(a.changed)})"

    def _create_vault(self, a: P.Action) -> str:
        entry = parse_pass_text(a.path, self.store.show(a.path))
        if entry.kind == "note" and len(entry.notes) > NOTE_MAX:
            raise RuntimeError("too large for a secure note: use pass2vaultwarden --attachments")
        folder_id = self.vault.ensure_folder(posixpath.dirname(a.path))
        created = self.vault.create_item(new_item(entry, a.path, folder_id))
        self._link(a.path, created)
        return f"vault item created ({entry.kind})"

    def _create_pass(self, a: P.Action) -> str:
        self.store.write(a.path, render_pass_text(a.from_vault))
        self._link(a.path, self._ensure_link_field(a.item, a.path))
        return "pass entry created"

    def _rename_vault(self, a: P.Action) -> str:
        item = item_with_link(a.item, a.path)
        old_folder = self.vault.folders().get(a.item.get("folderId") or "", "")
        old_loc = f"{old_folder}/{a.item.get('name')}" if old_folder else a.item.get("name")
        if old_loc == a.old_path:  # item still sits where pass had it: follow the move
            folder, name = posixpath.split(a.path)
            item = {**item, "name": name, "folderId": self.vault.ensure_folder(folder)}
        edited = self.vault.edit_item(item)
        self._unlink(a.old_path)
        self._link(a.path, edited)
        return f"vault item relinked from {a.old_path}"

    def _trash_vault(self, a: P.Action) -> str:
        self.vault.trash_item(a.item_id)
        self._unlink(a.path)
        return "vault item moved to trash"

    def _delete_pass(self, a: P.Action) -> str:
        self.store.remove(a.path)
        self._unlink(a.path)
        return "pass entry removed (still in pass git history)"

    def _forget(self, a: P.Action) -> str:
        self._unlink(a.path)
        return "state entry dropped"

    HANDLERS = {
        P.RECORD: _record, P.PUSH: _push, P.PULL: _pull, P.FORGET: _forget,
        P.CREATE_VAULT: _create_vault, P.CREATE_PASS: _create_pass,
        P.RENAME_VAULT: _rename_vault, P.TRASH_VAULT: _trash_vault,
        P.DELETE_PASS: _delete_pass,
    }

    # ----------------------------------------------------------- driver
    def run_one(self, a: P.Action) -> Result:
        if a.kind not in self.HANDLERS and a.kind != P.CONFLICT:
            return Result(a, "skipped", a.reason)
        if a.kind in P.DESTRUCTIVE and not self.allow_delete:
            return Result(a, "skipped", "needs --allow-delete")
        silent = a.kind in (P.RECORD, P.FORGET)
        kind = a.kind if silent else self.decide(a)
        if kind is None:
            return Result(a, "skipped", "declined")
        try:
            return Result(a, "done", self.HANDLERS[kind](self, replace(a, kind=kind)))
        except Exception as ex:  # keep going; report per entry
            return Result(a, "failed", str(ex)[:300])

    def run(self, actions: List[P.Action],
            on_result: Optional[Callable[[Result], None]] = None) -> List[Result]:
        results = []
        for a in actions:
            if a.kind == P.SYNCED:
                continue
            res = self.run_one(a)
            results.append(res)
            if on_result:
                on_result(res)
        return results
