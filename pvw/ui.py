"""Terminal output and prompts. Only paths, field *names* and reasons are shown."""

from __future__ import annotations

import os
import sys
from collections import Counter
from typing import Iterable, List, Optional

from . import planner as P

ORDER = [P.PUSH, P.PULL, P.CONFLICT, P.CREATE_VAULT, P.CREATE_PASS, P.RENAME_VAULT,
         P.TRASH_VAULT, P.DELETE_PASS, P.MANUAL, P.ERROR, P.SKIP, P.RECORD, P.FORGET, P.SYNCED]
LABEL = {
    P.PUSH: "pass → vault", P.PULL: "vault → pass", P.CONFLICT: "conflict",
    P.CREATE_VAULT: "new in vault", P.CREATE_PASS: "new in pass",
    P.RENAME_VAULT: "relink", P.TRASH_VAULT: "trash in vault", P.DELETE_PASS: "rm from pass",
    P.MANUAL: "manual", P.ERROR: "error", P.SKIP: "skipped", P.RECORD: "link only",
    P.FORGET: "forget", P.SYNCED: "in sync",
}
COLOR = {P.PUSH: "36", P.PULL: "35", P.CONFLICT: "33;1", P.CREATE_VAULT: "32",
         P.CREATE_PASS: "32", P.TRASH_VAULT: "31", P.DELETE_PASS: "31", P.ERROR: "31;1",
         P.MANUAL: "33"}
QUIET = {P.SYNCED, P.RECORD, P.FORGET, P.SKIP}


class Abort(Exception):
    pass


def _tty() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def paint(text: str, code: Optional[str]) -> str:
    return f"\033[{code}m{text}\033[0m" if code and _tty() else text


def err(msg: str) -> None:
    print(msg, file=sys.stderr)


def progress(label: str):
    def _cb(n: int, total: int) -> None:
        if sys.stderr.isatty() and (n == total or n % 10 == 0):
            end = "\n" if n == total else ""
            sys.stderr.write(f"\r{label} {n}/{total}{end}")
            sys.stderr.flush()
    return _cb


def describe(a: P.Action) -> str:
    bits = [a.path]
    if a.changed:
        bits.append("[" + ", ".join(a.changed) + "]")
    if a.reason:
        bits.append(f"— {a.reason}")
    return " ".join(bits)


def print_plan(actions: List[P.Action], verbose: bool = False) -> Counter:
    counts = Counter(a.kind for a in actions)
    for kind in ORDER:
        rows = [a for a in actions if a.kind == kind]
        if not rows or (kind in QUIET and not verbose):
            continue
        print(paint(f"\n{LABEL[kind]} ({len(rows)})", COLOR.get(kind, "1")))
        for a in rows:
            print(f"  {describe(a)}")
    summary = ", ".join(f"{LABEL[k]}: {counts[k]}" for k in ORDER if counts[k])
    print(f"\n{summary or 'nothing to do'}")
    return counts


def _ask(question: str, choices: str) -> str:
    try:
        with open("/dev/tty") as tty:
            sys.stderr.write(question)
            sys.stderr.flush()
            answer = tty.readline().strip().lower()
    except OSError as ex:
        raise Abort("no terminal to ask on; use --yes") from ex
    return answer[:1] if answer[:1] in choices else ""


def confirm(question: str) -> bool:
    return _ask(f"{question} [y/N]: ", "yn") == "y"


def make_decider(assume_yes: bool):
    state = {"all": assume_yes}

    def decide(a: P.Action) -> Optional[str]:
        if a.kind == P.CONFLICT:
            if not sys.stdin.isatty():
                return None  # unattended runs never guess: conflicts are skipped
            ans = _ask(f"{paint('conflict', '33;1')} {describe(a)}\n"
                       "  [p]ass wins / [v]ault wins / [s]kip / [q]uit: ", "pvsq")
            if ans == "q":
                raise Abort("stopped by user")
            return {"p": P.PUSH, "v": P.PULL}.get(ans)
        if state["all"]:
            return a.kind
        ans = _ask(f"{LABEL[a.kind]}: {describe(a)}\n  apply? [y]es / [n]o / [a]ll / [q]uit: ",
                   "ynaq")
        if ans == "q":
            raise Abort("stopped by user")
        if ans == "a":
            state["all"] = True
        return a.kind if ans in ("y", "a") else None

    return decide


def print_table(rows: Iterable[List[str]], headers: List[str]) -> None:
    rows = [list(map(str, r)) for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    widths[-1] = 0
    print("  ".join(paint(h.ljust(w), "1") for h, w in zip(headers, widths)))
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)))
