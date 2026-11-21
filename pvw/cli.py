"""pvw command line: status | sync | organize | audit."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from dataclasses import asdict, replace
from typing import Dict, List, Optional

from . import __version__, audit, organize, state, ui
from . import planner as P
from .categories import load_config
from .executor import Executor
from .llm import DEFAULT_MODEL, LLMError, Ollama
from .passstore import PassError, PassStore
from .vault import Vault, VaultError

EXIT_OK, EXIT_ERR, EXIT_DRIFT = 0, 1, 2
MASS_DELETE_MIN, MASS_DELETE_RATIO = 10, 0.2


def mass_delete_problem(actions: List[P.Action], snap: P.Snapshot) -> Optional[str]:
    """Protect against an empty/wrong vault listing or a partial pass checkout."""
    if snap.links and not snap.items:
        return "the vault returned no items while pass entries are linked"
    if snap.links and not snap.pass_index:
        return "the pass store is empty while vault items are linked"
    deletions = sum(a.kind in P.DESTRUCTIVE for a in actions)
    limit = max(MASS_DELETE_MIN, int(MASS_DELETE_RATIO * len(snap.links)))
    if deletions > limit:
        return f"{deletions} deletions planned (limit {limit})"
    return None


# ------------------------------------------------------------------ context


class Ctx:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.store = PassStore(args.store)
        self.vault = Vault.open(args.bw_password_cmd, args.verbose)
        self.state_path = args.state or state.default_state_path(
            self.store.root, f"{self.vault.server()}|{self.vault.account()}")
        self.links = state.load(self.state_path)

    def snapshot(self) -> P.Snapshot:
        return P.Snapshot(self.store.scan(), self.vault.items(), self.vault.trash(),
                          self.vault.folders(), self.links)

    def save(self, links) -> None:
        self.links = links
        state.save(self.state_path, links)


# ------------------------------------------------------------------ sync


def cmd_status(args) -> int:
    ctx = Ctx(args)
    opts = P.Options(prefer=args.prefer, metadata_only=True)
    actions = P.plan(ctx.snapshot(), opts, ctx.store.show, ctx.store.deleted_at)
    counts = ui.print_plan(actions, args.verbose)
    if not ctx.links:
        ui.err("\nno sync state yet: run `pvw sync` once to compare everything.")
    drift = sum(counts[k] for k in counts if k not in ui.QUIET)
    return EXIT_DRIFT if drift else EXIT_OK


def cmd_sync(args) -> int:
    ctx = Ctx(args)
    opts = P.Options(prefer=args.prefer, full=args.full)
    snap = ctx.snapshot()
    actions = P.plan(snap, opts, ctx.store.show, ctx.store.deleted_at,
                     progress=ui.progress("comparing"))
    if args.only:
        wanted = set(args.only.split(","))
        actions = [a for a in actions if a.kind in wanted or a.kind in (P.RECORD, P.FORGET)]
    counts = ui.print_plan(actions, args.verbose)
    pending = [a for a in actions if a.kind not in (P.SYNCED, P.SKIP, P.MANUAL, P.ERROR)]
    if not args.apply:
        if pending:
            ui.err("\ndry run: add --apply to perform these changes"
                   + ("" if args.allow_delete else " (deletions also need --allow-delete)"))
        return EXIT_DRIFT if args.check and pending else (EXIT_ERR if counts[P.ERROR] else EXIT_OK)
    problem = mass_delete_problem(actions, snap)
    if problem and not args.force_mass_delete:
        ui.err(f"refusing to apply: {problem}. Check `bw status`/the store, "
               "or pass --force-mass-delete")
        return EXIT_ERR
    if not args.yes and not sys.stdin.isatty() and any(a.kind not in (P.RECORD, P.FORGET) for a in pending):
        ui.err("refusing to apply without a terminal; pass --yes")
        return EXIT_ERR
    executor = Executor(ctx.store, ctx.vault, ctx.links, allow_delete=args.allow_delete,
                        decide=ui.make_decider(args.yes), save=ctx.save)

    def show(res) -> None:
        if res.action.kind in (P.RECORD, P.FORGET) and res.status == "done":
            return
        color = {"done": "32", "failed": "31;1"}.get(res.status, "33")
        print(f"{ui.paint(res.status, color):>8}  {res.action.path}  {res.message}")

    try:
        results = executor.run(pending, on_result=show)
    except ui.Abort as ex:
        ui.err(f"\n{ex}; progress so far is saved")
        return EXIT_ERR
    tally = Counter(r.status for r in results)
    print(f"\ndone: {tally['done']}, skipped: {tally['skipped']}, failed: {tally['failed']}")
    return EXIT_ERR if tally["failed"] else EXIT_OK


# ------------------------------------------------------------------ organize


def _print_moves(moves: List[organize.Move], verbose: bool) -> None:
    changes = [m for m in moves if m.changes]
    per_folder = Counter(m.new_folder for m in moves)
    ui.print_table(sorted(([f, n] for f, n in per_folder.items()), key=lambda r: r[0]),
                   ["folder", "items"])
    sources = Counter(m.source for m in moves)
    print(f"\n{len(changes)} of {len(moves)} items would move/rename "
          f"(rules: {sources['rule']}, llm: {sources['llm']}, unsorted: {sources['default']})")
    if verbose:
        for m in changes:
            old = f"{m.folder}/{m.name}" if m.folder else m.name
            print(f"  {old}  →  {m.new_folder}/{m.new_name}  ({m.source})")


def _organize_suggest(args, ctx: Ctx) -> int:
    cfg = load_config(args.config)
    llm = None
    if args.llm:
        llm = Ollama(args.llm_host, args.model, allow_remote=args.llm_allow_remote)
    items = ctx.vault.items()
    unlinked = sum(1 for i in items if i.get("type") in (1, 2) and not i.get("organizationId")
                   and not organize.link_of(i))
    if unlinked:
        ui.err(f"note: {unlinked} items are not linked to pass yet; run `pvw sync --apply` "
               "first so moves do not break the matching")
    moves = organize.suggest(items, ctx.vault.folders(), cfg, llm,
                             progress=ui.progress("llm"), rename=not args.no_rename)
    _print_moves(moves, args.verbose)
    organize.write_plan(args.out, moves)
    print(f"\nplan written to {args.out} — review/edit it (new_folder/new_name), then:\n"
          f"  pvw organize --apply {args.out}   (add --pass to mirror moves in pass)")
    return EXIT_OK


def _relink_after_move(ctx: Ctx, res: organize.Applied, before: Dict[str, dict],
                       pre_sha: Dict[str, str]) -> None:
    m = res.move
    old_path = organize.link_of(before[m.item_id])  # live link, not the plan's copy
    link = ctx.links.get(old_path)
    if not link or link.item_id != m.item_id:
        return
    vault_clean = link.vault_rev == (before[m.item_id].get("revisionDate") or "")
    new_rev = res.revision if vault_clean else link.vault_rev
    if res.new_path:
        pass_clean = link.pass_sha == pre_sha.get(old_path)
        sha = ctx.store.sha(res.new_path) if pass_clean else link.pass_sha
        links = {k: v for k, v in ctx.links.items() if k != old_path}
        ctx.save({**links, res.new_path: replace(link, path=res.new_path, pass_sha=sha,
                                                 vault_rev=new_rev)})
    else:
        ctx.save({**ctx.links, old_path: replace(link, vault_rev=new_rev)})


def _organize_apply(args, ctx: Ctx) -> int:
    moves = [m for m in organize.read_plan(args.apply) if m.changes]
    if not moves:
        print("nothing to move")
        return EXIT_OK
    print(f"{len(moves)} items to move" + (" (and their pass entries)" if args.pass_too else ""))
    if not args.yes and not ui.confirm("apply this plan?"):
        return EXIT_ERR
    before = {i["id"]: i for i in ctx.vault.items()}
    store = ctx.store if args.pass_too else None
    live_links = [organize.link_of(before[m.item_id]) for m in moves if m.item_id in before]
    pre_sha = {p: ctx.store.sha(p) for p in live_links if store and p and ctx.store.exists(p)}

    def done(res: organize.Applied) -> None:
        if res.ok:
            _relink_after_move(ctx, res, before, pre_sha)
        status = ui.paint("moved" if res.ok else "failed", "32" if res.ok else "31")
        print(f"{status:>8}  {res.move.name} → {res.move.new_folder}  {'' if res.ok else res.message}")

    results = organize.apply_plan(moves, before, ctx.vault, store, on_done=done)
    if args.prune_empty_folders:
        for fid, name in organize.empty_folders(ctx.vault.items(), ctx.vault.folders()).items():
            ctx.vault.delete_folder(fid)
            print(f"{'removed':>8}  empty folder {name}")
    return EXIT_ERR if any(not r.ok for r in results) else EXIT_OK


def cmd_organize(args) -> int:
    ctx = Ctx(args)
    return _organize_apply(args, ctx) if args.apply else _organize_suggest(args, ctx)


# ------------------------------------------------------------------ audit


def cmd_audit(args) -> int:
    ctx = Ctx(args)
    rep = audit.run(ctx.vault.items(), ctx.vault.folders(), min_length=args.min_length,
                    stale_days=args.stale_days)
    if args.json:
        print(json.dumps(asdict(rep), indent=1, ensure_ascii=False))
        return EXIT_OK
    limit = None if args.verbose else 15
    sections = [
        ("reused passwords (groups)", [", ".join(g) for g in rep.reused]),
        ("weak passwords", [f"{loc} — {why}" for loc, why in rep.weak]),
        ("possible duplicates (same site + username)", [", ".join(g) for g in rep.duplicates]),
        ("logins without password", rep.no_password),
        ("logins without URI", rep.no_uri),
        ("plain http:// URIs", rep.insecure_uri),
        (f"passwords older than {args.stale_days} days", [f"{l} ({d}d)" for l, d in rep.stale]),
        ("empty folders", rep.empty_folders),
    ]
    for title, rows in sections:
        print(ui.paint(f"\n{title}: {len(rows)}", "1"))
        for row in rows[:limit]:
            print(f"  {row}")
        if limit and len(rows) > limit:
            print(f"  … {len(rows) - limit} more (-v to list all)")
    return EXIT_OK


# ------------------------------------------------------------------ parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pvw", description="Sync pass <-> Vaultwarden and tidy the vault. "
                                "Secrets stay local and are never printed.")
    p.add_argument("--version", action="version", version=f"pvw {__version__}")
    p.add_argument("--store", default=os.environ.get("PASSWORD_STORE_DIR", "~/.password-store"))
    p.add_argument("--state", help="sync state file (default: ~/.local/state/pvw/…)")
    p.add_argument("--bw-password-cmd", default=os.environ.get("PVW_BW_PASSWORD_CMD"),
                   help="command printing the master password, e.g. 'pass show bitwarden/master'")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd")

    prefer = dict(choices=P.PREFERENCES, default="ask",
                  help="who wins when both sides changed (default: ask; skipped when not interactive)")
    s = sub.add_parser("status", help="what changed since the last sync (no decryption)")
    s.add_argument("--prefer", **prefer)
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("sync", help="compare and (with --apply) reconcile pass and the vault")
    s.add_argument("--apply", action="store_true", help="perform the changes (default: dry run)")
    s.add_argument("-y", "--yes", action="store_true", help="do not ask per change")
    s.add_argument("--prefer", **prefer)
    s.add_argument("--full", action="store_true", help="decrypt and compare every entry")
    s.add_argument("--allow-delete", action="store_true", help="propagate deletions")
    s.add_argument("--force-mass-delete", action="store_true",
                   help=f"allow more than {MASS_DELETE_MIN} deletions / 20%% of the store")
    s.add_argument("--only", help="comma list of actions, e.g. push,pull,create-vault")
    s.add_argument("--check", action="store_true", help="exit 2 when out of sync (cron)")
    s.set_defaults(func=cmd_sync)

    s = sub.add_parser("organize", help="suggest (or --apply) a <Scope>/<Category> folder layout")
    s.add_argument("--out", default="pvw-organize-plan.json")
    s.add_argument("--apply", metavar="PLAN", help="apply a reviewed plan file")
    s.add_argument("--pass", dest="pass_too", action="store_true", help="also `pass mv` entries")
    s.add_argument("--prune-empty-folders", action="store_true")
    s.add_argument("-y", "--yes", action="store_true")
    s.add_argument("--no-rename", action="store_true", help="keep item names as they are")
    s.add_argument("--config", help="organize.toml (default: ~/.config/pvw/organize.toml)")
    s.add_argument("--llm", action="store_true", help="ask a local Ollama model for unsorted items")
    s.add_argument("--model", default=DEFAULT_MODEL)
    s.add_argument("--llm-host", default="", help="default: $OLLAMA_HOST or 127.0.0.1:11434")
    s.add_argument("--llm-allow-remote", action="store_true")
    s.set_defaults(func=cmd_organize)

    s = sub.add_parser("audit", help="reused / weak / duplicate / stale entries (names only)")
    s.add_argument("--min-length", type=int, default=12)
    s.add_argument("--stale-days", type=int, default=730)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_audit)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(argv)
    if not getattr(args, "func", None):  # bare `pvw [global options]` -> status
        args = build_parser().parse_args([*argv, "status"])
    try:
        return args.func(args)
    except (VaultError, PassError, LLMError, ValueError, RuntimeError) as ex:
        ui.err(f"pvw: {ex}")
        return EXIT_ERR
    except KeyboardInterrupt:
        ui.err("\ninterrupted; progress so far is saved")
        return 130


if __name__ == "__main__":
    sys.exit(main())
