"""Regression tests for the review findings (data-loss guards)."""

from pvw import planner as P
from pvw.cli import mass_delete_problem
from pvw.passfmt import Entry, patch_text, representable
from pvw.state import Link
from pvw.vaultfmt import item_with_entry
from test_planner import A, FOLDERS, T_NEW, T_OLD, item, meta


def plan(pass_index, items, links, contents=None, **opts):
    snap = P.Snapshot(pass_index, items, [], FOLDERS, links)
    return P.plan(snap, P.Options(**opts), lambda p: (contents or {})[p], lambda p: None)


def test_duplicate_prefers_item_from_state():
    old_copy = item("dup", A, pw="stale", rev=T_NEW)
    actions = plan({A: meta(A)}, [item("i1", A), old_copy], {A: Link(A, "i1", "s1", T_OLD)},
                   prefer="newest")
    kinds = {(a.kind, a.item_id) for a in actions}
    assert kinds == {(P.SYNCED, "i1"), (P.MANUAL, "dup")}


def test_other_item_than_state_is_a_conflict():
    actions = plan({A: meta(A)}, [item("other", A, pw="x", rev=T_NEW)],
                   {A: Link(A, "gone", "s1", T_OLD)}, contents={A: "pw\nlogin: u\n"},
                   prefer="newest")
    assert [a.kind for a in actions] == [P.CONFLICT]


def test_rename_with_vault_change_keeps_old_revision():
    new = "personal/web/a.example"
    actions = plan({new: meta(new)}, [item("i1", A, rev=T_NEW)], {A: Link(A, "i1", "s1", T_OLD)})
    (a,) = actions
    assert a.kind == P.RENAME_VAULT and a.keep_vault_rev == T_OLD


def test_organization_items_are_ignored():
    shared = item("org", A, organizationId="o1")
    actions = plan({A: meta(A)}, [shared], {})
    assert [(a.kind, a.path) for a in actions] == [(P.CREATE_VAULT, A)]


def test_not_representable_entries():
    assert representable(Entry("login", "pw", "u", fields=(("pin", "1"),)))
    assert not representable(Entry("login", "pw", fields=(("codes", "a\nb"),)))
    assert not representable(Entry("login", "pw", fields=(("url", "x"),)))
    assert not representable(Entry("login", "pw", fields=(("Q: pet", "rex"),)))


def test_pull_patches_lines_and_refuses_lossy_rewrites():
    text = "old\n# comment\nuser:   alice\nssh:\n  Host x\n    User y\n"
    target = Entry("login", "new", "bob", notes="# comment\n[ssh]\nHost x\nUser y")
    out = patch_text("p", text, target, ("password", "username"))
    assert out == "new\n# comment\nuser:   bob\nssh:\n  Host x\n    User y\n"
    other = Entry("login", "old", "alice", ("https://x.example",), notes=target.notes)
    assert patch_text("p", text, other, ("uris",)) is None  # would flatten the ssh block


def test_note_push_keeps_vault_fields():
    note = {"id": "n", "type": 2, "notes": "old", "fields": [
        {"name": "pass_entry", "value": "a/b", "type": 0},
        {"name": "pin", "value": "1234", "type": 1}]}
    out = item_with_entry(note, Entry("note", notes="new"))
    assert {f["name"] for f in out["fields"]} == {"pass_entry", "pin"}
    assert out["notes"] == "new"


def test_mass_delete_problem():
    links = {f"p{n}": Link(f"p{n}", str(n), "s", "r") for n in range(100)}
    snap = P.Snapshot({"p0": meta("p0")}, [item("x", A)], [], FOLDERS, links)
    many = [P.Action(P.DELETE_PASS, f"p{n}") for n in range(25)]
    assert "deletions" in mass_delete_problem(many, snap)
    assert mass_delete_problem(many[:5], snap) is None
    empty = P.Snapshot({"p0": meta("p0")}, [], [], FOLDERS, links)
    assert "no items" in mass_delete_problem([], empty)
