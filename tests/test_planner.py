import pytest

from pvw import planner as P
from pvw.passstore import PassMeta
from pvw.state import Link

FOLDERS = {"f1": "personal/http"}
T_OLD, T_NEW = "2026-01-01T00:00:00.000Z", "2026-06-01T00:00:00.000Z"
EPOCH_MID = 1767225600 + 86400 * 30  # between T_OLD and T_NEW


def item(id_, path, pw="pw", rev=T_OLD, **over):
    folder, name = path.rsplit("/", 1)
    d = {"id": id_, "type": 1, "name": name, "folderId": "f1" if folder == "personal/http" else None,
         "revisionDate": rev, "notes": None,
         "fields": [{"name": "pass_entry", "value": path, "type": 0}],
         "login": {"username": "u", "password": pw, "uris": [], "totp": None}}
    d.update(over)
    return d


def meta(path, sha="s1", mtime=EPOCH_MID):
    return PassMeta(path, sha, mtime)


def run(pass_index, items, links=None, trash=(), contents=None, **opts):
    contents = contents or {}
    reads = []

    def read(path):
        reads.append(path)
        return contents[path]

    snap = P.Snapshot(pass_index, list(items), list(trash), FOLDERS, links or {})
    actions = P.plan(snap, P.Options(**opts), read, lambda p: None)
    return {a.path: a for a in actions}, reads


A = "personal/http/a.example"


def test_unchanged_pair_is_not_decrypted():
    acts, reads = run({A: meta(A)}, [item("i1", A)], {A: Link(A, "i1", "s1", T_OLD)})
    assert acts[A].kind == P.SYNCED and reads == []


def test_pass_changed_pushes():
    acts, _ = run({A: meta(A, sha="s2")}, [item("i1", A)], {A: Link(A, "i1", "s1", T_OLD)},
                  contents={A: "new\nlogin: u\n"})
    assert acts[A].kind == P.PUSH and acts[A].changed == ("password",)


def test_vault_changed_pulls():
    acts, _ = run({A: meta(A)}, [item("i1", A, pw="new", rev=T_NEW)],
                  {A: Link(A, "i1", "s1", T_OLD)}, contents={A: "pw\nlogin: u\n"})
    assert acts[A].kind == P.PULL


def test_changed_but_identical_only_records():
    acts, _ = run({A: meta(A, sha="s2")}, [item("i1", A)], {A: Link(A, "i1", "s1", T_OLD)},
                  contents={A: "pw\nlogin: u\n"})
    assert acts[A].kind == P.RECORD


@pytest.mark.parametrize("prefer,expected", [("newest", P.PULL), ("pass", P.PUSH),
                                             ("vault", P.PULL), ("ask", P.CONFLICT)])
def test_first_run_conflict_resolution(prefer, expected):
    acts, _ = run({A: meta(A)}, [item("i1", A, pw="other", rev=T_NEW)],
                  contents={A: "pw\nlogin: u\n"}, prefer=prefer)
    assert acts[A].kind == expected


def test_new_on_each_side():
    B = "personal/http/b.example"
    vault_only = item("i2", "personal/http/c.example", fields=[])
    acts, _ = run({B: meta(B)}, [vault_only])
    assert acts[B].kind == P.CREATE_VAULT
    created = acts["personal/http/c.example"]
    assert created.kind == P.CREATE_PASS and created.link_needed


def test_unlinked_item_matched_by_location():
    acts, _ = run({A: meta(A)}, [item("i1", A, fields=[])], contents={A: "pw\nlogin: u\n"})
    assert acts[A].kind == P.RECORD and acts[A].link_needed


def test_deletions_use_state():
    acts, _ = run({}, [item("i1", A)], {A: Link(A, "i1", "s1", T_OLD)})
    assert acts[A].kind == P.TRASH_VAULT
    acts, _ = run({}, [item("i1", A, rev=T_NEW)], {A: Link(A, "i1", "s1", T_OLD)})
    assert acts[A].kind == P.CREATE_PASS  # vault edited after the pass deletion
    acts, _ = run({A: meta(A)}, [], {A: Link(A, "i1", "s1", T_OLD)})
    assert acts[A].kind == P.DELETE_PASS
    acts, _ = run({A: meta(A, sha="s9")}, [], {A: Link(A, "i1", "s1", T_OLD)})
    assert acts[A].kind == P.CREATE_VAULT


def test_rename_in_pass_relinks_vault_item():
    NEW = "personal/web/a.example"
    acts, _ = run({NEW: meta(NEW, sha="s1")}, [item("i1", A)], {A: Link(A, "i1", "s1", T_OLD)})
    assert acts[NEW].kind == P.RENAME_VAULT and acts[NEW].old_path == A
    assert A not in acts


def test_duplicates_and_unsupported_reported():
    card = {"id": "c1", "type": 3, "name": "visa", "folderId": None, "revisionDate": T_OLD}
    snap = P.Snapshot({A: meta(A)}, [item("i1", A), item("i2", A, rev=T_NEW), card], [],
                      FOLDERS, {A: Link(A, "i2", "s1", T_NEW)})
    actions = P.plan(snap, P.Options(), lambda p: "", lambda p: None)
    kinds = {(a.kind, a.item_id) for a in actions}
    assert kinds == {(P.MANUAL, "i1"), (P.SYNCED, "i2"), (P.SKIP, "c1")}


def test_metadata_only_never_decrypts():
    acts, reads = run({A: meta(A, sha="s2")}, [item("i1", A)], {A: Link(A, "i1", "s1", T_OLD)},
                      metadata_only=True)
    assert reads == [] and acts[A].kind == P.PUSH and acts[A].changed == ("?",)


def test_decrypt_error_is_isolated():
    def boom(path):
        raise RuntimeError("card not present")
    snap = P.Snapshot({A: meta(A, sha="s2")}, [item("i1", A)], [], FOLDERS,
                      {A: Link(A, "i1", "s1", T_OLD)})
    (a,) = P.plan(snap, P.Options(), boom, lambda p: None)
    assert a.kind == P.ERROR
