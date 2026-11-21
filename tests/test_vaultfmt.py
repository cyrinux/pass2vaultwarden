import copy

from pvw.passfmt import Entry, diff
from pvw.vaultfmt import (
    entry_from_item,
    is_legacy_attachment,
    item_with_entry,
    item_with_link,
    link_of,
    new_item,
)


def login_item(**over):
    item = {
        "id": "i1", "type": 1, "name": "example.com", "folderId": "f1",
        "notes": None, "revisionDate": "2026-01-01T00:00:00.000Z",
        "fields": [
            {"name": "pass_entry", "value": "personal/http/example.com", "type": 0},
            {"name": "uri_alt_2", "value": "https://alt.example", "type": 0},
            {"name": "pin", "value": "1234", "type": 1},
            {"name": "linked", "value": None, "type": 3, "linkedId": 100},
        ],
        "login": {"username": "alice", "password": "old", "totp": None,
                  "uris": [{"match": 3, "uri": "https://example.com"}]},
        "passwordHistory": None,
    }
    item.update(over)
    return item


def test_entry_from_item_folds_alt_uris_and_skips_link():
    e = entry_from_item(login_item())
    assert e.uris == ("https://example.com", "https://alt.example")
    assert e.fields == (("pin", "1234"),)
    assert e.password == "old"


def test_item_with_entry_is_immutable_and_keeps_metadata():
    item = login_item()
    snapshot = copy.deepcopy(item)
    e = Entry("login", "new", "bob", ("https://example.com", "https://b.example"),
              fields=(("pin", "9999"), ("api token", "t")))
    out = item_with_entry(item, e)
    assert item == snapshot  # input untouched
    assert out["login"]["password"] == "new"
    assert out["login"]["uris"][0] == {"match": 3, "uri": "https://example.com"}
    assert out["passwordHistory"][0]["password"] == "old"
    types = {f["name"]: f["type"] for f in out["fields"]}
    assert types == {"pass_entry": 0, "linked": 3, "pin": 1, "api token": 1}
    assert diff(entry_from_item(out), e) == ()


def test_unchanged_password_adds_no_history():
    item = login_item()
    out = item_with_entry(item, entry_from_item(item))
    assert out["passwordHistory"] == []


def test_new_item_and_link():
    e = Entry("login", "pw", "u", ("https://x.example",))
    item = new_item(e, "personal/http/x.example", "fid")
    assert item["name"] == "x.example" and item["folderId"] == "fid"
    assert link_of(item) == "personal/http/x.example"
    note = new_item(Entry("note", notes="-----BEGIN X-----"), "a/key", None)
    assert note["type"] == 2 and note["notes"].startswith("-----BEGIN")
    relinked = item_with_link(login_item(), "new/path")
    assert link_of(relinked) == "new/path"
    assert sum(f["name"] == "pass_entry" for f in relinked["fields"]) == 1


def test_legacy_attachment_detection():
    assert is_legacy_attachment({"type": 2, "notes": "⚠️ Entrée traitée comme pièce jointe/x"})
    assert is_legacy_attachment({"type": 2, "notes": "", "attachments": [{}]})
    assert not is_legacy_attachment({"type": 2, "notes": "hello"})
