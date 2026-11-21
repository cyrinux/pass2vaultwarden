import json

import pytest

from pvw import audit, organize
from pvw.categories import Config, categorize, load_config


@pytest.mark.parametrize("path,uris,expected", [
    ("personal/http/amazon.fr", [], "Shopping"),
    ("personal/http/www.root-me.org", [], "Cloud"),
    ("personal/ntfy/mailflow-max", [], "Homelab"),
    ("personal/Homebanking/whatever", [], "Banking"),
    ("work/lastpass/Velero Staging HMAC Key", [], "Infra"),
    ("personal/wifi/home", [], "Network"),
    ("personal/http/x", ["https://accounts.google.com"], None),
    ("personal/Trezor/pin", [], "Crypto"),
    ("personal/http/norwegian.com", [], "Travel"),
    ("personal/http/booking.com", [], "Travel"),  # 'ing' must not hit Banking
])
def test_rules(path, uris, expected):
    assert categorize(path, path.rsplit("/", 1)[-1], uris, Config()) == expected


def test_config_extra_rules_and_overrides(tmp_path):
    cfg_file = tmp_path / "organize.toml"
    cfg_file.write_text('default_scope = "Home"\n[extra_rules]\nHomelab = ["example.lan"]\n'
                        '[overrides]\n"personal/http/x" = "Media"\n')
    cfg = load_config(str(cfg_file))
    assert categorize("personal/http/nas.example.lan", "nas.example.lan", [], cfg) == "Homelab"
    assert categorize("personal/http/x", "x", [], cfg) == "Media"
    assert cfg.default_scope == "Home"


def items():
    return [
        {"id": "1", "type": 1, "name": " www.amazon.fr ", "folderId": "f1",
         "fields": [{"name": "pass_entry", "value": "personal/http/www.amazon.fr"}],
         "login": {"password": "Very-Long-Unique-Passphrase-42", "username": "a",
                   "uris": [{"uri": "https://www.amazon.fr"}]}},
        {"id": "2", "type": 1, "name": "amazon dup", "folderId": "f1", "fields": [],
         "login": {"password": "123456", "username": "A",
                   "uris": [{"uri": "http://amazon.fr/login"}]}},
        {"id": "3", "type": 1, "name": "router", "folderId": None, "fields": [],
         "login": {"password": "123456", "username": "", "uris": []}},
        {"id": "4", "type": 3, "name": "card", "folderId": None},
    ]


def test_suggest_and_plan_file_round_trip(tmp_path):
    moves = organize.suggest(items(), {"f1": "personal/http", "f2": "old/empty"}, Config())
    by_id = {m.item_id: m for m in moves}
    assert set(by_id) == {"1", "2", "3"}
    assert by_id["1"].new_folder == "Personal/Shopping" and by_id["1"].new_name == "amazon.fr"
    plan = tmp_path / "plan.json"
    organize.write_plan(str(plan), moves)
    assert oct(plan.stat().st_mode & 0o777) == "0o600"
    assert organize.read_plan(str(plan)) == moves
    raw = json.loads(plan.read_text())
    raw["moves"][0]["new_name"] = ""
    plan.write_text(json.dumps(raw))
    with pytest.raises(ValueError):
        organize.read_plan(str(plan))


def test_audit_report_has_names_only():
    rep = audit.run(items(), {"f1": "personal/http", "f2": "old/empty"})
    assert rep.reused == [["personal/http/amazon dup", "router"]]
    assert {loc for loc, _ in rep.weak} == {"personal/http/amazon dup", "router"}
    assert rep.duplicates == [["personal/http/ www.amazon.fr ", "personal/http/amazon dup"]]
    assert rep.insecure_uri == ["personal/http/amazon dup"]
    assert rep.no_uri == ["router"]
    assert rep.empty_folders == ["old/empty"]
    assert "123456" not in json.dumps(rep.__dict__)


def test_empty_folders_keeps_parents():
    folders = {"a": "Personal", "b": "Personal/Shopping", "c": "Old"}
    used = [{"folderId": "b"}]
    assert organize.empty_folders(used, folders) == {"c": "Old"}
