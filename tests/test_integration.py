"""End-to-end: real `pass` + throwaway GPG key, fake `bw` CLI."""

import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

from pvw import state
from pvw.cli import main

pytestmark = pytest.mark.skipif(not (shutil.which("pass") and shutil.which("gpg")),
                                reason="needs pass and gpg")
HERE = os.path.dirname(__file__)


@pytest.fixture
def env(monkeypatch, tmp_path):
    gnupg = tempfile.mkdtemp(prefix="pvwg")  # short path for the agent socket
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "bw"
    wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} {HERE}/fake_bw.py \"$@\"\n")
    wrapper.chmod(0o755)
    db = tmp_path / "bw.json"
    db.write_text(json.dumps({"items": [], "folders": [], "trash": []}))
    store = tmp_path / "store"
    gitcfg = tmp_path / "gitconfig"
    gitcfg.write_text("[user]\n name = t\n email = t@example.invalid\n[init]\n defaultBranch = main\n")
    for k, v in {"GNUPGHOME": gnupg, "PASSWORD_STORE_DIR": str(store), "FAKE_BW_DB": str(db),
                 "PATH": f"{bindir}:{os.environ['PATH']}", "BW_SESSION": "fake",
                 "GIT_CONFIG_GLOBAL": str(gitcfg), "XDG_STATE_HOME": str(tmp_path / "state"),
                 "PASSWORD_STORE_ENABLE_EXTENSIONS": "false"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("PASSWORD_STORE_KEY", raising=False)
    subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-gen-key", "pvw test <t@example.invalid>", "default", "default",
                    "never"], check=True, capture_output=True)
    subprocess.run(["pass", "init", "t@example.invalid"], check=True, capture_output=True)
    subprocess.run(["pass", "git", "init"], check=True, capture_output=True)
    yield {"db": db, "store": store}
    subprocess.run(["gpgconf", "--kill", "all"], env={**os.environ, "GNUPGHOME": gnupg})
    shutil.rmtree(gnupg, ignore_errors=True)


def pass_insert(path, text):
    subprocess.run(["pass", "insert", "-m", "-f", path], input=text.encode(), check=True,
                   capture_output=True)


def pass_show(path):
    return subprocess.run(["pass", "show", path], check=True, capture_output=True).stdout.decode()


def vault(env):
    return json.loads(env["db"].read_text())


def by_name(env, name):
    return next(i for i in vault(env)["items"] if i["name"] == name)


def edit_vault(env, name, **login):
    db = vault(env)
    for i in db["items"]:
        if i["name"] == name:
            i["login"].update(login)
            i["revisionDate"] = "2099-01-01T00:00:00.000Z"
    env["db"].write_text(json.dumps(db))


def sync(*extra):
    return main(["sync", "--apply", "--yes", *extra])


def test_full_cycle(env, capsys):
    pass_insert("personal/http/example.com", "hunter2\nlogin: alice\n")
    pass_insert("personal/key", "-----BEGIN KEY-----\nabc\n-----END KEY-----\n")
    assert sync() == 0
    item = by_name(env, "example.com")
    assert item["login"]["password"] == "hunter2" and item["login"]["username"] == "alice"
    assert by_name(env, "key")["type"] == 2
    assert main(["sync", "--check"]) == 0  # converged

    # pass -> vault
    pass_insert("personal/http/example.com", "newpass\nlogin: alice\n")
    assert sync() == 0
    item = by_name(env, "example.com")
    assert item["login"]["password"] == "newpass"
    assert item["passwordHistory"][0]["password"] == "hunter2"

    # vault -> pass, keeps the rest of the file
    pass_insert("personal/http/example.com", "newpass\nlogin: alice\n# my comment\n")
    assert sync() == 0
    edit_vault(env, "example.com", password="fromvault")
    assert sync() == 0
    assert pass_show("personal/http/example.com") == "fromvault\nlogin: alice\n# my comment\n"

    # vault-only item lands in pass and gets linked
    db = vault(env)
    db["items"].append({"id": "v1", "type": 1, "name": "new.example", "folderId": None,
                        "revisionDate": "2099-01-01T00:00:00.000Z", "notes": "hello",
                        "fields": [], "login": {"username": "bob", "password": "pw",
                                                "uris": [{"uri": "https://new.example"}]}})
    env["db"].write_text(json.dumps(db))
    assert sync() == 0
    assert pass_show("new.example").startswith("pw\nlogin: bob\nurl: https://new.example\n")
    assert main(["sync", "--check"]) == 0

    # deletion needs --allow-delete
    subprocess.run(["pass", "rm", "-f", "new.example"], check=True, capture_output=True)
    assert sync() == 0
    assert any(i["name"] == "new.example" for i in vault(env)["items"])
    assert sync("--allow-delete") == 0
    assert not any(i["name"] == "new.example" for i in vault(env)["items"])

    # rename in pass relinks the same vault item
    old_id = by_name(env, "example.com")["id"]
    subprocess.run(["pass", "mv", "personal/http/example.com", "personal/web/example.com"],
                   check=True, capture_output=True)
    assert sync() == 0
    moved = by_name(env, "example.com")
    assert moved["id"] == old_id
    assert any(f["value"] == "personal/web/example.com" for f in moved["fields"])
    assert main(["sync", "--check"]) == 0

    out = capsys.readouterr()
    for secret in ("hunter2", "newpass", "fromvault"):
        assert secret not in out.out + out.err


def test_organize_with_pass_mirror(env, tmp_path, capsys):
    pass_insert("personal/http/amazon.fr", "pw1\nlogin: a\n")
    pass_insert("personal/wifi/home", "pw2\n")
    assert sync() == 0
    plan = tmp_path / "plan.json"
    assert main(["organize", "--out", str(plan)]) == 0
    assert main(["organize", "--apply", str(plan), "--pass", "--yes", "--prune-empty-folders"]) == 0
    folders = {f["name"] for f in vault(env)["folders"]}
    assert {"Personal/Shopping", "Personal/Network"} <= folders
    assert "personal/http" not in folders
    assert pass_show("Personal/Shopping/amazon.fr").startswith("pw1")
    assert main(["sync", "--check"]) == 0  # state followed the moves: nothing to do
    links = state.load(state.default_state_path(str(env["store"]), "https://vault.test|u-1"))
    assert set(links) == {"Personal/Shopping/amazon.fr", "Personal/Network/home"}
    assert "pw1" not in capsys.readouterr().out


def test_conflict_newest_wins_on_first_run(env):
    pass_insert("personal/http/site.example", "passside\n")
    db = vault(env)
    db["items"].append({"id": "x", "type": 1, "name": "site.example", "folderId": None,
                        "revisionDate": "2000-01-01T00:00:00.000Z", "notes": None,
                        "fields": [{"name": "pass_entry", "value": "personal/http/site.example",
                                    "type": 0}],
                        "login": {"username": None, "password": "vaultside", "uris": []}})
    env["db"].write_text(json.dumps(db))
    assert sync() == 0  # default --prefer ask: unattended run skips the conflict
    assert by_name(env, "site.example")["login"]["password"] == "vaultside"
    assert sync("--prefer", "newest") == 0
    assert by_name(env, "site.example")["login"]["password"] == "passside"


def test_mass_delete_guard(env):
    for n in range(12):
        pass_insert(f"personal/http/s{n}.example", f"pw{n}\n")
    assert sync() == 0
    db = vault(env)
    db["items"] = []
    env["db"].write_text(json.dumps(db))
    assert sync("--allow-delete") == 1  # vault listing empty: refused
    assert pass_show("personal/http/s0.example") == "pw0\n"
