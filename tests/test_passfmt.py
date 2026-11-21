import random
import string

import pytest

import pass2vaultwarden as p2v
from pvw.passfmt import (
    Entry,
    classify,
    diff,
    parse_pass_text,
    render_pass_text,
    replace_password,
)

SAMPLES = [
    "s3cret\nlogin: alice\nurl: https://example.com\n",
    "s3cret\nuser: bob\nemail: bob@x.org\nwebsite: example.org\npin: 1234\n",
    "pw\nemail: me@x.org\notpauth://totp/x?secret=ABC\nSecurity question: blue\nfree text\n",
    "pw\nhttps://a.example\nhttps://b.example\nrecovery:\n  code1\n  code2\nnote line\n",
    "pw\n\n\nsome notes only\n",
    "only-a-password",
]


def p2v_row(path, text):
    rows, _, _ = p2v.parse_entry_to_rows(path, path, text.encode(), text, 1024, False, "/tmp")
    return rows[0]


@pytest.mark.parametrize("text", SAMPLES)
def test_matches_migration_parser(text):
    """Items created by pass2vaultwarden must compare equal to the pass entry."""
    path = "personal/http/example.com"
    row = p2v_row(path, text)
    e = parse_pass_text(path, text)
    assert e.password == row.login_password
    assert e.username == row.login_username
    assert e.totp == row.login_totp
    assert e.notes == row.notes
    assert e.uris[0] == row.login_uri
    expected_fields = [ln.split(": ", 1) for ln in row.fields.splitlines()]
    alt = [v for k, v in expected_fields if k.startswith("uri_alt_")]
    plain = [(k, v) for k, v in expected_fields if k != "pass_entry" and not k.startswith("uri_alt_")]
    assert list(e.uris[1:]) == alt
    assert sorted(e.fields) == sorted(map(tuple, plain))


def test_classify_matches_migration():
    assert classify("-----BEGIN KEY-----\nabc\n-----END KEY-----\n") == "note"
    assert classify("\n\n") == "note"
    assert classify("x" * 2000) == "note"
    assert classify("pw\nlogin: a\n") == "login"


def _rand(rng, alphabet=string.ascii_letters + string.digits + "!@#$%^&*()-_ ", n=12):
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(1, n))).strip() or "x"


@pytest.mark.parametrize("seed", range(200))
def test_render_parse_round_trip(seed):
    rng = random.Random(seed)
    notes_pool = ["plain note", "Security question: blue", "  indented", "https://x.y/z",
                  "line with: colon", "", "notes: |", "multi\nline\nnote"]
    e = Entry(
        kind="login",
        password=rng.choice(["", _rand(rng), "pa ss:word", "http://not-a-url"]),
        username=rng.choice(["", "alice", "a@b.c"]),
        uris=tuple(rng.sample(["https://a.example", "http://10.0.0.1", "ssh://h"], rng.randint(0, 2))),
        totp=rng.choice(["", "JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=ABC"]),
        notes=rng.choice(notes_pool),
        fields=tuple((f"custom{i}", _rand(rng)) for i in range(rng.randint(0, 3))),
    )
    back = parse_pass_text("x/y", render_pass_text(e), kind="login", infer_uri=False)
    assert diff(e, back) == ()


def test_empty_password_with_custom_field():
    e = Entry("login", password="", fields=(("pin", "1234"),))
    back = parse_pass_text("x", render_pass_text(e), kind="login", infer_uri=False)
    assert back.password == "" and back.fields == (("pin", "1234"),)


def test_replace_password_keeps_formatting():
    text = "old\n# comment\nlogin:   alice\n"
    assert replace_password(text, "new") == "new\n# comment\nlogin:   alice\n"
    assert replace_password("\n\nold\nx: y\n", "new") == "\n\nnew\nx: y\n"


def test_diff_reports_names_only_and_canonicalizes():
    a = Entry("login", "p", "u", ("https://EXAMPLE.com/",), notes="n  \n")
    b = Entry("login", "p", "u ", ("https://example.com",), notes="n")
    assert diff(a, b) == ()
    assert diff(a, Entry("login", "q", "u", ("https://example.com",))) == ("password", "notes")


def test_entry_repr_hides_secrets():
    assert "hunter2" not in repr(Entry("login", password="hunter2"))
