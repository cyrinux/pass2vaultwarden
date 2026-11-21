#!/usr/bin/env python3
"""Minimal stand-in for the `bw` CLI, backed by a JSON file ($FAKE_BW_DB)."""

import base64
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

DB = os.environ["FAKE_BW_DB"]


def load():
    with open(DB) as f:
        return json.load(f)


def save(db):
    with open(DB, "w") as f:
        json.dump(db, f)


def stamp(db):
    db["clock"] = db.get("clock", 0) + 1
    t = datetime(2027, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=db["clock"])
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def stdin_json():
    return json.loads(base64.b64decode(sys.stdin.read()))


def out(obj):
    print(json.dumps(obj))


def main(argv):
    args = [a for a in argv if not a.startswith("--") or a == "--trash"]
    db = load()
    cmd = args[:2]
    if args[:1] == ["status"]:
        return out({"serverUrl": "https://vault.test", "userId": "u-1", "status": "unlocked"})
    if args[:1] == ["sync"]:
        return
    if cmd == ["list", "items"]:
        return out(db["trash"] if "--trash" in args else db["items"])
    if cmd == ["list", "folders"]:
        return out(db["folders"])
    if cmd == ["create", "folder"]:
        folder = {"id": str(uuid.uuid4()), "name": stdin_json()["name"]}
        db["folders"].append(folder)
        save(db)
        return out(folder)
    if cmd == ["create", "item"]:
        item = {**stdin_json(), "id": str(uuid.uuid4()), "revisionDate": stamp(db)}
        db["items"].append(item)
        save(db)
        return out(item)
    if cmd == ["edit", "item"]:
        item = {**stdin_json(), "id": args[2], "revisionDate": stamp(db)}
        db["items"] = [item if i["id"] == args[2] else i for i in db["items"]]
        save(db)
        return out(item)
    if cmd == ["delete", "item"]:
        gone = [i for i in db["items"] if i["id"] == args[2]]
        db["items"] = [i for i in db["items"] if i["id"] != args[2]]
        db["trash"] += [{**i, "deletedDate": stamp(db)} for i in gone]
        save(db)
        return
    if cmd == ["delete", "folder"]:
        db["folders"] = [f for f in db["folders"] if f["id"] != args[2]]
        save(db)
        return
    print(f"fake bw: unsupported {argv}", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
