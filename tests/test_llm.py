import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pvw.llm import Hint, LLMError, Ollama

SEEN = []


class FakeOllama(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN.append(body)
        entries = [json.loads(l) for l in body["messages"][1]["content"].splitlines()[2:]]
        results = [{"idx": e["idx"], "category": "Shopping"} for e in entries]
        results.append({"idx": 999, "category": "Shopping"})  # unknown idx: ignored
        results.append({"idx": entries[0]["idx"], "category": "Nope"})  # invalid: ignored
        reply = {"message": {"content": json.dumps({"results": results})}}
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    srv = HTTPServer(("127.0.0.1", 0), FakeOllama)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_classify_sends_only_hints(server):
    SEEN.clear()
    llm = Ollama(server, "tiny")
    hints = [Hint(i, f"site{i}", f"site{i}.example", "personal/http") for i in range(30)]
    out = llm.classify(hints, ["Shopping", "Other"])
    assert out == {i: "Shopping" for i in range(30)}
    assert len(SEEN) == 2  # batched
    sent = json.dumps(SEEN)
    assert set(json.loads(SEEN[0]["messages"][1]["content"].splitlines()[2])) == {
        "idx", "name", "host", "folder"}
    assert "password" not in sent.lower().replace("password-manager", "")


def test_refuses_remote_host():
    with pytest.raises(LLMError):
        Ollama("http://8.8.8.8:11434")
