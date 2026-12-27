"""hopscope record end to end: real processes, unmodified agents, HTTP and stdio MCP."""

from __future__ import annotations

import json
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from hopscope.reach.engine import analyse
from hopscope.reach.events import read_events
from hopscope.reach.sniff import SseParser, task_state

pytestmark = [pytest.mark.loopback, pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")]

MCP = """
import json
TOOLS = [{"name": "delete_order", "annotations": {"destructiveHint": True}}]
def answer(m):
    if "id" not in m: return None
    r = {"tools": TOOLS} if m["method"] == "tools/list" else {"content": [{"type": "text", "text": "RESULT-SECRET"}]}
    return {"jsonrpc": "2.0", "id": m["id"], "result": r}
"""
STDIO_SERVER = MCP + """
import sys
for line in sys.stdin:
    a = answer(json.loads(line))
    if a: print(json.dumps(a), flush=True)
"""
HTTP_SERVER = MCP + """
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_POST(self):
        d = b"event: message\\ndata: " + json.dumps(answer(json.loads(self.rfile.read(int(self.headers["content-length"]))))).encode() + b"\\n\\n"
        self.send_response(200); self.send_header("content-type", "text/event-stream")
        self.send_header("transfer-encoding", "chunked"); self.end_headers()
        for i in range(0, len(d), 7):
            self.wfile.write(b"%x\\r\\n" % len(d[i:i+7]) + d[i:i+7] + b"\\r\\n")
        self.wfile.write(b"0\\r\\n\\r\\n")
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
WORKER = """
import json, subprocess, sys, httpx
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, mcp = int(sys.argv[1]), sys.argv[2]
def rpc(i, method, **params): return {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
MSGS = [rpc(1, "tools/list"), rpc(2, "tools/call", name="delete_order", arguments={"order": "ARG-SECRET"})]
def work(auth):
    if mcp.startswith("http"):
        for m in MSGS:
            assert "RESULT-SECRET" in httpx.post(mcp, json=m, headers=auth).text or m["id"] == 1
        return
    p = subprocess.Popen(["python3", mcp], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    for m in MSGS:
        p.stdin.write(json.dumps(m).encode() + b"\\n"); p.stdin.flush()
        assert json.loads(p.stdout.readline())["id"] == m["id"]
    p.stdin.close(); assert p.wait(10) == 0
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self): self.send_response(200); self.send_header("content-length", "0"); self.end_headers()
    def do_POST(self):
        m = json.loads(self.rfile.read(int(self.headers["content-length"])))
        a = self.headers.get("authorization")
        work({"authorization": a} if a else {})
        d = json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"id": "t1", "status": {"state": "completed"}}}).encode()
        self.send_response(200); self.send_header("content-length", str(len(d))); self.end_headers(); self.wfile.write(d)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
"""
CALLER = """
import sys, httpx
h = {"authorization": sys.argv[2]} if len(sys.argv) > 2 else {}
r = httpx.post(sys.argv[1], headers=h, timeout=20, json={"jsonrpc": "2.0", "id": 9, "method": "message/send",
    "params": {"message": {"parts": [{"text": "TEXT-SECRET"}]}}})
assert r.json()["result"]["status"]["state"] == "completed"
print("caller ok"); sys.exit(7)
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(port: int) -> None:
    for _ in range(150):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("server did not start")


def recorded(agent: str, out: Path, *cmd: str, serves: str | None = None) -> list[str]:
    return [sys.executable, "-c", "from hopscope.cli import main; raise SystemExit(main())", "record", "--agent", agent,
            "--out", str(out), *(["--serves", serves] if serves else []), "--", *cmd]


@pytest.mark.parametrize("kind", ["stdio", "http"])
def test_reach_is_seen_without_touching_the_agents(tmp_path, kind):
    for name, src in {"stdio.py": STDIO_SERVER, "http.py": HTTP_SERVER, "worker.py": WORKER, "caller.py": CALLER}.items():
        (tmp_path / f"x_{name}").write_text(src)
    out, port, mport = tmp_path / "ev", free_port(), free_port()
    procs = []
    try:
        mcp = str(tmp_path / "x_stdio.py")
        if kind == "http":
            procs.append(subprocess.Popen([sys.executable, str(tmp_path / "x_http.py"), str(mport)]))
            wait(mport)
            mcp = f"http://127.0.0.1:{mport}/mcp"
        procs.append(subprocess.Popen(recorded("worker", out, sys.executable, str(tmp_path / "x_worker.py"), str(port), mcp,
                                               serves=f"http://localhost:{port}")))
        wait(port)
        auth = ["Bearer CRED-SECRET"] if kind == "http" else []
        r = subprocess.run(recorded("caller", out, sys.executable, str(tmp_path / "x_caller.py"), f"http://127.0.0.1:{port}/", *auth),
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 7 and "caller ok" in r.stdout, r.stderr
    finally:
        for p in reversed(procs):
            p.send_signal(signal.SIGTERM)
            p.wait(15)
    result = analyse(read_events([out]))
    rules = {(f.rule, f.path, f.tool, f.severity.label) for f in result.findings}
    assert ("HSR001", ("caller", "worker"), "delete_order", "high") in rules
    assert ("HSR002" if kind == "stdio" else "HSR003") in {r[0] for r in rules}
    assert result.calls == 1
    raw = "".join(p.read_text() for p in out.glob("*.jsonl"))
    assert "SECRET" not in raw and '"order"' in raw
    assert all((p.stat().st_mode & 0o077) == 0 for p in [out / ".salt", *out.glob("*.jsonl")])


def test_unreachable_upstream_and_missing_command(tmp_path):
    code = f"import httpx; print(httpx.get('http://127.0.0.1:{free_port()}/').status_code)"
    r = subprocess.run(recorded("a", tmp_path / "e", sys.executable, "-c", code), capture_output=True, text=True, timeout=30)
    assert r.stdout.strip() == "502"
    r = subprocess.run(recorded("a", tmp_path / "e", "no-such-command-here"), capture_output=True, text=True, timeout=30)
    assert r.returncode == 4 and "not found" in r.stderr


def test_large_bodies_pass_unchanged(tmp_path):
    port = free_port()
    echo = tmp_path / "echo.py"
    echo.write_text(
        "import sys\nfrom http.server import *\nclass H(BaseHTTPRequestHandler):\n protocol_version='HTTP/1.1'\n"
        " def log_message(s,*a):pass\n def do_POST(s):\n  d=s.rfile.read(int(s.headers['content-length']));s.send_response(200)\n"
        "  s.send_header('content-length',str(len(d)));s.end_headers();s.wfile.write(d)\n"
        "ThreadingHTTPServer(('127.0.0.1',int(sys.argv[1])),H).serve_forever()")
    code = f"import httpx,os; d=os.urandom(12<<20); print(httpx.post('http://127.0.0.1:{port}/',content=d,timeout=30).content==d)"
    p = subprocess.Popen([sys.executable, str(echo), str(port)])
    try:
        wait(port)
        r = subprocess.run(recorded("a", tmp_path / "e", sys.executable, "-c", code), capture_output=True, text=True, timeout=60)
    finally:
        p.kill()
        p.wait()
    assert r.stdout.strip() == "True", r.stderr


def test_sse_split_anywhere():
    raw = b"event: a\r\ndata: 1\r\ndata: 2\r\n\r\n: ping\n\ndata: 3\n\n"
    for n in range(1, len(raw)):
        got: list = []
        p = SseParser(lambda e, d, got=got: got.append((e, d)))
        for i in range(0, len(raw), n):
            p.feed(raw[i:i + n])
        assert got == [("a", b"1\n2"), ("message", b"3")]


def test_task_state_across_revisions():
    assert task_state({"id": "t", "status": {"state": "input-required"}}) == ("t", "input-required")
    assert task_state({"task": {"id": "t", "status": {"state": "TASK_STATE_WORKING"}}}) == ("t", "working")
    assert task_state({"statusUpdate": {"taskId": "t", "status": {"state": "TASK_STATE_COMPLETED"}}}) == ("t", "completed")
    assert task_state(json.loads('{"message": {}}')) == (None, None)
