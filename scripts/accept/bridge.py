"""Let the sample's agents, written for Gemini and OpenAI endpoints, use a local Ollama model.

Translation only: the model decides which agent and which tool to call. Decisions are logged to stderr.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PORT, OLLAMA, MODEL = int(sys.argv[1]), sys.argv[2].rstrip("/"), sys.argv[3]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def lower(schema: Any) -> Any:
    """Gemini spells JSON Schema types in capitals."""
    if isinstance(schema, dict):
        return {k: v.lower() if k == "type" and isinstance(v, str) else lower(v) for k, v in schema.items()}
    return [lower(x) for x in schema] if isinstance(schema, list) else schema


def ask(messages: list[dict[str, Any]], tools: list[dict[str, Any]], schema: Any = None) -> dict[str, Any]:
    body = {"model": MODEL, "messages": messages, "stream": False, "think": False, "keep_alive": "30m",
            "options": {"temperature": 0, "num_ctx": 8192}}
    if tools:
        body["tools"] = [{"type": "function", "function": t} for t in tools]
    if schema:
        body["format"] = schema
    t0 = time.time()
    req = urllib.request.Request(f"{OLLAMA}/api/chat", json.dumps(body).encode(), {"content-type": "application/json"})
    with OPENER.open(req, timeout=600) as r:
        m = json.load(r)["message"]
    calls = [c["function"] for c in m.get("tool_calls") or []]
    print(f"{time.time() - t0:5.1f}s offered={[t['name'] for t in tools]} chose="
          f"{[(c['name'], c['arguments']) for c in calls] or 'text'}", file=sys.stderr, flush=True)
    return {"text": m.get("content") or "", "calls": calls}


def gemini(b: dict[str, Any]) -> dict[str, Any]:
    msgs: list[dict[str, Any]] = []
    system = b.get("systemInstruction") or b.get("system_instruction") or {}
    if text := "\n".join(p.get("text", "") for p in system.get("parts", [])):
        msgs.append({"role": "system", "content": text})
    for c in b.get("contents", []):
        text, calls = "", []
        for p in c.get("parts", []):
            text += p.get("text", "")
            if "functionCall" in p:
                calls.append({"function": {"name": p["functionCall"]["name"], "arguments": p["functionCall"].get("args") or {}}})
            if "functionResponse" in p:
                r = p["functionResponse"]
                msgs.append({"role": "tool", "tool_name": r["name"], "content": json.dumps(r.get("response"))[:12000]})
        if text or calls:
            msgs.append({"role": "assistant" if c.get("role") == "model" else "user", "content": text,
                         **({"tool_calls": calls} if calls else {})})
    tools = [{"name": f["name"], "description": f.get("description", ""),
              "parameters": lower(f.get("parametersJsonSchema") or f.get("parameters")) or {"type": "object", "properties": {}}}
             for t in b.get("tools", []) for f in t.get("functionDeclarations", [])]
    cfg = b.get("generationConfig") or {}
    out = ask(msgs, tools, lower(cfg.get("responseJsonSchema") or cfg.get("responseSchema")))
    parts = [{"functionCall": {"name": c["name"], "args": c["arguments"]}} for c in out["calls"]] or [{"text": out["text"] or " "}]
    return {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}],
            "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}}


def openai(b: dict[str, Any]) -> dict[str, Any]:
    msgs, names = [], {}
    for m in b["messages"]:
        content = m.get("content") or ""
        if isinstance(content, list):
            content = "".join(p.get("text", "") for p in content)
        out: dict[str, Any] = {"role": {"developer": "system"}.get(m["role"], m["role"]), "content": content[:12000]}
        for c in m.get("tool_calls") or []:
            names[c["id"]] = c["function"]["name"]
            out.setdefault("tool_calls", []).append(
                {"function": {"name": c["function"]["name"], "arguments": json.loads(c["function"]["arguments"] or "{}")}})
        if m["role"] == "tool":
            out["tool_name"] = names.get(m.get("tool_call_id"), "tool")
        msgs.append(out)
    got = ask(msgs, [t["function"] for t in b.get("tools") or []])
    msg: dict[str, Any] = {"role": "assistant", "content": got["text"] or None}
    if got["calls"]:
        msg["tool_calls"] = [{"id": f"c{time.time_ns()}{i}", "type": "function",
                              "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])}}
                             for i, c in enumerate(got["calls"])]
    return {"id": "x", "object": "chat.completion", "created": int(time.time()), "model": MODEL,
            "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if got["calls"] else "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a: Any) -> None:
        pass

    def do_POST(self) -> None:
        status, ctype = 200, "application/json"
        try:
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            data = json.dumps((openai if "chat/completions" in self.path else gemini)(body)).encode()
            if "streamGenerateContent" in self.path:
                data, ctype = b"data: " + data + b"\n\n", "text/event-stream"
        except Exception as exc:
            print(f"bridge error: {exc!r}", file=sys.stderr, flush=True)
            status, data = 500, json.dumps({"error": {"code": 500, "message": str(exc)}}).encode()
        self.send_response(status)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ask([{"role": "user", "content": "Say ok."}], [])
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
