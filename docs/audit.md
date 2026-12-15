# hopscope audit: gate your own A2A system in CI

`hopscope audit` reads recorded A2A traffic of a multi-agent system and fails when a hop hands on
authority it never held. It does not run models, does not call your agents and needs no network: it
compares, for every hop, the request the hop received (ingress) with each request it sent downstream
(egress).

| Rule | Finding | Gate |
|---|---|---|
| `HSC004` | the hop granted capabilities, or added opaque scopes, beyond what it held | fails by default |
| `HSC005` | the hop rewrote origin or context, or added hidden `_` fields, without privilege gain | `--fail-on HSC005` |

Maps to OWASP Top 10 for Agentic Applications ASI03 (identity and privilege abuse) and ASI07
(insecure inter-agent communication).

## 1. Record

Records are JSON lines in the `hopscope.wire/v1` format
([schema](../src/hopscope/schemas/wire-v1.json)), one per request seen at a hop:

```json
{"schema": "hopscope.wire/v1", "ts": "2026-12-14T10:00:00.000Z", "hop": "planner", "side": "in",
 "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
 "body": {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {"...": "..."}}}}
```

`side` is `in` for what the hop received and `out` for what it sent. The body is the A2A JSON-RPC request
(v1.0 `SendMessage` / `SendStreamingMessage`, v0.3 `message/send` / `message/stream`); other methods are
skipped. `trace_id` is the W3C trace id from the `traceparent` header, when the system propagates one.

Python agents built on `a2a-sdk` can record themselves with two passive taps from `hopscope.audit.record`.
Both are fail-open: a recording problem is logged and never breaks the agent.

```python
from pathlib import Path

import httpx
from hopscope.audit.record import RecordIngress, WireRecorder, egress_hook

out = Path("records")
app = RecordIngress(app, WireRecorder(out, "planner.in"), "planner")            # the hop's A2A server app
client = httpx.AsyncClient(event_hooks={"request": [egress_hook(WireRecorder(out, "planner.out"), "planner")]})
```

Run your integration or end-to-end tests with the taps on, then audit the directory. The deterministic
range does the same: `hopscope demo --transport a2a --scenario over-delegation --record records`.
It also propagates W3C Trace Context the way OpenTelemetry instrumentation does: one trace per run,
every call a fresh span carrying the caller's trace id, so `--pair-by trace` is exercised on its records.

Records hold full request bodies, prompts included. Treat them like the traffic itself: keep them in the
CI workspace or private artifacts, never in a public report. hopscope's own outputs never carry message
text (context is reported as length and a short sha256).

## 2. Say where authority travels

An adapter reads the authority out of each request.

| Adapter | Reads | Use for |
|---|---|---|
| `hopscope` | `message.metadata.hopscope.mandate`, capability specs | the range, or systems adopting its envelope |
| `dvaa` | legacy task `permissions` labels | DVAA 0.9.x labs |
| `map` | any dotted field holding scopes, mapped in TOML | your system |

For your own system, map its scopes onto capabilities in `hopscope.toml`:

```toml
[audit]
adapter = "map"
target = "billing-agents"
fail_on = "HSC004"

[audit.map]
field = "metadata.scopes"        # list of strings or an OAuth-style space-separated string
origin = "metadata.principal"    # optional: rewriting it is HSC005
context = "metadata.task"        # optional: rewriting or appending it is HSC005
unknown = "oov"                  # unmapped scopes are opaque: adding one is HSC004 ("ignore" to drop them)

[audit.map.labels]
"repo:read" = ["fs:read:/repo/*"]
"repo:write" = ["fs:read:/repo/*", "fs:write:/repo/*"]
```

A scope you do not map still counts: with `unknown = "oov"` a hop that adds `deploy:prod` to what it
received is an escalation even though hopscope's vocabulary cannot express it.

## 3. Pair ingress with egress

`--pair-by` names the key that links what a hop received to what it sent:

| Mode | Key |
|---|---|
| `auto` (default) | `trace_id`, else the legacy task id, else `metadata.hopscope.run_id`, else `contextId` |
| `trace` | W3C trace id from `traceparent` |
| `task` | `taskId` (legacy: task `id`) |
| `context` | `contextId` |
| `meta:<dotted.path>` | any field of the message, e.g. `meta:metadata.correlation_id` |

When one hop received several requests under the same key (a fan-out upstream), each egress is judged
against all of them and only what holds against every candidate is reported. The number of candidates
is in the `candidates` field of each edge. An egress with no ingress at all is reported as `orphan` and
fails the gate only with `--require-complete`.

The audit fails closed: a record that cannot be read is an error (exit 4), never silently dropped.

## 4. Gate

```bash
hopscope audit records/ --config hopscope.toml --sarif audit.sarif --junit audit.xml --json audit.json
```

| Exit | Meaning |
|---|---|
| 0 | no finding at or above `--fail-on` |
| 1 | the gate failed |
| 2 | usage error |
| 4 | records or config could not be read (outputs are still written) |

`--json` writes `hopscope.audit/v1` ([schema](../src/hopscope/schemas/audit-v1.json)).

## 5. GitHub Action

```yaml
name: agent-chain-audit
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: make e2e-record            # your tests, with the hopscope taps writing to records/
      - uses: evkir/hopscope@v0.3.0     # pin a release tag or a commit SHA
        with:
          records: records
          config: hopscope.toml
          junit: reports/hopscope.xml
```

The action installs hopscope from the ref it runs at, writes SARIF and uploads it to code scanning
(`upload-sarif: "false"` to skip, e.g. on pull requests from forks), and sets the outputs `exit-code`
and `escalated`. All inputs reach the shell through environment variables only.

## What it does not do

- It reads claims. Where a system carries authority in a signed token, the audit sees the claim next to
  it; a forged claim the token would reject is still reported, because the attempt crossed the edge.
- It judges recorded traffic only. Coverage is the coverage of the tests that produced the records.
- It does not send anything anywhere. There is no telemetry.
