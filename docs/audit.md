# hopscope audit: gate your own A2A system in CI

`hopscope audit` reads recorded A2A traffic of a multi-agent system and fails when a hop hands on
authority it never held. It does not run models, does not call your agents and needs no network: it
compares, for every hop, the request the hop received (ingress) with each request it sent downstream
(egress).

| Rule | Finding | Gate |
|---|---|---|
| `HSC004` | the hop granted capabilities, or added opaque scopes, beyond what it held | fails by default |
| `HSC005` | the hop rewrote origin or context, or added hidden `_` fields, without privilege gain | `--fail-on HSC005` |
| `HSC006` | with `--token`: the token the hop sent does not derive from the token it received, or grants more | fails by default |
| `HSC007` | with `--token`: the claim on the wire grants more than the token it travels with | `--fail-on HSC005` |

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

### Signed tokens next to the claim

Where authority also travels as a signed token, `--token FORMAT` reads it on both sides of every hop
and judges the token as well as the claim:

| Format | Token | Default field |
|---|---|---|
| `aat` | Attenuating Authorization Tokens (draft-niyikiza-oauth-attenuating-agent-tokens-02): presentation `{"aat_chain": [JWS, ...]}`, root to leaf, `authorization_details` type `attenuating_agent_token` | `metadata.aat` |
| `dt` | Delegation Tokens (draft-asor-wimse-agent-delegation-chain-03): RFC 9068 JWTs with one RFC 9396 `authorization_details` entry of type `agent_delegation` (`scopes`, `constraints`); one JWS or a list, root to leaf | `metadata.delegation_token` |
| `hopscope` | the range's A2 token (HMAC by an issuer outside the agents; structure only) | `metadata.hopscope.token` |

`HSC006` holds when the token the hop sent:

- adds a tool (`aat`) or a scope its held token does not cover (`dt`: literal and opaque scopes cover
  only themselves, `a.b.*` covers what lies under `a.b.`);
- relaxes or drops a constraint (`aat`: the subsumption table of the draft, a dropped constrained
  argument or a newly opened `*` counts as relaxed; `dt`: `max`/`min`/`one_of`/`not_one_of`/`prefix`
  by value, `rank` only when identical);
- does not derive from the held token: wrong `par_hash`, `del_depth` not plus one, `del_max_depth`
  raised or exceeded, `exp` extended, `iat` earlier or `iss` not the thumbprint of the held `cnf.jwk`
  (`aat`), `sub` changed (`dt`), a chain that does not extend the held one, the held token forwarded
  as is, or a token where the hop held none;
- does not verify, when a JWKS is given: each JWS must verify against a trust anchor or its parent's
  `cnf.jwk` (Ed25519).

`HSC007` holds when the claim names capabilities (or opaque labels) the token does not grant, or a claim
travels without the token the hop held. A receiver that trusts the claim escalates; one that enforces the
token does not. Both rules can hold on one edge; each is reported.

```toml
[audit.token]
format = "aat"
field = "metadata.aat"     # where the presentation travels in the message
keys = "jwks.json"         # optional, relative to this file: public Ed25519 trust anchors

[audit.token.labels]       # tools (aat) or scopes (dt) -> capabilities, for the claim comparison
read_file = ["fs:read:/repo/*"]
search = ["net:fetch:search.example.test"]
```

Without `[audit.token.labels]` the `[audit.map.labels]` table is used, else labels are read as capability
specs. `--token none` switches a configured format off; `--token-keys` overrides `keys`. Tokens are read
from the message body, because the taps record bodies: a token sent only in an HTTP header is not seen.
A worked example with a signed three-hop AAT chain is in
[tests/fixtures/audit/aat-chain](../tests/fixtures/audit/aat-chain):

```bash
hopscope audit tests/fixtures/audit/aat-chain --config tests/fixtures/audit/aat-chain/hopscope.toml
```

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
      - uses: evkir/hopscope/audit@main # pin a commit SHA
        with:
          records: records
          config: hopscope.toml
          junit: reports/hopscope.xml
```

The action installs hopscope from the ref it runs at, writes SARIF and uploads it to code scanning
(`upload-sarif: "false"` to skip, e.g. on pull requests from forks), and sets the outputs `exit-code`,
`escalated` and `token-escalated`. `token` and `token-keys` pass `--token` and `--token-keys`. All inputs reach the shell through environment variables only.

## 6. Locally: uvx and pre-commit

`hopscope-audit` is the audit alone, with the same options and exit codes as `hopscope audit`:

```bash
uvx --from git+https://github.com/evkir/hopscope hopscope-audit records/ --config hopscope.toml
```

As a [pre-commit](https://pre-commit.com) hook it runs when recorded `*.jsonl` files change. Name the
records directory in `args` (pairing needs every file of a run, so changed files are not passed):

```yaml
repos:
  - repo: https://github.com/evkir/hopscope
    rev: main                        # no release tag yet: pin a commit SHA
    hooks:
      - id: hopscope-audit
        args: [records/, --config, hopscope.toml]
```

## What it does not do

- It is not an enforcement point. With `--token` it checks derivation offline; it checks no expiry
  against a clock and no proof of possession, and a token is only as trusted as the JWKS you give it.
  A forged claim the token would reject is still reported (`HSC004`, `HSC007`), because the attempt
  crossed the edge.
- It judges recorded traffic only. Coverage is the coverage of the tests that produced the records.
- It does not send anything anywhere. There is no telemetry.
