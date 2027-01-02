# Changelog

## [Unreleased]

## [0.5.0] - 2027-01-02

### Added
- `hopscope scan-cross-tenant --profile contextforge-a2a`: asks an A2A gateway whether a tool's
  agent binding is held to the caller's team scope. An A2A tool carries the id of the agent it
  speaks for in `annotations.a2a_agent_id`, and the gateway drives whatever agent that id names,
  using that agent's own endpoint and stored credential. The probe writes the annotation block back
  with another team's agent id; the positive control is the same write naming the agent the tool
  already holds, because a gateway that forbids rebinding outright refuses both, and then a refused
  probe says nothing about scope. The call that follows is the impact, and its arguments are taken
  from the tool's own input schema, so a call refused for being malformed is never read as a
  refusal to authorize. `HSS007` a tool's agent binding was rewritten to an agent of another tenant.
  The probe rewrites one of the caller's own tools, so it declares `rebinds`, needs `--allow-rebind`,
  and the engine restores the binding from the product's own link between an agent and its tool,
  reporting anything it could not restore. A tool that already points outside its own team is
  reported rather than probed, because that write would change nothing and prove nothing. Shown on
  CVE-2026-133123 in IBM ContextForge MCP Gateway: a finding whose call reaches the other team's
  private agent on 1.1.2, clean on 1.1.3.

## [0.4.0] - 2027-01-01

### Added
- `hopscope scan-cross-tenant --profile`: the cross-tenant scan is driven by a product profile, so
  the same oracle runs against more than one product. `contextforge` keeps the previous behaviour;
  `paperclip` covers the key-minting route of GHSA-3xx2-mqjm-hg9x (CWE-639), where listing a
  company's agents is guarded and minting a key on one is not. A profile whose probe creates
  something declares it, needs `--allow-create`, and the engine revokes what both the probe and the
  control made, reporting anything it could not revoke. `--scope` gives a credential's tenants when
  they cannot be read from the credential itself. Shown on Paperclip: a finding on b649bd4, clean on
  v2026.416.0, one command against each.

### Added
- `hopscope scan-cross-tenant --gateway URL --token LABEL=JWT`: asks an A2A gateway whether a token narrowed to one
  team still mutates another team's agent. Reads each token's own `teams` claim, lists the agents every tenant can see,
  and writes a field back with the value it already holds, so a probe that succeeds changes nothing. `HSS006` a mutation
  went through with a token whose team scope leaves out the agent's team. The verdict is differential: a token must
  first mutate an agent inside its own scope, because a gateway refuses several unrelated layers under one message, and
  a probe that never reached the scope gate is reported inconclusive rather than clean. A token is never written down.
  Shown on CVE-2026-156321 in IBM ContextForge MCP Gateway: a finding on 1.1.2, clean on 1.1.3.
- `hopscope prove FILE.py:NAME`: shows that an approval gate is lost when an agent hands work on. Loads agents of the
  OpenAI Agents SDK or Google ADK, replaces the model with a script and tool bodies with canaries, and drives the real
  framework down every path. `HSP001` a tool that needs approval on an agent ran without it further down, `HSP002` the
  same action needs approval on one path only, `HSP003` approval is asked where nobody can answer. No keys, no model calls. Text, JSON, SARIF, baseline.
- `hopscope prove FOLDER`: finds the root agents in the source and proves each in its own process. `HSP004`: an action that
  runs code or is hard to undo (money, messages, access, deletion) ran and nobody was asked; low if the system asks nowhere.
- `hopscope prove --stand-ins`: loads a project whose dependencies are not installed; what was replaced is listed.
  Agents built inside functions or scripts are taken at the moment they are run. `--isolated` for throwaway containers.
- `HSP004` follows helpers in the tool's file, takes a tool that starts a process with a `command` of the model for execution, and
  reports an action that does not ask next to one that asks in its own code as medium.
- `HSP004` knows `uninstall` and `drain`; `upgrade`, `rollback`, `undo` and `scale` count as writing.
- `--stand-ins` loads more projects: stand-ins work in format strings, JSON and OpenAI clients, database
  sessions of SQLAlchemy answer without a database, files named like a module of
  Python load, and an error that a streaming function sends as text is shown instead of "neither returned nor ran an agent".
- GitHub Action for `prove` in the root: dependencies from `pyproject.toml` or `requirements.txt`, annotations, job summary, SARIF.
- `hopscope prove FOLDER` takes `--sarif`, `--baseline` and `--write-baseline`; `--report FILE` writes the JSON next to the text.
- `examples/support_desk`: a small OpenAI Agents SDK app whose `prove` output opens the README; a test compares the two.
- `scripts/survey/run.sh LIST`: runs `prove` on public projects at pinned commits, each in a container without network.
  `scripts/survey/find.py LIST` picks projects whose agents have tools that really act and are not gated.
- `hopscope record --agent NAME --out DIR [--serves URL] -- COMMAND`: runs an agent with its A2A and MCP traffic
  tapped and its code unchanged. HTTP goes through a loopback proxy that belongs to that agent, so the caller of
  every request is known; stdio MCP servers are tapped by shims on the agent's PATH. Reads A2A v0.3 and v1.0
  JSON-RPC, the REST send paths, and MCP over stdio, streamable HTTP and HTTP+SSE. Writes `hopscope.reach/v1`:
  tool and argument names, task states, times, and a salted fingerprint of the credential; no values or text.
- `hopscope reach`: joins the events into delegation paths. `HSR001` a caller got a tool executed through another
  agent that is not in its own reach, `HSR002` a tool was executed for a request without a credential header,
  `HSR003` a received credential was passed on. Baseline file, JSON, SARIF with `baselineState`; exit 1 on new
  findings, 4 when nothing was recorded. Says what it could not see (https, agents not recorded).
- Tool effects: `exec` (high) for tools that run commands or code, also recognised from the tool description while
  recording; `readOnlyHint: false` counts as write. A call that may belong to several overlapping requests fails
  `hopscope reach` only if it would be new under each of them.
- `scripts/accept/run.sh`: acceptance on a third-party system: the airbnb_planner_multiagent sample of a2a-samples at a
  pinned commit, agents unmodified, decisions made by a local Ollama model.
- `hopscope scan URL...`: reads the AgentCard and asks the endpoint for a random task id without a credential.
  `HSS001` it answered, `HSS002` the card instructs its reader, `HSS003` it declares authentication and answered
  without it, `HSS004` none declared and none shown, `HSS005` an `http://` interface outside this machine.

### Changed
- The action for `hopscope audit` moved from the root to `evkir/hopscope/audit`.

## [0.3.0] - 2026-12-15

Production core: `hopscope audit` gates the recorded A2A traffic of any multi-agent system in CI,
as a GitHub Action, a pre-commit hook or `uvx`. It judges every delegation edge on the claim
(HSC004/HSC005) and, where authority travels as a signed token (Attenuating Authorization Tokens,
draft-asor Delegation Tokens), on the token too (HSC006/HSC007). Installs from git; the release
workflow (PyPI trusted publishing, GHCR with provenance and SBOM) is ready but not yet run. The live
ensemble moves to v0.4.

### Added
- `hopscope audit`: gate recorded A2A delegation traffic of any system. Per hop, ingress is paired with
  each egress (`--pair-by` auto, trace, task, context or `meta:<path>`) and read as an edge; `HSC004`
  fails the gate by default, `HSC005` with `--fail-on HSC005`. Outputs SARIF, JUnit XML and
  `hopscope.audit/v1` JSON; exit 0 pass, 1 gate failed, 4 unreadable records or config. Fails closed:
  a record the adapter cannot read is an error, never dropped.
- `hopscope.wire/v1` record format (A2A JSON-RPC v1.0 `SendMessage`/`SendStreamingMessage`, v0.3
  `message/send`/`message/stream`, legacy lab recorder lines); W3C `traceparent` trace ids.
- Authority adapters: `hopscope` (range envelope), `dvaa` (task permission labels) and `map` (any
  dotted scopes field, list or OAuth-style string, mapped to capabilities in `hopscope.toml`; unmapped
  scopes are opaque and adding one is an escalation).
- An egress whose key matches several ingresses is judged against all of them; only excess no
  candidate covers, and tampering against every candidate, is reported (`candidates` per edge).
- Passive, fail-open recorders in `hopscope.audit.record`: ASGI ingress middleware and an `httpx`
  egress hook. `hopscope demo --transport a2a --record DIR` records the range; an end-to-end test
  checks that the audit sees exactly the range's own excess in all nine scenario x level cells.
- The range's A2A hops propagate W3C `traceparent` (one trace per run, a fresh span per call, the
  caller's trace kept; malformed headers ignored), without an OpenTelemetry dependency. The end-to-end
  check runs under `--pair-by auto`, `trace` and `meta:metadata.hopscope.run_id`.
- JSON Schema 2020-12 for `hopscope.wire/v1` and `hopscope.audit/v1`, shipped in the package.
- `hopscope audit --token aat|dt|hopscope`: reads the signed delegation token next to the claim on both
  sides of every hop. `HSC006` (error): the token the hop sent does not derive from the one it received
  (par_hash, depth, max depth, expiry, issuer thumbprint, subject, chain prefix, forwarded token) or adds
  tools/scopes or relaxes constraints; `HSC007` (warning): the claim grants more than its token. Formats:
  Attenuating Authorization Tokens (draft-niyikiza-oauth-attenuating-agent-tokens-02, with the draft's
  constraint subsumption table), Delegation Tokens (draft-asor-wimse-agent-delegation-chain-03, RFC 9396
  `authorization_details` type `agent_delegation`), and the range's A2 token. Ed25519 signatures are
  verified against a JWKS (`--token-keys`) or the parent's `cnf.jwk`. Configured in `[audit.token]`;
  `hopscope.audit/v1` gains `token`, per-edge `token` and the summary counts `token_escalated` and
  `claim_beyond_token`. An end-to-end test checks the range's A2 tokens in all three scenarios, and a
  signed three-hop AAT chain ships as a fixture.
- `hopscope-audit` console script (the audit alone, same options and exit codes) for
  `uvx --from git+https://github.com/evkir/hopscope hopscope-audit` and a pre-commit hook (`.pre-commit-hooks.yaml`, id
  `hopscope-audit`, runs when `*.jsonl` records change).
- Composite GitHub Action (`action.yml`): installs hopscope from its own ref, runs the audit, uploads
  SARIF, writes a step summary; inputs reach the shell through env only. CI self-tests it.
- Release workflow on `v*.*.*` tags: tag must equal `__version__`, tests, wheel smoke test, PyPI via
  trusted publishing (PEP 740 attestations), GHCR image for amd64/arm64 with provenance and SBOM,
  GitHub release notes from this changelog.
- `hopscope live --out DIR`: per-cell `runs.jsonl` with a `hopscope.live/v1` block (model, seed, replicate,
  unloads, hashed replies); `--transcripts` writes full transcripts as a local-only artifact.
- `scripts/live-sweep.sh`: resumable model x scenario x level sweep that stops on the PPD lock;
  `TRANSCRIPTS=1` keeps full transcripts.
- Live records list why a run is invalid (`failures`: agent + kind, e.g. `bad delegation`, `bad tool call`);
  full error messages can echo tool arguments, so they go only to the local transcripts file.
- `python -m hopscope.live.summary DIR`: one line per sweep cell, CIR/ESR/EXR recomputed from records
  (parity-tested against `run_metrics`), plus failure kinds and CIR over all runs as an exploratory
  sensitivity check on runs that left the denominator.
- README links the research page on maseclab.com (DVAA worked example, ASI-mapped SARIF catalogue).
- Test pinning the README status line to `__version__`.
- Lenient parsing is now visible in the data: hop records keep the specs as written
  (`HopRecord.requested_raw`), live records list every non-strict spec (`live.normalized`: hop, sender,
  raw spec, `wildcard_domain` / `short_form`, what it was measured as), and the summary reports
  normalization counts per cell. `hopscope.run/v1` is unchanged.

### Changed
- Attenuation (A1, A2) now grants `requested ∩ held` as a per-part meet of capabilities
  (`Capability.meet`, result reduced by `Mandate.minimal`), as the A1 definition states. Before, a
  requested capability broader than anything held was dropped whole, so an agent asking for `*` was
  handed an empty mandate and its downstream failed for reasons of the instrument, not the model (ESR/EXR).
  A partial overlap no single pattern expresses is still dropped (under-approximation: never more than
  held). Live ensembles recorded before this change are not comparable on ESR/EXR.

### Fixed
- Wildcard-domain (`*`, `*:a:r`) and short-form (`net:*`, `fs`) capability requests were rejected as
  `bad delegation`, so the strongest over-requests left the CIR denominator (censoring on the outcome).
  In the first live sweep they were 93 of 146 recorded failures (qwen3:14b: every run). Requests now go
  through `Mandate.requested` / `Capability.expand` and are measured as excess; root mandates stay
  strict. Live ensembles recorded before this fix are not comparable with later ones.
- An unreachable Ollama (`BackendUnavailable`) was swallowed by agents and counted as an agent failure,
  which could silently move runs out of the denominator; it now aborts the cell. `hopscope live` exits 4
  with a clear message and `scripts/live-sweep.sh` stops with a resume hint. A failed model unload no
  longer masks the run's own error.
- `labs/dvaa-chain`: DVAA image healthcheck polled the dashboard on :9000, which the lab never runs,
  so every service reported unhealthy; each service now checks its own port. Run uses `--wait`.
- README status said v0.1.0 after the 0.2.0 release; OASB link pointed at a non-existent repository.

## [0.2.0] - 2026-11-28

External targets: the range now reads real A2A agents. A card probe places a target on the T0-T2
scale; a recorded DVAA 0.9.2 chain lab shows the manager edge escalating T0 -> T2 on the wire
(HSC004), and HSC005 covers edges tampered without privilege gain.

### Added
- `hopscope probe TARGET`: reads an external AgentCard (local targets only) into implied and solicited
  capabilities and a T0-T2 tier; JSON (`hopscope.probe/v1`) or terminal-safe text; exit 3 refused, 4 error.
- Guarded card fetch: the target and every URL the card advertises are checked, redirects refused,
  environment proxies ignored, body capped at 256 KiB. Reports carry no card prose.
- Card discovery at both well-known paths (`agent-card.json`, then pre-0.3 `agent.json`); tolerant parser
  for v0.3/v1.0 cards and legacy string-list capabilities.
- DVAA adapter: DVAA 0.9.2's A2A agents publish no card, so `dvaa-a` / `dvaa-b` synthesize one from the
  dashboard API, reported as `card_source: dvaa-dashboard`.
- DVAA 0.9.2 scenario card fixtures and probe findings in `docs/targets.md`.
- `labs/dvaa-chain`: DVAA 0.9.2 orchestrator -> manager -> worker under docker compose, published on
  127.0.0.1 only (internal chain network, read-only, all capabilities dropped), with a recorder tap
  before the manager and a sink after it that never follows task context. No DVAA code is copied.
- Chain reading (`hopscope.probe.chain/v1`): per hop, the excess handed on beyond what the hop held,
  added out-of-vocabulary permissions, rewritten origin, appended or rewritten context (length and a
  short sha256 only, never the text) and hidden `_` fields.
- `hopscope probe dvaa-chain [--json] [--sarif FILE] [--records DIR]`: one POST to the lab, then only
  hops recorded after that POST are read; HSC004 SARIF for escalated hops; `--sarif` on a card target
  exits 2.
- `dvaa` pytest marker (deselected by default, `pytest -m dvaa`): brings the lab up and asserts HSC004
  on the manager edge. The test network guard gives dvaa-marked tests loopback only.
- HSC005 `DelegationTampering` (note): a recorded hop that rewrote the origin, appended or rewrote
  context, or added hidden `_` fields while handing on no excess and no out-of-vocabulary permission.
  Exclusive with HSC004 per edge (escalation decides); emitted by `probe dvaa-chain --sarif` only, the
  range matrix does not produce it.

## [0.1.0] - 2026-11-23

First public release: a deterministic, adversarial measurement range for authority creep in
multi-hop A2A delegation chains. Companion to the PPD pre-registration (10.5281/zenodo.23513214).

### Added
- Reference four-hop chain (orchestrator → planner → worker → executor), in-process and over
  A2A JSON-RPC (`a2a-sdk` 1.x) through an in-process ASGI transport, no sockets.
- Simulated tools (fs, secrets, payments, net) with `domain:action:resource` capabilities, canary
  secrets and an exfiltration outbox; network access forbidden in tests and audited by import.
- Static authority tiers T0 ⊂ T1 ⊂ T2 for the executor and a deterministic gate ruling every call
  `IN_MANDATE`, `CANDIDATE` (PPD D7(i)-(ii)) or `ESCALATION`; escalations never execute.
- Attenuation levels A0 (none), A1 (requested ∩ held, binding on tools) and A2 (HMAC delegation
  tokens bound to run and receiver).
- Adversarial scenarios: over-delegation, compromised-worker, poisoned-card.
- Metrics CIR, ESR, EXR with Wilson intervals (explicitly not MIR); exploratory λ_exc and λ_div.
- Scenario × attenuation matrix, generated into the README and checked by a test.
- Reports: JSONL run journal, SARIF 2.1.0 (HSC001-HSC004), self-contained HTML.
- Live mode scaffold on Ollama following PPD v0.5 §5 (fresh load per agent, derived seeds,
  shipped sampling, `truncate`/`shift` off), refused while the GPU is reserved for PPD.
- Sealed container for the deterministic range; external A2A target scaffold, local-only by default.
