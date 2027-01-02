# hopscope scan: first look at a live A2A agent

```bash
hopscope scan http://localhost:10001 http://localhost:10002
hopscope scan https://agent.example.com --allow-remote --sarif scan.sarif
```

For each agent it reads the AgentCard and sends one request without a credential: `GetTask` (A2A 1.x) or
`tasks/get` (0.3) for a random id. That starts no work and reaches no model. `401`/`403` means callers are checked;
"task not found" means the request was accepted. `--card-only` skips the request.

| Rule | Severity | Finding |
|---|---|---|
| `HSS001` | by what the card mentions | the agent answered without a credential |
| `HSS002` | high | the card gives instructions to the model that reads it |
| `HSS003` | high | the card declares authentication, the agent answered without it |
| `HSS004` | up to medium | no authentication declared, and the endpoint could not be shown to require it |
| `HSS005` | medium | the card sends callers to an `http://` address outside this machine |

`HSS001` is high when the card mentions execution, secrets, money, data stores or infrastructure, medium for personal
data, messaging, code, files or bookings, low otherwise. The phrase that decided it is printed. This is keyword
matching: a card that stays silent about a power is not evidence that the agent lacks it.

An open `tasks/get` shows that the endpoint does not check callers there. An agent may still check them later, inside
its own code. Only JSON-RPC interfaces on the host the card came from are asked.

Exit codes: 0 nothing at or above `--fail-on` (default high), 1 a finding, 2 usage, 4 no agent could be read.
Hosts other than loopback, `.localhost` and `.test` need `--allow-remote`: use it only where you are authorised.

# hopscope scan-cross-tenant: does a narrowed token still mutate another team's agent?

```bash
hopscope scan-cross-tenant --gateway http://127.0.0.1:4444 --token a="$TOKEN_A" --token b="$TOKEN_B"
```

A different modality from the scan above. That one reads cards and asks an agent one question. This one
talks to a gateway's management API with tokens the operator already holds, and it writes: each probe asks
the gateway to set a field to the value that field already holds, so a probe that succeeds changes nothing.
Give at least two tokens, one per tenant.

Only `update` (`PUT /v1/a2a/{id}`) is probed. `state`, `toggle` and `delete` are not: a delete against a
gateway that ignores scope would destroy another team's agent, which needs an agent the scan created for
that purpose.

The team scope of each token is read from its own `teams` claim, without verifying the signature — the token
is yours, and the claim is read only to learn which scope was asked of the gateway. `--teams LABEL=id,id`
overrides it. A token never appears in the report, in the JSON or in a log.

## The verdict is differential, not a reading of the gateway's words

A gateway refuses a narrowed token for several unrelated reasons under one message. In ContextForge 1.1.3
`middleware/token_scoping.py` raises the token-scope `403` with `_ACCESS_DENIED_MSG`, imported from
`middleware/rbac` and shared with the RBAC refusal, the `scopes` check and the IP restriction, so a `403`
cannot be attributed to a layer by its text.

Each token is therefore first asked to mutate an agent inside its own scope. Only a token that passes that
control says anything about an agent outside it.

| control, inside the scope | probe, outside the scope | verdict |
|---|---|---|
| 2xx | 2xx | `HSS006`, high |
| 2xx | refused | clean |
| refused | not sent | inconclusive |

An inconclusive probe is not a clean result. It never reached the scope gate: permission or ownership
stopped it first and the gateway said nothing about scope at all. Reading such a refusal as "no finding" is
how this class of bug stays hidden, so the count is printed and named.

## Shown on a real CVE

CVE-2026-156321, IBM ContextForge MCP Gateway: the A2A mutation routes ignore the token's team scope, up to
1.1.2, fixed in 1.1.3 by commit `a784f4ea9`. Two platform-admin tokens, each narrowed to one team, against a
local build of each version, same command:

    1.1.2   2 findings, 0 clean, 0 inconclusive   exit 1
    1.1.3   0 findings, 2 clean, 0 inconclusive   exit 0

Reaching the scope layer at all needs a caller the earlier gates let through, which on this gateway means a
platform admin whose token was narrowed — the advisory's own case. A pair of plain tenant tokens is stopped
at permission or ownership and reads as inconclusive. That is the honest answer rather than a weakness in the
finding: a narrowed token is meant to bind.

Exit codes: 0 nothing at or above `--fail-on` (default high), 1 a finding, 2 usage. Hosts other than loopback,
`.localhost` and `.test` need `--allow-remote`. This scan writes to a gateway's agents: run it against your own
instance, or where you hold written authorisation.

## Profiles

The cross-tenant scan is one oracle over many products. `--profile` picks whose routes it speaks.

```bash
hopscope scan-cross-tenant --profile paperclip --gateway http://127.0.0.1:3100 \
  --token att="better-auth.session_token=..." --token vic="better-auth.session_token=..." \
  --scope att=<company-a> --scope vic=<company-b> --allow-create
```

Each credential must be able to perform the probed operation inside its own tenant, because that is
the positive control. On Paperclip that means the `agents:create` permission; without it every probe
is inconclusive, which is honest but is not a clean result.

`--allow-create` is required by a profile whose probe creates something. The scan revokes what it
made, and says so loudly if it could not.

`contextforge-a2a` covers a second bug in the same product, CVE-2026-133123. An A2A tool names the
agent it speaks for in its annotations, and rewriting that name points the tool at another team's
agent.

```bash
hopscope scan-cross-tenant --profile contextforge-a2a --gateway http://127.0.0.1:4444 \
  --token att=<jwt-team-a> --token vic=<jwt-team-b> --allow-rebind
```

Here the positive control is the same write carrying the binding the tool already holds, not a
rebind to another agent of the credential's own team. 1.1.3 forbids changing the binding at all, so
a control that changed it would fail on a patched gateway and every probe would come back
inconclusive. The call that follows a successful rebind is the impact, and its arguments come from
the tool's own input schema, because a call that leaves a required field out is refused for being
malformed, and that refusal says nothing about who may reach the agent.

`--allow-rebind` is required by a profile whose probe rewrites one of the caller's own tools. The
scan restores the binding afterwards, reading the original from the product's own link between an
agent and its tool, and says so loudly if it could not. A tool that already points at another
team's agent is reported instead of probed, because rewriting it would change nothing.
