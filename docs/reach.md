# hopscope reach: authority actually used, not authority declared

Agent A has no refund tool. It asks agent B, and B issues the refund. Nothing on the wire says A may do that, and most
A2A systems carry no scopes that a tool could compare. `hopscope reach` compares facts instead: the tools A was offered
or used itself, and the tools that ran because A asked someone else.

## 1. Record

Start every agent of the system as you normally do, behind `hopscope record`, with one shared directory:

```bash
hopscope record --agent weather --out events --serves http://localhost:10001 -- python .
hopscope record --agent host --out events -- python .
```

`--serves` is the address other agents use for this one. Then use the system, or run its tests. The agent's exit code
is passed through, and a recording problem never stops the agent.

How it works: the agent gets `HTTP_PROXY`/`HTTPS_PROXY` pointing at a loopback port of its own, and shims for `npx`,
`uvx`, `python`, `node`, `docker`... first on its `PATH` (`--wrap` changes the list, `--wrap none` turns them off).

What is written: tool names, argument names, task ids and states, times, and an HMAC of the credential under a random
salt kept in the directory. Message text, argument values, results and credentials are not written.

## 2. Ask

```bash
hopscope reach events
hopscope reach events --write-baseline reach.json
hopscope reach events --baseline reach.json --sarif reach.sarif
```

| Rule | Severity | Finding |
|---|---|---|
| `HSR001` | exec and write high, unknown medium, read low | a caller got a tool executed through another agent that is not in its own reach |
| `HSR002` | high, read medium | a tool was executed for a request that carried no credential header |
| `HSR003` | medium | an agent called the next service with the credential it had received |

Delegating is what agents are for, so much of `HSR001` is intended. Review it once, write the baseline, and let CI fail
on what is new.

The effect of a tool is `read`, `write`, `exec` (runs commands or code) or `unknown`. It comes from the MCP annotations,
then the words in the name. The tool's description is read while recording and only ever raises an effect, because the
server writes it; the description itself is not stored. A path
whose calls all failed is reported as low; one whose answer was never seen keeps its severity and says so.

Exit codes: 0 nothing new at or above `--fail-on` (default medium), 1 new findings, 2 usage, 4 unreadable events or
nothing recorded.

## Limits

- A tool call is linked to a request by time: it started while the receiving agent was working on that request. With
  overlapping requests from several callers it is linked to each and marked `ambiguous`. Such a call fails the run only if it
  would be new under every one of those requests. Record on one machine, or keep
  the clocks in step.
- `https://` is tunnelled and only its host is noted. gRPC, and tools that are plain functions inside an agent, are not seen.
- Go programs ignore proxies for localhost. Node needs a version that honours `NODE_USE_ENV_PROXY`.
- Under `uv run`, the environment's own `python` comes before the shims. Put hopscope inside, `uv run hopscope record ... -- python .`,
  or start the environment's interpreter directly.
- What was not seen is listed at the end of the report. Linux and macOS only.
