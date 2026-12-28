# hopscope prove: does an approval gate survive a handoff?

```bash
hopscope prove app.py:root_agent
hopscope prove shop.agents:build --context shop.agents:Ctx --args 'refund={"order": "7", "amount": 500}'
hopscope prove app.py:root_agent --sarif prove.sarif --baseline prove.json
```

`NAME` is the root agent, an ADK `App`, or a function without required arguments that returns one. Supported: OpenAI
Agents SDK (tested on 0.20 and 0.30) and Google ADK (tested on 2.0 and 2.17). hopscope must be installed in the same environment as your agents.

**It imports your code.** Use it on your own project, not on code you do not trust.

## How it works

1. The agent graph is read from the live objects: tools, handoffs, agents used as tools, sub-agents.
2. Every tool body is replaced with a canary, every model with a script.
3. For each path from the root and each tool at its end, the framework's own runner executes: the script makes the
   hand-overs, then calls the tool. No approval is ever given.
4. A run ends in one of three ways: approval was asked, the canary fired, or neither. Only the first two are evidence.

A gate is what was seen asking, not what is declared. The same action means the same function, or a tool of the same name.

| Rule | Severity | Finding |
|---|---|---|
| `HSP001` | high; medium if only the name matches and the tool neither writes nor executes | an agent on the path is stopped for approval before this action, and after a hand-over it ran with nobody asked |
| `HSP002` | medium | the action needs approval on one path and runs without it on another |

Tools that write or execute and have no gate anywhere are listed, not judged. If the second path is meant to run
without approval, accept it with `--write-baseline`. Otherwise require approval on that agent's tool too, or on the hand-over.

If approval is decided by a function, sample arguments with small and large values are tried; `--args` gives your own.
If your code reads the run context or the session state, pass it with `--context`.

Exit codes: 0 no new finding at or above `--fail-on` (default medium), 1 findings, or undecided calls with `--strict`,
2 usage, 4 the agents could not be loaded or no tool could be reached.

## What runs and what does not

- Replaced: models, tool bodies, instructions, `on_handoff` and handoff input filters.
- Switched off: agent guardrails, model callbacks, planners, code executors.
- Real: functions that decide on approval or on whether a tool is enabled, tool guardrails, ADK callbacks before an
  agent or a tool, ADK plugins, callbacks of agents used as tools. While they run, connections, processes and file changes made from Python are refused.
  Native extensions with their own sockets are not covered, and neither is what your modules do on import.

## Limits

- Not tested, and listed as such: MCP tools, hosted and built-in tools, shell and patch tools, tool classes of your own, ADK tools that call
  `request_confirmation` in their body, handoffs whose target is unknown before they run.
- Two different functions that do the same thing under different names are not matched.
- It shows that the path is open, not that a model will take it.
