# hopscope prove: which of your agents can act without asking?

```bash
hopscope prove .
hopscope prove app.py:root_agent
hopscope prove shop.agents:build --context shop.agents:Ctx --args 'refund={"order": "7", "amount": 500}'
hopscope prove app.py:root_agent --sarif prove.sarif --baseline prove.json
```

With a folder, hopscope finds the root agents in the source and proves each one in a process of its own. `NAME` is the root agent, an ADK `App`, or a function without required arguments that returns one. Supported: OpenAI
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
| `HSP003` | medium | the tool asks for approval, but the request never comes out of the run, so nobody can say yes and it never runs on this path |
| `HSP004` | high if it runs code, medium if it is hard to undo; low if the system asks nowhere, unless its code is seen running commands | the action ran and nobody was asked |

`HSP004` goes by the tool's name and description: money, messages, access, deletion, deployment, commands. It proves that the
action needs no approval, not that it should. The tool's own source is read too: the finding names the outside call it makes, and is low if
the code reaches nothing outside (a placeholder), the code seems to ask in its own way (`confirm`, `input`), or the description says read-only. Functions it hands on to are not followed. Accept what is meant to be free with `--write-baseline`. Other tools that write
are listed, not judged.

`HSP003` is seen in Google ADK (2.0 and 2.17) when a tool with `require_confirmation` belongs to an agent wrapped in `AgentTool`,
also with a resumable `App`. It fails closed: nothing runs without approval, but nothing runs with it either. ADK 2.0 returns an empty
answer, 2.17 an error text to the calling agent. Make that agent a sub-agent instead, or require confirmation on the calling
agent.

If the second path is meant to run
without approval, accept it with `--write-baseline`. Otherwise require approval on that agent's tool too, or on the hand-over.

If approval is decided by a function, sample arguments with small and large values are tried; `--args` gives your own.
If your code reads the run context or the session state, pass it with `--context`.

Exit codes: 0 no new finding at or above `--fail-on` (default medium), 1 findings, or undecided calls with `--strict`,
2 usage, 4 the agents could not be loaded or no tool could be reached.

## GitHub Action

```yaml
      - uses: actions/checkout@v5
      - uses: evkir/hopscope@main
        with:
          path: agents
          baseline: .hopscope.json
```

| Input | Default | |
|---|---|---|
| `path` | `.` | project folder, or one root agent `FILE.py:NAME` |
| `fail-on` | `medium` | `low`, `medium`, `high` or `none` |
| `baseline` | | accepted findings; write the file with the same `path`: `hopscope prove agents --write-baseline .hopscope.json` |
| `strict` | `false` | also fail when an agent did not load or a call could not be decided |
| `stand-ins` | `false` | see below; use it when the code wants variables or packages that CI does not have |
| `uv-args` | | more arguments for `uv run`: `--all-extras`, `--group agents`, `--python 3.12` |
| `python` | | an interpreter that already has your dependencies, for Poetry, conda or your own setup |
| `sarif`, `upload-sarif` | `hopscope-prove.sarif`, `false` | `true` sends it to code scanning and needs `security-events: write` |

Outputs: `exit-code`, `findings` (new ones, of any severity), `report` (path of the JSON report).

Dependencies are read from the nearest `pyproject.toml` with a `[project]` table or `requirements.txt`, from `path` up to the
root of the repository, into an environment of their own. An agent that does not load is a warning, not a failure, unless
`strict` is set; if nothing could be proved the step fails with 4. Linux and macOS runners.

The action imports the code of the pull request, like your tests do. Use it on `pull_request`, never on `pull_request_target`,
and give the job no secrets.

## Without the project's dependencies

`--stand-ins` replaces packages that are not installed, and environment variables the code insists on, with inert objects, and
lists them. Tool bodies do not run anyway, so agents usually load. A stand-in inside a function that decides on approval can
change its answer: check such a finding with the real packages installed.

Database sessions of SQLAlchemy are never used: they answer with stand-ins even if SQLAlchemy is installed.

With `--stand-ins`, `NAME` may also be a function that builds or starts agents, async or with arguments: it is called with
stand-in arguments, without side effects, and stopped when it returns an agent or is about to run one.

`--isolated` stops refusing files, processes and connections to your callbacks, so that callbacks which keep an audit file or a
database work. Use it only in a throwaway container without network, as `scripts/survey/run.sh` does.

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
- To grade an action, prove reads the tool's own function and the helpers it calls in the same file, up to four deep. Code in other
  files is named, not followed. A question the tool puts itself, such as `input()`, is guessed from the names of calls.
- It shows that the path is open, not that a model will take it.
