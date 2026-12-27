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
