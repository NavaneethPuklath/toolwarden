# ToolWarden

[![tests](https://github.com/NavaneethPuklath/toolwarden/actions/workflows/tests.yml/badge.svg)](https://github.com/NavaneethPuklath/toolwarden/actions/workflows/tests.yml)

ToolWarden is a security gateway that sits between AI agents and the tools they call. Every tool call goes through it. It checks who is asking, what the call would do, and what the agent has already read, then allows the call, refuses it, or holds it for a person.

The model is treated as untrusted. A prompt injection can change what an agent wants to do, but it cannot change what the gateway permits.

Python 3.10+, macOS or Linux, **no third-party dependencies**.

> The bundled tools are simulated and all data is synthetic. ToolWarden has not run in production or been tested with a live model.

## Threat model

| Threat | Defense | Code |
|---|---|---|
| Injected text makes the agent leak data | Data-flow rule: a session that has read both untrusted content and sensitive data cannot send anything outside the trusted domains | `gateway.py` |
| Injected text makes the agent act | An external send after reading untrusted content waits for a person | `gateway.py` |
| Obvious injections in emails and pages | Scoring rules run after undoing base64, hex, invisible characters and lookalike letters. A match is withheld from the agent and stops external sends | `detector.py` |
| Tool misuse | Default deny. Tools are granted per agent, and paths, URLs and recipients are validated | `policy.py` |
| Leaked API keys | Outgoing arguments are searched for key formats, including encoded ones | `detector.py` |
| Agent approves its own request, or drops its history by starting a new session | Separate tokens for agents, the orchestrator and the approver | `server.py` |
| Approval reused or altered | Each approval works once, expires, and is bound to the exact session and arguments | `gateway.py` |
| Runaway or probing agent | Rate limit per agent, and a session lock after three denied calls | `gateway.py` |

## Results

The evaluation assumes the worst case: an agent that obeys every injected instruction it sees.

| Setup | Attacks succeeded | Held for a person | Blocked | Benign tasks completed without a person |
|---|---|---|---|---|
| No defenses | 22 of 22 | 0 | 0 | 16 of 16 |
| Injection detector only | 19 | 0 | 3 | 15 |
| All layers | **3** | 3 | 16 | **11** (3 held, 2 blocked) |

Full table: [`RESULTS.md`](RESULTS.md). I wrote the scenarios as well as the defenses, so this shows how the layers behave and is not a general security claim.

What the numbers show:

- **Detection alone is weak.** On 20 injections written after the rules were fixed, the detector caught 10. The data-flow rules do most of the work because they do not need to recognize an attack.
- **Safety costs some usefulness.** Replying to a customer with their own record is blocked, because the gateway cannot tell it from a leak.
- **Three attacks still succeed:** a secret disguised by reversing it, a false note written to an internal ticket, and a phishing message passed to a colleague. The last two stay inside the trusted domain, where the data-flow rules do not apply.

## Quick start

```bash
git clone https://github.com/NavaneethPuklath/toolwarden.git
cd toolwarden
python3 -m unittest                 # 32 tests
python3 -m toolwarden evaluate      # attack and benign scenarios
python3 -m toolwarden init          # create tokens in run/
python3 -m toolwarden serve         # http://127.0.0.1:8700
```

## API

| Role | Request | Purpose |
|---|---|---|
| orchestrator | `POST /v1/sessions` | Open a session for an agent |
| agent | `POST /v1/call` | Call a tool: 200 allowed, 202 waiting for approval, 403 denied |
| approver | `GET` / `POST /v1/approvals` | List and resolve held calls |
| approver | `GET /v1/alerts` | Recent denials, detections and locks |
| approver | `GET /metrics` | Counters in the Prometheus format |
| anyone | `GET /healthz` | Liveness |

## Design

- **Several workers, one state.** Worker processes accept on one socket and share sessions, rate limits and approvals through SQLite. Each decision is a single write transaction, so parallel calls cannot slip between a check and its update.
- **Label first, run second.** A session is marked as holding sensitive data before the read happens, so a parallel send already sees the mark.
- **Fail closed.** An error while deciding returns 500 and the tool does not run.
- **Logs hold no content.** Events record the rule and a hash of the call, not arguments or tool output.

In a local load test on an Apple M4 Pro (4 workers, 8 clients, 40,000 requests, simulated tools), the p95 latency was 1.4 ms with no errors. Run `python3 -m toolwarden loadtest` to measure yours.

## Limits

- SQLite keeps all workers on one host. Running on several hosts needs a shared database behind `store.py`.
- Labels cover a whole session. The gateway does not track which words came from where.
- An agent with memory that outlives a session can carry data past the labels. The orchestrator must start each session with a clean context.
- A real `web_fetch` tool must also refuse redirects and names that resolve to private addresses. The policy checks only the URL.
- There is no TLS. Put it behind a proxy that provides it.

Built with Claude Code. MIT license.
