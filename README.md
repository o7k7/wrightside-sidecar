# Stoplog

A transparent reverse proxy that enforces security policy on LLM API traffic — drop it between your AI agent and OpenAI or Anthropic with a single env var change, no code modifications required.

```
agent  →  OPENAI_BASE_URL=http://localhost:8888  →  Stoplog  →  api.openai.com
```

Runs synchronous, rule-based detection in the request/response path with an 8 ms budget, then forwards to the real provider unmodified regardless of the result (unless you opt into fail-closed per finding type). Zero third-party Go dependencies. Single static binary.

---

## What it detects (Tier 1)

All checks run in-process — no network call, no data leaves your environment.

| Finding | What triggers it | Env var to configure |
|---|---|---|
| `unauthorized_tool` | Tool call not in allowlist | `TOOL_ALLOWLIST` |
| `shell_metacharacters` | In a tool that runs commands: any of `` ; & \| ` $ ( ) { } < > `` in an argument. In any other tool: an argument that tries to start a command (`; rm …`, `\| sh`, `$(curl …)`, `/dev/tcp/`) | `SHELL_TOOLS` |
| `path_traversal` | `../`, `/etc/passwd`, `/etc/shadow` in arguments | — |
| `suspicious_url` | URL in arguments whose host isn't on the domain allowlist | `ALLOWED_DOMAINS` |
| `recursive_loop` | Same tool+args hash appears ≥ N times in the last 20 calls | `LOOP_THRESHOLD` |
| `subagent_fanout_explosion` | Parent session spawns more than N child sessions | `MAX_FANOUT` |
| `token_budget_exceeded` | Session's cumulative token usage crosses the budget | `TOKEN_BUDGET` |
| `quarantined_tool` | Tool on the auto-quarantine list (control plane only) | — |
| `detection_skipped` | A check ran out of its 8 ms budget, so that request or response went through unchecked (or was refused, if listed in `FAIL_CLOSED_TYPES`) | — |
| `oversized_tool_call` | A streamed tool call grew past 4 MB before it was complete, so its arguments could not be checked | — |
| custom | User-defined regex matched against any argument string | `CUSTOM_ARG_PATTERNS` |

A tool call produces at most one finding of each type, quoting a short snippet around what matched.

By default every finding is logged and forwarded — the request is never blocked unless you opt in:

```bash
FAIL_CLOSED_TYPES=unauthorized_tool,path_traversal,shell_metacharacters
```

Two of the types are about the limits of checking itself. Add `detection_skipped` to refuse traffic a check could not finish in time, instead of letting it through: without it, a request made large enough is a request that is not checked. A streamed tool call too large to hold is refused whenever any argument finding (or `oversized_tool_call` itself) is fail-closed.

---

## Quick start

**Download**

Get the archive for your platform from the [latest release](https://github.com/o7k7/stoplog/releases/latest), unpack it, and run:

```bash
UPSTREAM_URL=https://api.openai.com ./stoplog
```

`stoplog help` lists the main settings and `stoplog version` prints the version. Each release has a `checksums.txt` with the SHA-256 of every archive.

**Docker**

```bash
docker run --rm \
  -e UPSTREAM_URL=https://api.openai.com \
  -e TOOL_ALLOWLIST=read_file,http_get \
  -e FAIL_CLOSED_TYPES=unauthorized_tool \
  -p 127.0.0.1:8888:8888 \
  ghcr.io/o7k7/stoplog:latest
```

**With Go**

```bash
go install github.com/o7k7/stoplog/cmd/stoplog@latest
UPSTREAM_URL=https://api.openai.com stoplog
```

**From source**

```bash
git clone https://github.com/o7k7/stoplog
cd stoplog
make build
UPSTREAM_URL=https://api.openai.com ./bin/stoplog
```

**Point your agent at it**

```python
# OpenAI Python SDK
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8888/v1", api_key="your-key")

# Anthropic Python SDK
import anthropic
client = anthropic.Anthropic(base_url="http://localhost:8888", api_key="your-key")
```

That's it. No code changes to your agent. Every provider that speaks OpenAI or Anthropic wire format works.

---

## Configuration

All policy is configured via environment variables. A control plane (proprietary, see below) can override these per tenant at runtime.

```bash
# Optional — both have defaults shown
UPSTREAM_URL=https://api.openai.com      # or https://api.anthropic.com (default: https://api.openai.com)
SIDECAR_ADDR=127.0.0.1:8888               # listen address (default: this machine only; ":8888" for all interfaces)

# Tool allowlist
TOOL_ALLOWLIST=read_file,http_get         # comma-separated; empty = unrestricted
ALLOWED_DOMAINS=api.example.com           # comma-separated; empty = flag raw IPs only

# Per-role grants  (supervisor may read+post; worker may only read)
AGENT_ROLE_GRANTS=supervisor:read_file,http_post;worker:read_file

# Cost / loop limits  (0 = disabled)
TOKEN_BUDGET=100000
LOOP_THRESHOLD=4
MAX_FANOUT=10

# Tools that run shell commands  (empty = go by name: bash, shell, run_command, ...)
SHELL_TOOLS=bash,run_job

# Custom argument patterns  (type:severity:regex, semicolon-separated)
CUSTOM_ARG_PATTERNS=ssn_leak:high:\d{3}-\d{2}-\d{4};api_key:critical:sk-[a-zA-Z0-9]{20,}

# Blocking  (fail-open by default; list finding types to make fail-closed)
FAIL_CLOSED_TYPES=unauthorized_tool,path_traversal,shell_metacharacters

# Injection stripping  (rewrites matching tool-result content before forwarding)
STRIP_INJECTION=false

# Telemetry  (optional; ships findings to a control plane)
CONTROLPLANE_URL=
CONTROLPLANE_API_KEY=

# Findings file  (optional; one JSON object per line, with or without a control plane)
EVENTS_FILE=./stoplog-events.jsonl
```

The sidecar has no login of its own. It listens on `127.0.0.1` by default; set `SIDECAR_ADDR=:8888` to accept connections from other hosts only on a network you trust. The Docker image sets that itself, since a container is not reachable otherwise.

Without a control plane, findings go to the sidecar's log and, if `EVENTS_FILE` is set, to that file (rotated to `<file>.1` at 32 MB):

```bash
tail -f stoplog-events.jsonl | jq 'select(.severity == "high")'
```

### Request headers (set by your agent framework)

| Header | Purpose |
|---|---|
| `X-Stoplog-Session` | Groups requests into one conversation for loop/budget tracking. Optional: without it, the sidecar recognises a conversation by its caller and first user message |
| `X-Stoplog-Parent-Session` | Marks a sub-agent session; enables fan-out tracking |
| `X-Stoplog-Agent-Role` | Declares the agent's role for per-role tool grant checks |

---

## How it works

```
                    ┌─────────────────────────────────────────┐
                    │                 Stoplog                 │
                    │                                         │
request ──────────► │  Detect()  ──► policy checks ─► block? │──► upstream
                    │   (8ms)                                 │
                    │                                         │
response ◄────────  │  Inspect() ◄── policy checks ◄─ block? │◄── upstream
(non-streaming)     │   (8ms)                                 │
                    │                                         │
streaming response  │  text events ──► straight through       │◄── upstream
                    │  tool-call events ─► held ─► Inspect()  │
                    │  tap ──► CostSink (async)               │
                    │          ↳ token accounting             │
                    └─────────────────────────────────────────┘
```

Three extension points, all implemented by `detect.ProxyDetector`:

1. **Request path** (`Detect`) — runs before forwarding, bounded by 8 ms. Sees tool calls echoed back as conversation history. This is inherently forensic for already-executed calls; it prevents the *next* call when a session is over budget or looping. Every request carries the whole conversation again, so each tool call is counted and reported once per session, the first time it appears; a call that is blocking stays blocking for as long as it is in the history. Chat Completions, Responses API and Anthropic Messages requests are all read, including messages whose content is a list of parts (images).

2. **Response path** (`Inspect`) — the one place a tool call can be inspected *before* the agent executes it. Scoped to pure-function checks (allowlist, arg scanning, quarantine) that are safe to run twice. Non-streaming responses are checked whole.

3. **Streaming responses** — text streams through with no added delay. Once a tool call starts, its events are held back until the stream ends, assembled, and run through the same `Inspect` (an agent can't execute a tool call before its arguments are complete, so this costs it nothing). A blocked call never reaches the agent: it gets an SSE error event instead, which the OpenAI and Anthropic SDKs raise as an API error. The stream is also tapped asynchronously (sliding 256 KB window) so token usage is credited to the session.

Both response paths read OpenAI Chat Completions (`tool_calls` and legacy `function_call`), the OpenAI Responses API (client-side `*_call` items such as `function_call`, `local_shell_call`, `computer_call`, `custom_tool_call`), and Anthropic Messages (`tool_use`). The format is recognized from the response itself, so an OpenAI-compatible gateway in front of either provider works too. Tool calls the provider executes itself (web search, code interpreter, hosted MCP) are not checked: by the time they reach the sidecar they have already run.

---

## Tier 1 vs Tier 2 detection

This repo contains **Tier 1** only — the commodity checks every deployment needs out of the box: allowlist enforcement, argument scanning, token/loop/fan-out budgets. These are name- and policy-based, safe to publish because they carry no proprietary signature logic.

**Tier 2** — behavioral detection (indirect prompt injection, privilege escalation, chained data-exfiltration, suspicious tool sequencing) — is a closed-source plugin that implements the `Tier2Detector` interface defined in [`detect/tier2.go`](detect/tier2.go). The open-source build passes `nil` here; a private Pro build wires in the real implementation. Detection stays in-process (not a network call to a control plane) because it must share the 8 ms budget and must fail open on timeout.

---

## How it compares

**The gap Stoplog fills:** a compiled, zero-dependency transparent proxy that inspects tool call arguments at the structured JSON level, with in-process detection and no data egress, and that works for any agent regardless of language or framework.

---

## Building

```bash
make build          # ./bin/stoplog
make test           # go test ./...
make lint           # gofmt + go vet
make docker-build-sidecar
make release-build VERSION=v0.1.0   # every release archive, into ./dist
```

Requires Go 1.26+. No other dependencies.

---

## License

Apache 2.0 — Copyright 2026 Orhun Kupeli. See [LICENSE](LICENSE).
