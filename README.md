<p align="center"><img src="brand/logo.svg" width="96" alt="ActDesk logo"></p>

# ActDesk

**Your computer, working for your AI — on your machine, under your rules.**

ActDesk is a self-hosted, **MCP-native desktop agent**. Install it on your own
PC and any AI assistant that speaks the [Model Context
Protocol](https://modelcontextprotocol.io) can work on that machine for you:
read and write files, search, run commands and manage processes — with every
call authenticated, confined to the folders you allow, and written to a local
audit log you can inspect at any time.

No cloud desktop. No US$100/month subscription. No third-party relay between
you and your own computer.

## Why ActDesk?

| | OpenAI Skydive | Claude Computer Use | OpenClaw | **ActDesk** |
|---|---|---|---|---|
| Runs on **your** machine | cloud Mac | your machine (paid plans) | your machine | **your machine** |
| Real **Windows** support | not at launch | beta | yes | **yes** |
| **MCP-native** (any MCP client) | no API | no | no | **yes** |
| Multi-machine fleet | no | no | partial | **yes — one agent per machine** |
| Integrity-checked file writes (sha256) | — | — | — | **yes** |
| Open-source core you can audit | no | no | yes | **yes (Apache-2.0)** |
| Price | from $100/mo | paid plans | free | **free core** |

## What's in the box today (v0.1.0 beta)

The **core server** — 36 MCP tools, in production-grade shape:

- **Files**: list, read (paginated, nothing silently truncated), verified
  chunked reads, write/edit with **sha256 verified on write**, copy/move,
  text search with sessions, simple PDF creation.
- **Terminal & processes**: one-shot commands with caps and guardrails,
  managed process sessions (start / read output / interact / terminate),
  system process list/kill with critical-process protections.
- **Batch operations**: run a whole sequence in ONE call (`run_batch`) and
  retrieve full results later by reference — built for token economy.
- **Lossless compression in transit**: large results are gzip-compressed
  only when the measured ratio pays off, with sizes, ratio and the original
  sha256 declared in the envelope.
- **Safety rails by default**: bearer-token auth (constant-time), files
  confined to allowed roots, destructive command patterns blocked,
  `shutdown_agent` off unless explicitly enabled, Origin checks against
  DNS-rebinding, `/health` endpoints for watchdogs, and a **JSON audit log
  of every call** (never file contents).

## In development (honest roadmap)

- **Eyes & hands (GUI layer)** — observe Windows apps by control name via
  accessibility (cheap, reliable), screenshots as fallback, mouse/keyboard
  with a focus guard, a hard kill switch, and a visible "agent is acting"
  presence. Primary monitor only.
- **Smart transfer (`arq_*`)** — chunked, compressed, hash-verified,
  resumable file transfer between your machines.
- **One-shot dispatch permits** — the model proposes; a local core issues a
  short-lived, single-use permit per action. Stale intent never executes.
- **The agent never approves itself** — sending, posting, paying and
  deleting will require out-of-band approval on your phone (the ActDesk
  PWA), never a tool call. Passwords, OTPs and card numbers are refused
  outright, approval or not.

These are design commitments already reflected in the core's architecture —
not shipped features yet. Watch the releases.

## Quick start (Windows)

1. Download `actdesk-0.1.0-windows.zip` from
   [actdesk.pages.dev](https://actdesk.pages.dev) (or the Releases page).
2. Unzip, right-click `installer\Install-ActDesk.ps1` → Run with PowerShell.
   The wizard creates a virtualenv, **generates your token on your machine**
   (stored DPAPI-sealed), asks where to listen (this PC only, or your
   Tailscale network) and starts the agent.
3. Point your MCP client at `http://127.0.0.1:8877/mcp` with the token the
   wizard shows you once.
4. Pair the phone app at [actdesk.pages.dev/app](https://actdesk.pages.dev/app)
   (installable PWA for Android and iPhone).

Linux: `installer/install.sh` (binds to 127.0.0.1 by default).

**Never expose ActDesk to the public internet.** For remote access, bind it
to your Tailscale/VPN address — the token is a seatbelt, not a roll cage.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `ACTDESK_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |
| `ACTDESK_HOST` | `127.0.0.1` | bind address (use a Tailscale IP for remote) |
| `ACTDESK_PORT` | `8877` | HTTP port |
| `ACTDESK_TOKEN` | — | bearer token (required for HTTP) |
| `ACTDESK_ROOTS` | user home | folders the agent may touch (`;` / `:` separated) |
| `ACTDESK_AUDIT_LOG` | `~/.actdesk/audit.log` | JSONL audit log |
| `ACTDESK_ALLOW_DESTRUCTIVE` | off | `1` lifts the destructive-pattern block |

## Pro (coming soon)

Phone approvals for risky actions, multi-machine fleet jobs, recorded
macros, priority updates. Join the waitlist at
[actdesk.pages.dev/pricing](https://actdesk.pages.dev/pricing.html).

## License

Apache-2.0 — see [LICENSE](core/LICENSE). The core is free and open source,
including for commercial use.
