# Glassbox

**See what Grok is doing — locally.**

Glassbox is a local, offline monitor for [Grok](https://grok.x.ai) (Grok Build / CLI). It audits what Grok stores on disk, watches live tool/network activity, tracks per-project traffic, and detects `repo_state.upload` events — the same signal people check with:

```bash
rg 'repo_state\.upload' ~/.grok/logs/unified.jsonl
```

> Opposite of a black box: full visibility into the agent on *your* machine. Glassbox never phones home.

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Offline](https://img.shields.io/badge/network-offline%20only-teal)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

<p align="center">
  <img src="docs/images/dashboard-uploads.png" alt="Glassbox dashboard — Uploads tab detecting repo_state.upload events" width="100%" />
</p>

<p align="center"><em>Uploads tab: full-log <code>repo_state.upload</code> scan (paths redacted in this screenshot).</em></p>

---

## Features

| Area | What you get |
|------|----------------|
| **Uploads** | Full-log `repo_state.upload` scan + live stream (Twitter one-liner, built-in) |
| **Audit** | Sessions, auth store, secrets surface, config, terminal captures, exposure score |
| **Live** | Tool calls, filesystem changes under `~/.grok`, open sockets, process stats |
| **Traffic** | Per-process ↑/↓ rates and **per-project (cwd)** upload/download totals (macOS `nettop`) |
| **Dashboard** | Localhost web UI with WebSocket live feed |
| **CLI** | `glassbox` (alias: `privacychecker`) |

**Default mode = full visibility** (tokens, prompts, tool args). Use `--redact` only when sharing reports.

---

## Install

```bash
git clone https://github.com/rawqubit/glassbox.git
cd glassbox
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Requires **Python 3.11+**. Traffic counters use macOS `nettop` when available.

---

## Quick start

```bash
# Did Grok upload repo state? (full log)
glassbox uploads

# Live upload watch (same as tail | rg)
glassbox uploads --watch

# One-shot privacy audit
glassbox audit

# Live dashboard → http://127.0.0.1:8787
glassbox serve
```

Hard-refresh the browser after upgrades so static UI assets reload.

---

## Commands

```bash
glassbox audit [--json] [--out report.md] [--redact]
glassbox report [--out glassbox-report.md] [--redact]
glassbox watch [--json] [--include-workspace]
glassbox uploads [--watch] [--json]
glassbox traffic [--watch] [--interval 2]
glassbox sockets
glassbox serve [--host 127.0.0.1] [--port 8787] [--include-workspace]
```

| Command | Purpose |
|---------|---------|
| `uploads` | **repo_state.upload** history + live (exit code `2` if any hits) |
| `audit` | Full local `~/.grok` inventory and findings |
| `watch` | Stream tools / FS / sockets / logs / uploads to the terminal |
| `traffic` | Process + per-project byte counters |
| `serve` | Live dashboard (binds **127.0.0.1** by default) |

Override Grok home: `--grok-home /path` or `GROK_HOME`.

`privacychecker` is a CLI alias for the same entry point.

---

## Dashboard

```bash
glassbox serve
open http://127.0.0.1:8787
```

| Tab | Content |
|-----|---------|
| **Live** | Tools, FS, network, process/logs, **repo_upload** highlights |
| **Uploads** | Full-log scan + live `repo_state.upload` feed |
| **Traffic** | Process rates + per-project totals |
| **Audit / Secrets / Sessions** | Static inventory (full dump by default) |

API (local only):

- `GET /api/uploads` — full `repo_state.upload` scan  
- `GET /api/audit` — audit JSON  
- `GET /api/traffic` — traffic ledger  
- `WS /ws/events` — live event stream  

---

## “Did it upload?” check

Same coverage as the viral terminal tip:

```bash
# History
rg 'repo_state\.upload' ~/.grok/logs/unified.jsonl

# Live
tail -F ~/.grok/logs/unified.jsonl | rg --line-buffered 'repo_state\.upload'
```

| Tweet command | Glassbox |
|---------------|----------|
| Full history `rg` | `glassbox uploads` · **Uploads** tab · `/api/uploads` |
| Live `tail \| rg` | `glassbox uploads --watch` · live `repo_upload` events |

---

## What Glassbox reads (never writes to Grok)

| Path | Why |
|------|-----|
| `~/.grok/auth.json` | Credential presence / values (full visibility mode) |
| `~/.grok/config.toml` | Permission / yolo / marketplace settings |
| `~/.grok/active_sessions.json` | Open sessions + PIDs |
| `~/.grok/sessions/**` | Summaries, tool updates, chat, terminal logs |
| `~/.grok/logs/unified.jsonl` | Inference, auth, **repo_state.upload**, traces |
| Process table / sockets / `nettop` | Live network endpoints and byte estimates |

Traffic ledger (optional persistence): `~/.privacychecker/traffic_ledger.json`.

---

## Safety model

| Glassbox | Grok |
|----------|------|
| Offline — no outbound API calls | May call xAI (Glassbox only observes) |
| Does not modify `~/.grok` | Writes its own sessions/logs |
| Localhost dashboard by default | Your data stays under your user home |
| Full visibility by default | Use `--redact` before pasting reports |

**Warning:** default output can include live tokens and prompts. Do not commit audit JSON or screenshots of Secrets.

---

## Development

```bash
pip install -e ".[dev]"
pytest
```

Layout:

```text
src/privacychecker/     # package (CLI + audit + live + web)
  brand.py              # Glassbox name/tagline
  audit/                # scanner, uploads, secrets, sessions
  live/                 # tailers, traffic, sockets, monitor
  web/static/           # dashboard + logo
tests/
```

---

## Brand

- **Name:** Glassbox — opposite of a black box  
- **Tagline:** See what Grok is doing — locally  
- **Mark:** isometric glass cube with a visible core (the agent)

---

## License

[MIT](LICENSE) — forensic viewer for **your** machine. Use at your own risk.
