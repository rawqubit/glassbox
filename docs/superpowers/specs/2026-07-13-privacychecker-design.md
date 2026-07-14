# Glassbox Design

**Product name:** Glassbox (package/import still `privacychecker`)  
**Date:** 2026-07-13  
**Status:** Implemented (user-directed build)

## Goals

1. Audit local Grok state under `~/.grok`
2. Live-monitor tool activity, filesystem, process sockets
3. Human-readable privacy/behavior reports
4. CLI + localhost web dashboard
5. Fully offline; never phones home
6. **Full unredacted view by default** (`--redact` only for share mode)

## Brand

- **Name:** Glassbox — opposite of black-box AI
- **Tagline:** See what Grok is doing — locally
- **Mark:** Isometric glass cube with visible glowing core (agent) + scan arcs

## Stack

Python 3.11+, Typer, Rich, FastAPI, WebSockets, watchdog, psutil, Pydantic.

## Phases

1. Audit scanner + CLI + report  
2. Live monitor + dashboard  
3. Narrative report (markdown)  
4. Future: opt-in packet capture  

## Non-goals (v1)

- No cloud AI summarization  
- No mutation/cleanup of Grok data  
- No MITM proxy by default  
