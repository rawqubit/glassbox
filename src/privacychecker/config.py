from __future__ import annotations

import os
from pathlib import Path

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_SOCKET_POLL_S = 1.5
DEFAULT_LOG_POLL_S = 0.5
DEFAULT_SESSION_POLL_S = 0.4
EVENT_BUFFER_SIZE = 2000


def default_grok_home() -> Path:
    env = os.environ.get("GROK_HOME") or os.environ.get("GROK_AUTH_PATH")
    if env:
        p = Path(env).expanduser()
        # GROK_AUTH_PATH may point at a file; use parent if so
        if p.is_file():
            return p.parent
        return p
    return Path.home() / ".grok"


def resolve_grok_home(path: str | Path | None = None) -> Path:
    if path is None:
        return default_grok_home().resolve()
    return Path(path).expanduser().resolve()
