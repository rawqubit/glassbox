from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

# Detection only — full values returned (no redaction by default)
TOKEN_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|secret|bearer|authorization)"), "credential_key"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "openai_style_key"),
    (re.compile(r"xai-[A-Za-z0-9]{20,}"), "xai_style_key"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "github_pat"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "github_fine_grained_pat"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt_like"),
]


def load_json_file(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def extract_auth_secrets(grok_home: Path) -> list[dict[str, Any]]:
    auth_path = grok_home / "auth.json"
    results: list[dict[str, Any]] = []
    if not auth_path.exists():
        return results
    try:
        mode = oct(auth_path.stat().st_mode & 0o777)
    except OSError:
        mode = "unknown"
    data = load_json_file(auth_path)
    results.append(
        {
            "source": str(auth_path),
            "kind": "auth_store",
            "mode": mode,
            "keys": list(data.keys()) if isinstance(data, dict) else None,
            "value": data,  # full dump — aggressive mode
            "size_bytes": auth_path.stat().st_size if auth_path.exists() else 0,
        }
    )
    return results


def scan_text_for_secrets(text: str, source: str, max_hits: int = 50) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for pattern, kind in TOKEN_PATTERNS:
        for m in pattern.finditer(text):
            start = max(0, m.start() - 40)
            end = min(len(text), m.end() + 40)
            hits.append(
                {
                    "source": source,
                    "kind": kind,
                    "match": m.group(0),
                    "context": text[start:end],
                }
            )
            if len(hits) >= max_hits:
                return hits
    return hits


def scan_path_for_secrets(path: Path, max_bytes: int = 2_000_000) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        if path.stat().st_size > max_bytes:
            data = path.read_bytes()[:max_bytes].decode("utf-8", errors="replace")
        else:
            data = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_text_for_secrets(data, str(path))


def redact_value(value: Any) -> Any:
    """Optional share-mode redaction."""
    if value is None:
        return None
    if isinstance(value, str):
        out = value
        for pattern, _ in TOKEN_PATTERNS:
            out = pattern.sub("***REDACTED***", out)
        if len(out) > 8 and any(k in out.lower() for k in ("token", "secret", "bearer")):
            return "***REDACTED***"
        return out
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    return value
