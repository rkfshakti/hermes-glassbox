"""Tool implementations for Glassbox."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Mapping

from .audit import AuditLog, summarize
from .grants import GrantStore, canonical_session_key
from .policy import build_policy
from .verify import checks_ok, run_checks


def _dumps(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _clamp(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _active_backend() -> str:
    try:
        from .cli import active_backend

        return active_backend()
    except Exception:
        return ""


def report(args: Mapping[str, Any], *, data_dir: Path, session_id: str = "") -> str:
    limit = _clamp(args.get("limit"), 50, 1, 500)
    requested_session = str(args.get("session_id") or session_id or "").strip()
    include_commands = bool(args.get("include_commands", True))
    audit = AuditLog(data_dir, enabled=True)
    entries = audit.read(limit=0)
    summary = summarize(entries, session_id=requested_session)
    recent = [e for e in entries if not requested_session or e.get("session_id") == requested_session][-limit:]
    if not include_commands:
        for entry in recent:
            entry.pop("command", None)
            entry.pop("excerpt", None)
    store = GrantStore(data_dir)
    if requested_session:
        key = canonical_session_key(requested_session)
        listed = store.list(key)
        grants_payload: dict[str, list[dict[str, str]]] = (
            {key: [g.as_dict() for g in listed]} if listed else {}
        )
    else:
        grants_payload = {
            sid: [g.as_dict() for g in items]
            for sid, items in sorted(store.load().items())
        }
    payload = {
        "ok": True,
        "audit_path": str(audit.path),
        "summary": summary,
        "grants": grants_payload,
        "recent": recent,
    }
    if not entries:
        payload["message"] = "No Glassbox commands have been recorded yet."
    return _dumps(payload)


def policy(args: Mapping[str, Any], *, data_dir: Path, settings: Mapping[str, Any]) -> str:
    from .provider import resolve_workspace

    cwd = str(args.get("cwd") or os.getcwd())
    sid = str(args.get("session_id") or "").strip()
    workspace = resolve_workspace(cwd)
    fallback = workspace is None
    if fallback:
        workspace = Path(data_dir) / "policy-preview"
    scratch = Path(data_dir) / "policy-preview"
    grants = GrantStore(data_dir).list(sid) if sid else ()
    built = build_policy(workspace, settings, scratch=scratch, session_grants=grants)
    return _dumps({
        "ok": True,
        "active_backend": _active_backend(),
        "workspace_fallback": fallback,
        "policy": built.as_dict(),
        "profile": built.render(),
    })


def verify(args: Mapping[str, Any], *, data_dir: Path, settings: Mapping[str, Any]) -> str:
    checks = run_checks(data_dir=Path(data_dir), settings=dict(settings or {}))
    return _dumps({
        "ok": checks_ok(checks),
        "checks": checks,
        "note": "A pass means the kernel refused the canary and the network while allowing workspace work.",
    })
