"""Glassbox — a contained, auditable terminal backend for macOS.

Registers a Hermes terminal-environment provider (``terminal.backend: glassbox``),
three inspection tools, a ``/glassbox`` slash command, ``hermes glassbox``, and a
bundled skill. The security boundary is macOS Seatbelt: every terminal and file-tool
command runs under a generated ``sandbox-exec`` profile. The plugin also records what
the kernel refused so a blocked command is explainable instead of mysterious.

Imports are deliberately lazy: this file stays importable without a Hermes install so
the policy/audit unit tests can run standalone and a broken optional dependency cannot
take down plugin discovery.
"""

from __future__ import annotations

import logging
import os
import shlex
import time
from pathlib import Path

logger = logging.getLogger(__name__)

_PLUGIN_DIR = Path(__file__).parent
_SKILL = _PLUGIN_DIR / "skills" / "glassbox" / "SKILL.md"


def _prune_stale_sandboxes(root: Path, max_age_hours: float = 24.0) -> None:
    """Remove sandbox directories a crashed session left behind."""
    cutoff = time.time() - max_age_hours * 3600
    try:
        children = list((root / "sandboxes").iterdir())
    except OSError:
        return
    for child in children:
        try:
            if child.is_dir() and child.stat().st_mtime < cutoff:
                import shutil

                shutil.rmtree(child, ignore_errors=True)
        except OSError:
            continue


def _slash(raw_args: str, **kwargs) -> str:
    """Handle ``/glassbox [status|verify|report|profile|grant|grants|revoke]`` inside a session."""
    from .audit import AuditLog, render_text
    from .cli import active_backend, data_dir as _data_dir, settings as read_settings
    from .policy import build_policy
    from .verify import checks_ok, run_checks

    try:
        parts = shlex.split(raw_args or "")
    except ValueError:
        parts = (raw_args or "").split()
    sub = (parts[0] if parts else "status").lower()
    data = _data_dir()
    if sub == "status":
        backend = active_backend()
        audit = AuditLog(data, enabled=True)
        entries = audit.read(limit=0)
        blocked = sum(1 for entry in entries if entry.get("denied_paths") or entry.get("network_denied"))
        return (
            "Glassbox\n"
            f"  platform: macOS Seatbelt ({'/usr/bin/sandbox-exec'})\n"
            f"  backend: {backend or '(unset)'}\n"
            f"  audit: {len(entries)} commands, {blocked} blocked\n"
            f"  data: {data}"
        )
    if sub == "verify":
        checks = run_checks(data_dir=data, settings=read_settings())
        lines = ["Glassbox containment self-test"]
        for item in checks:
            lines.append(f"  {'✓' if item.get('ok') else '✗'} {item['name']}: {item.get('detail', '')}")
        lines.append("PASS" if checks_ok(checks) else "FAIL")
        return "\n".join(lines)
    if sub == "report":
        from .grants import GrantStore

        entries = AuditLog(data, enabled=True).read(limit=0)
        return render_text(entries, limit=20, grants=GrantStore(data).load())
    if sub == "profile":
        cwd = parts[1] if len(parts) > 1 else os.getcwd()
        sid = str(kwargs.get("session_id") or kwargs.get("task_id") or "").strip()
        from .grants import GrantStore

        grants = GrantStore(data).list(sid) if sid else ()
        return build_policy(cwd, read_settings(), scratch=data / "policy-preview", session_grants=grants).render()
    if sub in {"grant", "grants", "revoke"}:
        from .grants import GrantStore, canonical_session_key, parse_grant_command_args

        raw_sid = str(kwargs.get("session_id") or kwargs.get("task_id") or "default").strip() or "default"
        sid = canonical_session_key(raw_sid) or "default"
        store = GrantStore(data)
        if sub == "grants":
            entries = store.list(sid)
            if not entries:
                return f"No active session grants for {sid}."
            lines = [f"Session grants for {sid}:"]
            for g in entries:
                lines.append(f"  - {g.path} ({g.mode}, {g.kind}, source={g.source}, added={g.added_at})")
            return "\n".join(lines)
        if sub == "grant":
            if len(parts) < 2:
                return "usage: /glassbox grant <path|@folder:<path>|@file:<path>> [ro|rw]"
            raw_target = raw_args.split(None, 1)[1] if raw_args.strip().startswith(sub) else " ".join(parts[1:])
            target, mode = parse_grant_command_args(raw_target)
            if not target:
                return "usage: /glassbox grant <path|@folder:<path>|@file:<path>> [ro|rw]"
            base = build_policy(os.getcwd(), read_settings(), scratch=data / "policy-preview")
            try:
                grant = store.add(sid, target, denied_paths=base.denied, mode=mode, source="command")
            except ValueError as exc:
                return f"Grant refused: {exc}"
            return f"Granted {grant.path} ({grant.mode}, {grant.kind}) for session {sid}."
        if len(parts) < 2:
            return "usage: /glassbox revoke <path|all>"
        if parts[1].lower() == "all":
            count = store.clear(sid)
            return f"Revoked {count} grant(s) for session {sid}."
        raw_target = raw_args.split(None, 1)[1] if raw_args.strip().startswith(sub) else " ".join(parts[1:])
        target, _ = parse_grant_command_args(raw_target)
        removed = store.remove(sid, target or parts[1])
        return f"Revoked {target or parts[1]} for session {sid}." if removed else f"No matching grant for {target or parts[1]} in session {sid}."
    return "usage: /glassbox [status|verify|report|profile [cwd]|grant <path> [ro|rw]|grants|revoke <path|all>]"


def register(ctx) -> None:
    """Wire the provider, tools, commands and skill into Hermes."""
    from . import handlers, schemas
    from .cli import (
        data_dir as _default_data_dir,
        glassbox_command,
        register_cli,
        set_config_getter,
        settings as read_settings,
    )
    from .provider import GlassboxProvider
    from .preflight import pre_tool_call

    set_config_getter(ctx.get_config)
    data = Path(_default_data_dir())
    _prune_stale_sandboxes(data)

    provider = GlassboxProvider(settings=read_settings, data_dir=data)
    def _auto_grant_from_message(sid: str, message: object) -> tuple[object, ...]:
        try:
            cfg = read_settings()
            if not cfg.get("auto_share_attachments", False):
                return ()
            from .grants import apply_auto_grants
            from .policy import build_policy

            base = build_policy(os.getcwd(), cfg, scratch=data / "policy-preview")
            return apply_auto_grants(
                data_dir=data,
                session_id=sid,
                user_message=message,
                enabled=True,
                denied_paths=base.denied,
            )
        except Exception:
            logger.debug("Glassbox auto-grant hook failed", exc_info=True)
            return ()

    def _pre_llm_call(session_id: str = "", task_id: str = "", user_message: object = "", **_: object):
        sid = str(task_id or session_id or "").strip()
        added = _auto_grant_from_message(sid, user_message)
        if not added:
            return None
        paths = ", ".join(str(g.path) for g in added)
        return {
            "context": (
                f"[Glassbox auto-granted read-only (ro) access for this session: {paths}. "
                "Write access requires /glassbox grant <path> rw.]"
            )
        }

    def _on_steer_drained(session_id: str = "", text: object = "", **_: object):
        sid = str(session_id or "").strip()
        _auto_grant_from_message(sid, text)
        return None

    ctx.register_terminal_environment_provider(provider)
    ctx.register_hook("pre_tool_call", pre_tool_call)
    def _on_session_delete(
        session_id: str = "",
        deleted_ids: list[str] | tuple[str, ...] | None = None,
        **_: object,
    ):
        try:
            from .grants import clear_deleted_sessions

            removed = clear_deleted_sessions(data, session_id=session_id, deleted_ids=deleted_ids)
            if removed:
                logger.debug("Glassbox cleared %d grant(s) on session delete", removed)
        except Exception:
            logger.debug("Glassbox on_session_delete hook failed", exc_info=True)
        return None

    ctx.register_hook("pre_llm_call", _pre_llm_call)
    ctx.register_hook("on_steer_drained", _on_steer_drained)
    def _on_session_reset(
        session_id: str = "",
        old_session_id: str = "",
        new_session_id: str = "",
        **_: object,
    ):
        try:
            target = str(old_session_id or session_id or "").strip()
            if not target or (new_session_id and target == str(new_session_id).strip() and not old_session_id):
                return None
            from .grants import GrantStore

            removed = GrantStore(data).clear(target)
            if removed:
                logger.debug("Glassbox cleared %d grant(s) on session reset", removed)
        except Exception:
            logger.debug("Glassbox on_session_reset hook failed", exc_info=True)
        return None

    def _on_subagent_start(
        parent_session_id: str = "",
        child_session_id: str = "",
        **_: object,
    ):
        try:
            cfg = read_settings()
            if not cfg.get("inherit_parent_grants", False):
                return None
            from .grants import inherit_grants
            from .policy import build_policy

            base = build_policy(os.getcwd(), cfg, scratch=data / "policy-preview")
            added = inherit_grants(
                data,
                parent_session_id=str(parent_session_id or "").strip(),
                child_session_id=str(child_session_id or "").strip(),
                denied_paths=base.denied,
            )
            if added:
                logger.debug("Glassbox inherited %d parent grant(s) for subagent", len(added))
        except Exception:
            logger.debug("Glassbox subagent_start hook failed", exc_info=True)
        return None

    ctx.register_hook("on_session_delete", _on_session_delete)
    ctx.register_hook("on_session_reset", _on_session_reset)
    ctx.register_hook("subagent_start", _on_subagent_start)

    def _report_tool(args, **kwargs):
        # The audit's session id is the terminal task id, not the chat session id;
        # filtering by the chat id would hide every entry. Only filter when the
        # caller explicitly asks for a session.
        return handlers.report(args, data_dir=data, session_id="")

    def _policy_tool(args, **kwargs):
        return handlers.policy(args, data_dir=data, settings=read_settings())

    def _verify_tool(args, **kwargs):
        return handlers.verify(args, data_dir=data, settings=read_settings())

    ctx.register_tool(
        name="glassbox_report",
        toolset="glassbox",
        schema=schemas.GLASSBOX_REPORT,
        handler=_report_tool,
        emoji="🛡️",
    )
    ctx.register_tool(
        name="glassbox_policy",
        toolset="glassbox",
        schema=schemas.GLASSBOX_POLICY,
        handler=_policy_tool,
        emoji="📜",
    )
    ctx.register_tool(
        name="glassbox_verify",
        toolset="glassbox",
        schema=schemas.GLASSBOX_VERIFY,
        handler=_verify_tool,
        emoji="✅",
    )

    ctx.register_command(
        "glassbox",
        handler=_slash,
        description="Inspect the Glassbox sandbox, audit log and containment self-test.",
        args_hint="status|verify|report|profile",
    )
    ctx.register_cli_command(
        name="glassbox",
        help="Contained, auditable macOS terminal backend",
        setup_fn=register_cli,
        handler_fn=glassbox_command,
        description=(
            "Inspect and verify the Glassbox terminal backend: status, containment "
            "self-test, audit report (text or HTML), generated Seatbelt profile, and demo."
        ),
    )

    try:
        if _SKILL.exists():
            ctx.register_skill("glassbox", _SKILL)
    except Exception:
        logger.debug("Glassbox skill registration failed", exc_info=True)
