"""Session-scoped, revocable folder and file grants for Glassbox.

Grants live in ``<data_dir>/grants.json`` (mode 0600, atomic replace) keyed by
``session_id`` (``task_id``). Loading fails closed: a missing, malformed, or
corrupt store yields no grants instead of widening access or crashing tools.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

_VALID_MODES = frozenset({"ro", "rw"})
_VALID_KINDS = frozenset({"file", "dir"})
_VALID_SOURCES = frozenset({"command", "kwarg", "hook", "parent"})
logger = logging.getLogger(__name__)

# Mirrors agent/context_references.py REFERENCE_PATTERN / _FILE_VALUE_PATTERN.
_QUOTED_VALUE = r'(?:`[^`\n]+`|"[^"\n]+"|\'[^\'\n]+\')'
_PATH_REF_RE = re.compile(
    rf"(?<![\w/])@(?P<kind>file|folder):(?P<value>{_QUOTED_VALUE}(?::\d+(?:-\d+)?)?|\S+)"
)
_FILE_VALUE_RE = re.compile(
    r'^(?:(?P<quote>`|"|\')(?P<qpath>.+?)(?P=quote)|(?P<path>.+?))(?::(?P<start>\d+)(?:-(?P<end>\d+))?)?$'
)
_EXPANSION_FOOTER_RE = re.compile(r"(?:^|\n)--- (?:Attached Context|Context Warnings) ---")
_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_TRAILING_PUNCTUATION = ",.;!?"
_UNSAFE_ROOTS = frozenset({
    Path("/"), Path("/Users"), Path("/Volumes"), Path("/System"), Path("/Library"),
    Path("/Applications"), Path("/private"), Path("/usr"), Path("/bin"), Path("/sbin"),
    Path("/etc"), Path("/var"),
})


@dataclass(frozen=True)
class Grant:
    """One validated session grant resolved to its realpath."""

    path: Path
    mode: str
    kind: str
    added_at: str
    source: str = "command"

    def as_dict(self) -> dict[str, str]:
        return {
            "path": str(self.path),
            "mode": self.mode,
            "kind": self.kind,
            "added_at": self.added_at,
            "source": self.source,
        }


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _is_unsafe_grant_root(resolved: Path) -> bool:
    """Refuse system roots, user home directories, and ancestors of home."""
    if resolved in _UNSAFE_ROOTS:
        return True
    home = Path(os.path.realpath(os.path.expanduser("~")))
    if _is_relative_to(home, resolved):
        return True
    return resolved.parent in {Path("/Users"), Path("/home")}


_ALLOWED_HERMES_RO_SUBDIRS = (
    ("attachments",),
    ("cache", "documents"),
    ("cache", "spillover"),
    ("images",),
    ("pastes",),
    ("session-exports",),
)


def _is_allowed_hermes_attachment(resolved: Path, denied_resolved: Path, *, mode: str) -> bool:
    """Allow read-only single-file grants inside safe ``~/.hermes`` data subdirs.

    Only applies when the matching denied root is ``~/.hermes`` itself. Any more
    specific deny (for example an explicit ``deny_paths`` entry for a subdir or
    file), any directory, any symlink escaping the allowlisted subdir, and any
    ``rw`` request stay refused.
    """
    if mode != "ro" or not resolved.is_file():
        return False
    home = Path(os.path.realpath(os.path.expanduser("~")))
    hermes_root = Path(os.path.realpath(str(home / ".hermes")))
    if denied_resolved != hermes_root:
        return False
    for parts in _ALLOWED_HERMES_RO_SUBDIRS:
        allowed_root = Path(os.path.realpath(str(hermes_root.joinpath(*parts))))
        if _is_relative_to(resolved, allowed_root) and resolved != allowed_root:
            return True
    return False


def validate_grant_path(
    raw_path: str | os.PathLike[str],
    *,
    denied_paths: Iterable[Path] = (),
    mode: str = "ro",
    source: str = "command",
) -> Grant:
    """Validate and normalize a requested grant path.

    Resolves symlinks before checking unsafe roots and denied subtrees so a link
    cannot point into ``~/.ssh``, ``~/.hermes``, or shell startup files.
    """
    text = str(raw_path)
    if not text.strip() or "\x00" in text or "\n" in text or "\r" in text:
        raise ValueError("Grant path is empty or contains invalid control characters")
    if mode not in _VALID_MODES:
        raise ValueError(f"Invalid grant mode {mode!r}; expected 'ro' or 'rw'")
    if source not in _VALID_SOURCES:
        raise ValueError(f"Invalid grant source {source!r}")

    expanded = Path(os.path.expanduser(text))
    if not expanded.exists():
        raise ValueError(f"Grant path does not exist: {expanded}")
    resolved = Path(os.path.realpath(str(expanded)))
    if _is_unsafe_grant_root(resolved):
        raise ValueError(f"Refusing unsafe grant root: {resolved}")
    for denied in denied_paths:
        denied_resolved = Path(os.path.realpath(str(denied)))
        if _is_relative_to(resolved, denied_resolved):
            if _is_allowed_hermes_attachment(resolved, denied_resolved, mode=mode):
                continue
            raise ValueError(f"Grant path is inside denied root {denied_resolved}: {resolved}")
    if not resolved.exists():
        raise ValueError(f"Grant target does not exist: {resolved}")
    kind = "dir" if resolved.is_dir() else "file"
    return Grant(path=resolved, mode=mode, kind=kind, added_at=_now_iso(), source=source)


def _bare_session_id(value: str) -> str:
    """Reduce ``session:agent:<agent>:<platform>:<kind>:<id>`` to ``<id>``."""
    sid = str(value or "").strip()
    if sid.startswith("session:agent:"):
        parts = sid.rsplit(":", 1)
        if len(parts) == 2 and parts[1]:
            return parts[1]
    return sid


def canonical_session_key(value: str) -> str:
    """Alias a gateway task id and its bare session id to one storage key.

    The preflight hook receives ``session_id`` (bare ``local-...``), while
    ``GlassboxEnvironment`` receives ``task_id`` (``session:agent:main:local:dm:...``).
    Normalizing to the bare id keeps both on the same grant list.
    """
    return _bare_session_id(value)


def parse_grant_command_args(raw: str) -> tuple[str, str]:
    """Parse ``/glassbox grant`` arguments, decomposing ``@folder:`` / ``@file:`` refs."""
    import shlex

    text = (raw or "").strip()
    if not text:
        return "", "ro"
    match = _PATH_REF_RE.search(text)
    if match:
        target = _strip_ref_value(match.group("kind"), match.group("value"))
        tail = text[match.end():].strip().lower()
        mode = tail.split()[0] if tail and tail.split()[0] in _VALID_MODES else "ro"
        return target, mode
    try:
        parts = shlex.split(text)
    except ValueError:
        parts = text.split()
    if len(parts) >= 2 and parts[-1].lower() in _VALID_MODES:
        return " ".join(parts[:-1]), parts[-1].lower()
    return " ".join(parts).strip(), "ro"


def grants_fingerprint(grants: Iterable[Grant]) -> str:
    """Stable digest of active session grants for detecting mid-session updates."""
    items = sorted((str(g.path), g.mode, g.kind) for g in grants)
    return hashlib.sha256(json.dumps(items).encode("utf-8")).hexdigest()[:16]


def _parse_grant(raw: Any) -> Grant | None:
    if not isinstance(raw, Mapping):
        return None
    path_val = raw.get("path")
    mode = raw.get("mode")
    kind = raw.get("kind")
    added_at = raw.get("added_at")
    source = raw.get("source", "command")
    if (
        not isinstance(path_val, str)
        or not path_val.strip()
        or "\x00" in path_val
        or "\n" in path_val
        or mode not in _VALID_MODES
        or kind not in _VALID_KINDS
        or not isinstance(added_at, str)
        or source not in _VALID_SOURCES
    ):
        return None
    return Grant(path=Path(path_val), mode=mode, kind=kind, added_at=added_at, source=source)


class GrantStore:
    """Atomic, fail-closed JSON store of session-scoped grants."""

    def __init__(self, data_dir: Path | str):
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / "grants.json"

    def load(self) -> dict[str, tuple[Grant, ...]]:
        """Read all valid grants, returning an empty mapping on any error."""
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        out: dict[str, tuple[Grant, ...]] = {}
        for session_id, entries in raw.items():
            if not isinstance(session_id, str) or not isinstance(entries, list):
                continue
            parsed: list[Grant] = []
            for item in entries:
                grant = _parse_grant(item)
                if grant is not None:
                    parsed.append(grant)
            if parsed:
                out[session_id] = tuple(parsed)
        return out

    def _save(self, data: Mapping[str, Iterable[Grant]]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            sid: [g.as_dict() for g in entries]
            for sid, entries in data.items()
        }
        payload = {sid: entries for sid, entries in payload.items() if entries}
        encoded = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(dir=self.data_dir, prefix=".grants.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.path)
            os.chmod(self.path, 0o600)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def list(self, session_id: str) -> tuple[Grant, ...]:
        key = canonical_session_key(session_id)
        if not key:
            return ()
        grants = self.load().get(key, ())
        if grants:
            return tuple(reversed(grants))
        # Backward compatibility with stores written under the full task id.
        full = str(session_id or "").strip()
        if full and full != key:
            return tuple(reversed(self.load().get(full, ())))
        return ()

    def add(
        self,
        session_id: str,
        raw_path: str | os.PathLike[str],
        *,
        denied_paths: Iterable[Path] = (),
        mode: str = "ro",
        source: str = "command",
    ) -> Grant:
        key = canonical_session_key(session_id)
        if not key:
            raise ValueError("session_id is required")
        grant = validate_grant_path(raw_path, denied_paths=denied_paths, mode=mode, source=source)
        data = self.load()
        existing = [g for g in data.get(key, ()) if g.path != grant.path]
        existing.append(grant)
        data[key] = tuple(existing)
        self._save(data)
        return grant

    def remove(self, session_id: str, raw_path: str | os.PathLike[str]) -> bool:
        key = canonical_session_key(session_id)
        if not key:
            return False
        target = Path(os.path.realpath(os.path.expanduser(str(raw_path))))
        data = self.load()
        removed_any = False
        for candidate_key in (key, str(session_id or "").strip()):
            if not candidate_key:
                continue
            current = data.get(candidate_key, ())
            kept = tuple(g for g in current if g.path != target)
            if len(kept) == len(current):
                continue
            removed_any = True
            if kept:
                data[candidate_key] = kept
            else:
                data.pop(candidate_key, None)
        if not removed_any:
            return False
        self._save(data)
        return True

    def clear(self, session_id: str) -> int:
        key = canonical_session_key(session_id)
        if not key:
            return 0
        data = self.load()
        removed = len(data.pop(key, ()))
        full = str(session_id or "").strip()
        if full and full != key:
            removed += len(data.pop(full, ()))
        if removed:
            self._save(data)
        return removed

    def fingerprint(self, session_id: str) -> str:
        return grants_fingerprint(self.list(session_id))


def _user_text(user_message: Any) -> str:
    if isinstance(user_message, str):
        return user_message
    if isinstance(user_message, list):
        parts = [
            item["text"]
            for item in user_message
            if isinstance(item, Mapping) and item.get("type") == "text" and isinstance(item.get("text"), str)
        ]
        return "\n".join(parts)
    return ""


def _strip_ref_value(kind: str, raw_value: str) -> str:
    cleaned = raw_value.rstrip(_TRAILING_PUNCTUATION)
    if not cleaned:
        return ""
    match = _FILE_VALUE_RE.match(cleaned)
    if match:
        if match.group("qpath"):
            return match.group("qpath")
        if kind == "file" and match.group("path"):
            return match.group("path")
    return cleaned


def extract_path_refs(user_message: Any) -> list[str]:
    """Extract deduplicated ``@file:`` / ``@folder:`` targets from a user message.

    Truncates before expansion footers (``--- Attached Context ---`` and
    ``--- Context Warnings ---``) and ignores fenced code blocks so injected or
    quoted text cannot trigger automatic grants.
    """
    text = _user_text(user_message)
    if not text or "@" not in text:
        return []
    footer = _EXPANSION_FOOTER_RE.search(text)
    if footer:
        text = text[:footer.start()]
    text = _FENCED_CODE_RE.sub("", text)
    seen: set[str] = set()
    out: list[str] = []
    for match in _PATH_REF_RE.finditer(text):
        value = _strip_ref_value(match.group("kind"), match.group("value"))
        if not value or value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def apply_auto_grants(
    *,
    data_dir: Path | str,
    session_id: str,
    user_message: Any,
    enabled: bool,
    denied_paths: Iterable[Path] | None = None,
) -> tuple[Grant, ...]:
    """Grant validated ``ro`` access for ``@file:``/``@folder:`` refs in one message.

    Never raises, never downgrades an existing ``rw`` grant, and does not touch
    ``grants.json`` when disabled or when no valid refs are present. When
    ``denied_paths`` is omitted, the default secret and persistence paths are used.
    """
    if not enabled or not session_id:
        return ()
    refs = extract_path_refs(user_message)
    if not refs:
        return ()
    if denied_paths is None:
        from .policy import build_policy

        denied_paths = build_policy(Path.cwd(), {}).denied
    store = GrantStore(data_dir)
    existing_paths = {g.path for g in store.list(session_id)}
    added: list[Grant] = []
    for ref in refs:
        try:
            candidate = validate_grant_path(ref, denied_paths=denied_paths, mode="ro", source="hook")
        except ValueError as exc:
            logger.info("Glassbox skipped auto-grant ref %r: %s", ref, exc)
            continue
        if candidate.path in existing_paths:
            continue
        try:
            grant = store.add(session_id, candidate.path, denied_paths=denied_paths, mode="ro", source="hook")
        except ValueError as exc:
            logger.info("Glassbox skipped auto-grant ref %r: %s", ref, exc)
            continue
        existing_paths.add(grant.path)
        added.append(grant)
    return tuple(added)


def clear_deleted_sessions(
    data_dir: Path | str,
    *,
    session_id: str = "",
    deleted_ids: Iterable[str] | None = None,
) -> int:
    """Remove grants for sessions reported by Hermes's ``on_session_delete`` hook.

    Bulk deletes and auto-prune sweeps pass all removed ids in ``deleted_ids``;
    single deletes pass ``session_id``. Returns the number of grants removed.
    """
    candidates: list[str] = []
    if session_id:
        candidates.append(str(session_id))
    if deleted_ids:
        candidates.extend(str(item) for item in deleted_ids if isinstance(item, str) and item)
    if not candidates:
        return 0
    store = GrantStore(data_dir)
    removed = 0
    seen: set[str] = set()
    for sid in candidates:
        if sid in seen:
            continue
        seen.add(sid)
        removed += store.clear(sid)
    return removed



def inherit_grants(
    data_dir: Path | str,
    *,
    parent_session_id: str,
    child_session_id: str,
    denied_paths: Iterable[Path] | None = None,
) -> tuple[Grant, ...]:
    """Copy active validated grants from ``parent_session_id`` to ``child_session_id``.

    Preserves each grant's ``ro``/``rw`` mode and records ``source="parent"``.
    Never overwrites an existing child grant and skips paths that no longer pass
    validation against ``denied_paths``.
    """
    parent_key = canonical_session_key(parent_session_id)
    child_key = canonical_session_key(child_session_id)
    if not parent_key or not child_key or parent_key == child_key:
        return ()
    store = GrantStore(data_dir)
    parent_grants = store.list(parent_key)
    if not parent_grants:
        return ()
    if denied_paths is None:
        from .policy import build_policy

        denied_paths = build_policy(Path.cwd(), {}).denied
    existing_paths = {g.path for g in store.list(child_key)}
    added: list[Grant] = []
    for grant in parent_grants:
        if grant.path in existing_paths:
            continue
        try:
            inherited = store.add(
                child_key,
                grant.path,
                denied_paths=denied_paths,
                mode=grant.mode,
                source="parent",
            )
        except ValueError as exc:
            logger.info("Glassbox skipped inherited grant %s: %s", grant.path, exc)
            continue
        existing_paths.add(inherited.path)
        added.append(inherited)
    return tuple(added)
