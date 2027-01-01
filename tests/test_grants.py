from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from glassbox.grants import Grant, GrantStore, validate_grant_path
from glassbox.policy import build_policy


def _denied_defaults(tmp_path: Path) -> tuple[Path, ...]:
    policy = build_policy(tmp_path / "project", {}, scratch=tmp_path / "scratch")
    return policy.denied


def test_validate_grant_path_accepts_dir_and_file(tmp_path):
    folder = tmp_path / "shared"
    folder.mkdir()
    doc = folder / "notes.txt"
    doc.write_text("hi", encoding="utf-8")
    denied = _denied_defaults(tmp_path)

    dir_grant = validate_grant_path(str(folder), denied_paths=denied, mode="ro", source="command")
    assert dir_grant.path == Path(os.path.realpath(folder))
    assert dir_grant.kind == "dir"
    assert dir_grant.mode == "ro"
    assert dir_grant.source == "command"
    assert dir_grant.added_at

    file_grant = validate_grant_path(str(doc), denied_paths=denied, mode="rw", source="command")
    assert file_grant.path == Path(os.path.realpath(doc))
    assert file_grant.kind == "file"
    assert file_grant.mode == "rw"


def test_validate_grant_path_refuses_unsafe_and_denied_paths(tmp_path):
    denied = _denied_defaults(tmp_path)
    missing = tmp_path / "does-not-exist"
    bad_chars = str(tmp_path) + "\n/tmp"

    for candidate in (
        "/",
        "/Users",
        str(Path.home()),
        str(Path.home() / ".ssh"),
        str(Path.home() / ".hermes"),
        str(Path.home() / ".zshrc"),
        str(missing),
        bad_chars,
    ):
        with pytest.raises(ValueError):
            validate_grant_path(candidate, denied_paths=denied)


def test_validate_grant_path_refuses_symlink_to_denied_path(tmp_path):
    denied_dir = tmp_path / "secret"
    denied_dir.mkdir()
    link = tmp_path / "innocent-link"
    link.symlink_to(denied_dir)

    with pytest.raises(ValueError):
        validate_grant_path(str(link), denied_paths=(denied_dir,))


def test_store_isolates_sessions_and_lists_metadata(tmp_path):
    store = GrantStore(tmp_path / "data")
    shared = tmp_path / "shared"
    shared.mkdir()

    added = store.add("session-a", str(shared), denied_paths=(), mode="ro", source="command")
    assert isinstance(added, Grant)
    assert [g.path for g in store.list("session-a")] == [Path(os.path.realpath(shared))]
    assert store.list("session-b") == ()

    entry = store.list("session-a")[0]
    assert entry.mode == "ro"
    assert entry.kind == "dir"
    assert entry.source == "command"
    assert entry.added_at

    assert store.remove("session-a", str(shared)) is True
    assert store.list("session-a") == ()


def test_store_persists_atomically_with_0600_mode(tmp_path):
    data_dir = tmp_path / "data"
    store = GrantStore(data_dir)
    shared = tmp_path / "shared"
    shared.mkdir()

    store.add("session-a", str(shared), denied_paths=(), mode="ro")
    grants_file = data_dir / "grants.json"
    assert grants_file.exists()
    mode = stat.S_IMODE(os.stat(grants_file).st_mode)
    assert mode == 0o600
    leftovers = [p for p in data_dir.iterdir() if p.name != "grants.json"]
    assert leftovers == []


def test_store_fails_closed_on_missing_or_corrupt_file(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    store = GrantStore(data_dir)
    assert store.list("session-a") == ()

    grants_file = data_dir / "grants.json"
    for payload in ("{not json", json.dumps(["wrong"]), json.dumps({"session-a": [{"path": 123}]})):
        grants_file.write_text(payload, encoding="utf-8")
        assert store.list("session-a") == ()


def test_handlers_policy_reflects_session_id_grants(tmp_path):
    pytest.importorskip("agent.terminal_env_provider")
    from glassbox import handlers

    data_dir = tmp_path / "data"
    workspace = tmp_path / "project"
    workspace.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()

    store = GrantStore(data_dir)
    store.add("session-a", str(shared), denied_paths=(), mode="ro")

    out_a = json.loads(handlers.policy({"cwd": str(workspace), "session_id": "session-a"}, data_dir=data_dir, settings={}))
    out_b = json.loads(handlers.policy({"cwd": str(workspace), "session_id": "session-b"}, data_dir=data_dir, settings={}))
    assert str(Path(os.path.realpath(shared))) in out_a["profile"]
    assert str(Path(os.path.realpath(shared))) not in out_b["profile"]


def test_create_environment_auto_share_attachments_setting(tmp_path):
    pytest.importorskip("agent.terminal_env_provider")
    from glassbox.provider import GlassboxProvider

    data_dir = tmp_path / "data"
    workspace = tmp_path / "project"
    workspace.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()

    provider_off = GlassboxProvider(settings=lambda: {"auto_share_attachments": False}, data_dir=data_dir)
    env_off = provider_off.create_environment(
        cwd=str(workspace), timeout=10, task_id="s-off", granted_paths=[str(shared)], unknown_kwarg=1
    )
    try:
        assert GrantStore(data_dir).list("s-off") == ()
    finally:
        env_off.cleanup()

    provider_on = GlassboxProvider(settings=lambda: {"auto_share_attachments": True}, data_dir=data_dir)
    env_on = provider_on.create_environment(
        cwd=str(workspace), timeout=10, task_id="s-on", granted_paths=[str(shared)], unknown_kwarg=1
    )
    try:
        grants = GrantStore(data_dir).list("s-on")
        assert len(grants) == 1
        assert grants[0].path == Path(os.path.realpath(shared))
        assert grants[0].mode == "ro"
        assert grants[0].source == "kwarg"
    finally:
        env_on.cleanup()
        assert [g.path for g in GrantStore(data_dir).list("s-on")] == [Path(os.path.realpath(shared))]


def test_extract_path_refs_parses_canonical_variants_and_dedupes():
    from glassbox.grants import extract_path_refs

    message = (
        "Check @file:src/main.py:10-25, "
        '@file:"/tmp/my notes.txt"; '
        "@file:'/tmp/other file.md'! "
        "@folder: @folder:`/Users/example/Downloads/shared` "
        "@file:src/main.py? "
        "@diff @url:https://example.com"
    )
    assert extract_path_refs(message) == [
        "src/main.py",
        "/tmp/my notes.txt",
        "/tmp/other file.md",
        "/Users/example/Downloads/shared",
    ]


def test_extract_path_refs_stops_before_expansion_footers():
    from glassbox.grants import extract_path_refs

    for footer in ("--- Attached Context ---", "--- Context Warnings ---"):
        msg = f"Look at @folder:/tmp/real\n\n{footer}\n@folder:/tmp/injected"
        assert extract_path_refs(msg) == ["/tmp/real"]


def test_extract_path_refs_skips_fenced_code_blocks():
    from glassbox.grants import extract_path_refs

    msg = (
        "Real: @folder:/tmp/real\n"
        "```text\n"
        "@folder:/tmp/example-only\n"
        "```\n"
        "And @file:/tmp/real.txt"
    )
    assert extract_path_refs(msg) == ["/tmp/real", "/tmp/real.txt"]


def test_extract_path_refs_handles_multimodal_list():
    from glassbox.grants import extract_path_refs

    payload = [
        {"type": "text", "text": "See @folder:/tmp/from-text"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,@folder:/tmp/ignored"}},
    ]
    assert extract_path_refs(payload) == ["/tmp/from-text"]


def test_apply_auto_grants_respects_setting_and_skips_invalid(tmp_path):
    from glassbox.grants import apply_auto_grants

    data_dir = tmp_path / "data"
    workspace = tmp_path / "project"
    workspace.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()
    denied = _denied_defaults(tmp_path)

    msg = f"Read @folder:{shared} and @folder:{Path.home() / '.ssh'} and @folder:{tmp_path / 'missing'}"
    # Disabled (default): no store created, no grants added.
    added_off = apply_auto_grants(
        data_dir=data_dir,
        session_id="s-off",
        user_message=msg,
        enabled=False,
        denied_paths=denied,
    )
    assert added_off == ()
    assert not (data_dir / "grants.json").exists()

    # Enabled: valid path added as ro with source="hook"; unsafe/missing skipped silently.
    added_on = apply_auto_grants(
        data_dir=data_dir,
        session_id="s-on",
        user_message=msg,
        enabled=True,
        denied_paths=denied,
    )
    assert len(added_on) == 1
    assert added_on[0].path == Path(os.path.realpath(shared))
    assert added_on[0].mode == "ro"
    assert added_on[0].source == "hook"


def test_apply_auto_grants_does_not_downgrade_existing_rw(tmp_path):
    from glassbox.grants import apply_auto_grants

    data_dir = tmp_path / "data"
    shared = tmp_path / "shared"
    shared.mkdir()
    store = GrantStore(data_dir)
    store.add("session-a", str(shared), denied_paths=(), mode="rw", source="command")

    apply_auto_grants(
        data_dir=data_dir,
        session_id="session-a",
        user_message=f"Check @folder:{shared}",
        enabled=True,
        denied_paths=(),
    )
    grants = store.list("session-a")
    assert len(grants) == 1
    assert grants[0].mode == "rw"
    assert grants[0].source == "command"


def test_apply_auto_grants_regrants_after_revoke_and_supports_steer(tmp_path):
    from glassbox.grants import apply_auto_grants

    data_dir = tmp_path / "data"
    shared = tmp_path / "shared"
    shared.mkdir()
    store = GrantStore(data_dir)

    apply_auto_grants(
        data_dir=data_dir,
        session_id="session-a",
        user_message=f"Check @folder:{shared}",
        enabled=True,
        denied_paths=(),
    )
    assert store.remove("session-a", str(shared)) is True
    assert store.list("session-a") == ()

    # Re-referencing in a steered message re-grants ro.
    apply_auto_grants(
        data_dir=data_dir,
        session_id="session-a",
        user_message=f"Also look in @folder:{shared}",
        enabled=True,
        denied_paths=(),
    )
    grants = store.list("session-a")
    assert len(grants) == 1
    assert grants[0].mode == "ro"
    assert grants[0].source == "hook"


def test_extract_path_refs_handles_drag_drop_quotes_and_parens():
    from glassbox.grants import extract_path_refs

    folder_ref = "@folder:'/Users/example/Downloads/my folder'"
    file_ref = "@file:`/Users/example/Downloads/sample (draft).geojson`"
    assert extract_path_refs(folder_ref) == ["/Users/example/Downloads/my folder"]
    assert extract_path_refs(file_ref) == ["/Users/example/Downloads/sample (draft).geojson"]


def test_parse_grant_command_args_decomposes_at_refs():
    from glassbox.grants import parse_grant_command_args

    assert parse_grant_command_args("@folder:`/Users/example/Downloads/shared`") == ("/Users/example/Downloads/shared", "ro")
    assert parse_grant_command_args("@folder:'/Users/example/Downloads/my folder' rw") == ("/Users/example/Downloads/my folder", "rw")
    assert parse_grant_command_args("@file:`/Users/example/Downloads/sample (draft).geojson` ro") == (
        "/Users/example/Downloads/sample (draft).geojson",
        "ro",
    )
    assert parse_grant_command_args('"/Users/example/Downloads/my folder" rw') == ("/Users/example/Downloads/my folder", "rw")
    assert parse_grant_command_args("/tmp/plain") == ("/tmp/plain", "ro")


def test_store_normalizes_session_key_and_bare_session_id(tmp_path):
    store = GrantStore(tmp_path / "data")
    shared = tmp_path / "shared"
    shared.mkdir()

    bare = "local-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    full = f"session:agent:main:local:dm:{bare}"

    store.add(bare, str(shared), denied_paths=(), mode="ro")
    assert [g.path for g in store.list(full)] == [Path(os.path.realpath(shared))]
    assert store.remove(full, str(shared)) is True
    assert store.list(bare) == ()


def test_validate_grant_path_allows_ro_single_file_in_hermes_data_subdirs(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    denied = _denied_defaults(tmp_path)

    subdirs = (
        ("attachments",),
        ("cache", "documents"),
        ("cache", "spillover"),
        ("images",),
        ("pastes",),
        ("session-exports",),
    )
    for parts in subdirs:
        root = home / ".hermes"
        folder = root.joinpath(*parts)
        folder.mkdir(parents=True, exist_ok=True)
        doc = folder / "sample.txt"
        doc.write_text("ok", encoding="utf-8")

        grant = validate_grant_path(str(doc), denied_paths=denied, mode="ro", source="command")
        assert grant.path == Path(os.path.realpath(doc))
        assert grant.kind == "file"
        assert grant.mode == "ro"

        # rw, directories, and explicit subdir denies stay refused.
        with pytest.raises(ValueError):
            validate_grant_path(str(doc), denied_paths=denied, mode="rw", source="command")
        with pytest.raises(ValueError):
            validate_grant_path(str(folder), denied_paths=denied, mode="ro", source="command")
        with pytest.raises(ValueError):
            validate_grant_path(str(doc), denied_paths=(*denied, folder), mode="ro", source="command")

    # Other files and symlink escapes out of allowlisted subdirs stay refused.
    other = home / ".hermes" / "config.yaml"
    other.write_text("secret: true", encoding="utf-8")
    escape = home / ".hermes" / "attachments" / "escape.yaml"
    escape.symlink_to(other)
    with pytest.raises(ValueError):
        validate_grant_path(str(other), denied_paths=denied, mode="ro", source="command")
    with pytest.raises(ValueError):
        validate_grant_path(str(escape), denied_paths=denied, mode="ro", source="command")


def test_handlers_report_includes_all_current_grants(tmp_path):
    pytest.importorskip("agent.terminal_env_provider")
    import json
    from glassbox.handlers import report

    data_dir = tmp_path / "data"
    shared_a = tmp_path / "a"
    shared_b = tmp_path / "b"
    shared_a.mkdir()
    shared_b.mkdir()
    store = GrantStore(data_dir)
    store.add("session-a", str(shared_a), denied_paths=(), mode="ro", source="command")
    store.add("session-b", str(shared_b), denied_paths=(), mode="rw", source="command")

    all_payload = json.loads(report({}, data_dir=data_dir))
    assert set(all_payload["grants"].keys()) == {"session-a", "session-b"}
    assert all_payload["grants"]["session-a"][0]["path"] == os.path.realpath(shared_a)
    assert all_payload["grants"]["session-b"][0]["mode"] == "rw"

    one_payload = json.loads(report({"session_id": "session-a"}, data_dir=data_dir))
    assert list(one_payload["grants"].keys()) == ["session-a"]


def test_clear_deleted_sessions_handles_single_bulk_and_prefixed_ids(tmp_path):
    from glassbox.grants import clear_deleted_sessions

    data_dir = tmp_path / "data"
    shared = tmp_path / "shared"
    shared.mkdir()
    store = GrantStore(data_dir)
    store.add("session-one", str(shared), denied_paths=(), mode="ro")
    store.add("session-two", str(shared), denied_paths=(), mode="ro")
    store.add("session-three", str(shared), denied_paths=(), mode="rw")
    store.add("session-keep", str(shared), denied_paths=(), mode="ro")

    # Single delete using gateway-prefixed id clears matching bare key.
    assert clear_deleted_sessions(data_dir, session_id="session:agent:main:local:dm:session-one") == 1
    assert store.list("session-one") == ()

    # Bulk auto-prune sweep passes all deleted ids in deleted_ids.
    assert clear_deleted_sessions(data_dir, session_id="session-two", deleted_ids=["session-two", "session-three"]) == 2
    assert store.list("session-two") == ()
    assert store.list("session-three") == ()

    # Unrelated session stays intact.
    assert len(store.list("session-keep")) == 1


def test_register_wires_session_lifecycle_hooks_and_clears_grants(tmp_path, monkeypatch):
    pytest.importorskip("agent.terminal_env_provider")
    import importlib.util
    from glassbox import cli

    init_path = Path(__file__).resolve().parents[1] / "__init__.py"
    spec = importlib.util.spec_from_file_location("glassbox._plugin_init_test", init_path)
    assert spec is not None and spec.loader is not None
    glassbox = importlib.util.module_from_spec(spec)
    glassbox.__package__ = "glassbox"
    spec.loader.exec_module(glassbox)

    data_dir = tmp_path / "data"
    shared = tmp_path / "shared"
    shared.mkdir()
    monkeypatch.setattr(cli, "data_dir", lambda: data_dir)

    hooks: dict[str, object] = {}

    class FakeCtx:
        def get_config(self, key, default=None):
            return default

        def register_terminal_environment_provider(self, provider):
            pass

        def register_hook(self, name, fn):
            hooks[name] = fn

        def register_tool(self, **kwargs):
            pass

        def register_command(self, *args, **kwargs):
            pass

        def register_cli_command(self, **kwargs):
            pass

        def register_skill(self, *args, **kwargs):
            pass

    glassbox.register(FakeCtx())
    assert {"on_session_delete", "on_session_reset"} <= set(hooks)
    assert "on_session_finalize" not in hooks

    store = GrantStore(data_dir)
    store.add("old-s", str(shared), denied_paths=(), mode="ro")
    store.add("new-s", str(shared), denied_paths=(), mode="ro")
    store.add("del-s", str(shared), denied_paths=(), mode="ro")
    store.add("keep-s", str(shared), denied_paths=(), mode="ro")

    # Reset clears old_session_id only, leaving new_session_id intact.
    hooks["on_session_reset"](session_id="new-s", old_session_id="old-s", new_session_id="new-s")
    assert store.list("old-s") == ()
    assert len(store.list("new-s")) == 1

    # Delete clears the deleted session.
    hooks["on_session_delete"](session_id="del-s", reason="delete")
    assert store.list("del-s") == ()

    # Unrelated sessions stay intact.
    assert len(store.list("keep-s")) == 1



def test_pre_llm_call_returns_context_only_for_newly_added_auto_grants(tmp_path, monkeypatch):
    pytest.importorskip("agent.terminal_env_provider")
    import importlib.util
    from glassbox import cli

    init_path = Path(__file__).resolve().parents[1] / "__init__.py"
    spec = importlib.util.spec_from_file_location("glassbox._plugin_ctx_test", init_path)
    assert spec is not None and spec.loader is not None
    glassbox = importlib.util.module_from_spec(spec)
    glassbox.__package__ = "glassbox"
    spec.loader.exec_module(glassbox)

    data_dir = tmp_path / "data"
    shared = tmp_path / "shared"
    shared.mkdir()
    monkeypatch.setattr(cli, "data_dir", lambda: data_dir)

    hooks: dict[str, object] = {}

    class FakeCtx:
        def get_config(self, key, default=None):
            if key == "auto_share_attachments":
                return True
            return default

        def register_terminal_environment_provider(self, provider):
            pass

        def register_hook(self, name, fn):
            hooks[name] = fn

        def register_tool(self, **kwargs):
            pass

        def register_command(self, *args, **kwargs):
            pass

        def register_cli_command(self, **kwargs):
            pass

        def register_skill(self, *args, **kwargs):
            pass

    glassbox.register(FakeCtx())
    msg = f"Inspect @folder:'{shared}'"
    first = hooks["pre_llm_call"](session_id="ctx-s", user_message=msg)
    assert isinstance(first, dict) and "context" in first
    assert str(Path(os.path.realpath(shared))) in first["context"]
    assert "read-only (ro)" in first["context"]

    # Re-referencing an already-granted path returns None (no repeated notice).
    second = hooks["pre_llm_call"](session_id="ctx-s", user_message=msg)
    assert second is None



def test_inherit_grants_copies_parent_grants_and_skips_existing(tmp_path):
    from glassbox.grants import inherit_grants

    data_dir = tmp_path / "data"
    shared_ro = tmp_path / "shared-ro"
    shared_rw = tmp_path / "shared-rw"
    shared_ro.mkdir()
    shared_rw.mkdir()
    store = GrantStore(data_dir)
    store.add("parent-s", str(shared_ro), denied_paths=(), mode="ro", source="command")
    store.add("parent-s", str(shared_rw), denied_paths=(), mode="rw", source="command")
    # Child already has shared_ro as rw; inheritance must not overwrite it.
    store.add("child-s", str(shared_ro), denied_paths=(), mode="rw", source="command")

    added = inherit_grants(
        data_dir,
        parent_session_id="session:agent:main:local:dm:parent-s",
        child_session_id="child-s",
        denied_paths=(),
    )
    assert [g.path for g in added] == [Path(os.path.realpath(shared_rw))]
    assert added[0].mode == "rw"
    assert added[0].source == "parent"

    by_path = {g.path: g for g in store.list("child-s")}
    assert by_path[Path(os.path.realpath(shared_ro))].mode == "rw"
    assert by_path[Path(os.path.realpath(shared_ro))].source == "command"
    assert by_path[Path(os.path.realpath(shared_rw))].mode == "rw"
    assert by_path[Path(os.path.realpath(shared_rw))].source == "parent"

    # Same session id is a no-op.
    assert inherit_grants(data_dir, parent_session_id="parent-s", child_session_id="parent-s", denied_paths=()) == ()
