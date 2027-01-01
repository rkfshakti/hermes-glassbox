from __future__ import annotations

from pathlib import Path

from glassbox.policy import build_policy
from glassbox.preflight import _action_for, is_blocked


def _policy(tmp_path, **settings):
    workspace = tmp_path / "project"
    workspace.mkdir()
    return build_policy(workspace, settings, scratch=tmp_path / "scratch")


def test_reads_of_system_paths_are_allowed(tmp_path):
    policy = _policy(tmp_path)
    assert not is_blocked(Path("/usr/bin/python3"), policy, write=False)
    assert not is_blocked(Path("/opt/homebrew/bin/rg"), policy, write=False)


def test_home_and_ssh_are_blocked(tmp_path):
    policy = _policy(tmp_path)
    assert is_blocked(Path.home() / ".ssh" / "id_rsa", policy, write=False)
    assert is_blocked(Path.home() / "Documents" / "notes.txt", policy, write=False)
    assert is_blocked(Path.home() / ".ssh" / "id_rsa", policy, write=True)


def test_shell_startup_and_launch_agents_are_always_blocked(tmp_path):
    policy = _policy(tmp_path, allow_home=True)
    for path in (
        Path.home() / ".zshrc",
        Path.home() / ".bashrc",
        Path.home() / ".profile",
        Path.home() / "Library" / "LaunchAgents" / "com.example.plist",
    ):
        assert is_blocked(path, policy, write=True), path
        assert is_blocked(path, policy, write=False), path


def test_workspace_is_readable_and_writable(tmp_path):
    policy = _policy(tmp_path)
    file = policy.workspace / "notes.txt"
    assert not is_blocked(file, policy, write=False)
    assert not is_blocked(file, policy, write=True)


def test_write_outside_the_workspace_is_blocked(tmp_path):
    policy = _policy(tmp_path)
    assert is_blocked(Path("/private/tmp/elsewhere.txt"), policy, write=True)
    assert not is_blocked(Path("/private/tmp/elsewhere.txt"), policy, write=False)


def test_allow_home_opens_reads_but_not_secrets(tmp_path):
    policy = _policy(tmp_path, allow_home=True)
    assert not is_blocked(Path.home() / "Documents" / "notes.txt", policy, write=False)
    assert is_blocked(Path.home() / ".ssh" / "id_rsa", policy, write=False)


def test_action_for_returns_an_actionable_block(tmp_path):
    policy = _policy(tmp_path)
    action = _action_for("read_file", {"path": "~/.ssh/id_rsa"}, policy)
    assert action is not None
    assert action["action"] == "block"
    assert "read_paths" in action["message"]
    assert _action_for("read_file", {"path": str(policy.workspace / "ok.txt")}, policy) is None
    assert _action_for("terminal", {"command": "pwd"}, policy) is None


def test_session_grants_allow_read_or_write_in_preflight(tmp_path):
    from glassbox.grants import Grant

    workspace = tmp_path / "project"
    workspace.mkdir()
    shared = Path.home() / "Documents" / "glassbox-preflight-grant"
    target = shared / "data.txt"

    ro_grant = Grant(path=shared, mode="ro", kind="dir", added_at="2026-12-31T00:00:00+00:00", source="command")
    policy_ro = build_policy(workspace, {}, scratch=tmp_path / "scratch", session_grants=(ro_grant,))
    assert not is_blocked(target, policy_ro, write=False)
    assert is_blocked(target, policy_ro, write=True)

    policy_other = build_policy(workspace, {}, scratch=tmp_path / "scratch", session_grants=())
    assert is_blocked(target, policy_other, write=False)


def test_preflight_allows_ro_file_grant_under_ancestor_denied_hermes(tmp_path, monkeypatch):
    import os
    from glassbox.grants import Grant

    home = tmp_path / "home"
    attachments = home / ".hermes" / "attachments"
    attachments.mkdir(parents=True)
    doc = attachments / "sample.gpx"
    doc.write_text("<gpx/>", encoding="utf-8")
    sibling = home / ".hermes" / "config.yaml"
    monkeypatch.setenv("HOME", str(home))
    workspace = tmp_path / "project"
    workspace.mkdir()

    grant = Grant(
        path=Path(os.path.realpath(doc)),
        mode="ro",
        kind="file",
        added_at="2026-12-31T00:00:00+00:00",
        source="command",
    )
    policy = build_policy(workspace, {}, scratch=tmp_path / "scratch", session_grants=(grant,))
    assert not is_blocked(grant.path, policy, write=False)
    assert is_blocked(grant.path, policy, write=True)
    assert is_blocked(sibling, policy, write=False)
