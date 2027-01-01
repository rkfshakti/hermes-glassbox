from __future__ import annotations

from glassbox import cli


def test_settings_reads_through_the_injected_plugin_getter():
    cli.set_config_getter(lambda key, default: {"network": True}.get(key, default))
    try:
        data = cli.settings()
        assert data["network"] is True
        assert data["allow_home"] is False
        assert data["audit"] is True
    finally:
        cli.set_config_getter(lambda key, default: default)


def test_settings_reads_auto_share_attachments():
    cli.set_config_getter(lambda key, default: {"auto_share_attachments": True}.get(key, default))
    try:
        data = cli.settings()
        assert data["auto_share_attachments"] is True
    finally:
        cli.set_config_getter(lambda key, default: default)



def test_settings_reads_inherit_parent_grants():
    from glassbox import cli

    assert cli._SETTINGS_DEFAULTS["inherit_parent_grants"] is False
    cli.set_config_getter(lambda key, default=None: True if key == "inherit_parent_grants" else default)
    try:
        assert cli.settings()["inherit_parent_grants"] is True
    finally:
        cli.set_config_getter(None)
