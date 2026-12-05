"""The one-click Manager preset.

The preset is a convenience in the staff form, so a static check is enough:
the button exists, the function exists, and the set it applies includes every
operational control this release added while leaving root, database access and
Telegram out. Disk is scoped to the manager's own files, not the whole box.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_the_manager_button_and_function_exist():
    page = _read("panel.py")
    js = _read("static_mgmt", "management.js")
    assert 'id="nu-manager"' in page
    assert "applyManagerPreset()" in page
    assert "function applyManagerPreset()" in js


def test_the_preset_covers_every_new_control():
    js = _read("static_mgmt", "management.js")
    block = re.search(r"const MANAGER_GRANTS=new Set\(\[(.*?)\]\);", js, re.S)
    assert block, "the manager grant set is missing"
    keys = set(re.findall(r"'([a-z_]+)'", block.group(1)))
    for key in ("fan_control", "proc_kill", "proc_priority",
                "cpumem_detail", "net_detail", "net_proxy",
                "firewall_manage", "disk_delete"):
        assert key in keys, f"manager preset is missing {key}"


def test_the_preset_leaves_admin_only_powers_off():
    js = _read("static_mgmt", "management.js")
    block = re.search(r"const MANAGER_GRANTS=new Set\(\[(.*?)\]\);", js, re.S)
    keys = set(re.findall(r"'([a-z_]+)'", block.group(1)))
    assert "db_write" not in keys
    assert "db_read" not in keys
    assert "db_log" not in keys
    assert "telegram_manage" not in keys
    assert "logs_access" not in keys
    assert "tunnel_manage" not in keys
    # The choice fields are set by name, not by the checkbox set.
    assert 'input[name="nu-terminal"][value="limited"]' in js
    assert 'input[name="nu-disk_scope"][value="own"]' in js
    assert 'input[name="nu-disk_scope"][value="full"]' not in js
