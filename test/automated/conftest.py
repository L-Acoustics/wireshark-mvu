"""Shared pytest fixtures for Wireshark Lua plugin testing."""

import os
import shutil
import sys
from pathlib import Path

import pytest

# Allow importing helpers from test subdirectories
sys.path.insert(0, str(Path(__file__).resolve().parent))

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture(scope="session")
def wireshark_plugin_dir(tmp_path_factory):
    """Deploy both plugins to a temporary Wireshark config directory."""
    config_dir = tmp_path_factory.mktemp("wireshark_config")

    plugins = {
        "mvu": ["src/common", "src/mvu"],
        "aecp-diagnostics": ["src/common", "src/aecp-diagnostics"],
    }

    for plugin_name, src_dirs in plugins.items():
        plugin_dir = config_dir / "plugins" / plugin_name
        plugin_dir.mkdir(parents=True)
        for src_rel in src_dirs:
            src_path = REPO_ROOT / src_rel
            for lua_file in src_path.glob("*.lua"):
                shutil.copy2(lua_file, plugin_dir / lua_file.name)

    return config_dir


@pytest.fixture(scope="session")
def tshark_env(wireshark_plugin_dir):
    """Environment variables for running tshark with the test plugins."""
    env = os.environ.copy()
    env["WIRESHARK_CONFIG_DIR"] = str(wireshark_plugin_dir)
    return env
