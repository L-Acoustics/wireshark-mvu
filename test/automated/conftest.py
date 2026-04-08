"""Shared pytest fixtures for Wireshark Lua plugin testing."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# Allow importing helpers from test subdirectories
sys.path.insert(0, str(Path(__file__).resolve().parent))

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _get_personal_lua_plugin_dir(env):
    """Query tshark for the 'Personal Lua Plugins' directory."""
    result = subprocess.run(
        ["tshark", "-G", "folders"],
        capture_output=True,
        text=True,
        env=env,
    )
    for line in result.stdout.splitlines() + result.stderr.splitlines():
        if "Personal Lua Plugins" in line:
            return Path(line.split(":", 1)[1].strip())
    raise RuntimeError(
        "Could not determine Personal Lua Plugins directory from tshark -G folders"
    )


def _build_tshark_env(temp_dir):
    """Build environment variables that redirect tshark personal paths to temp_dir."""
    env = os.environ.copy()
    temp_str = str(temp_dir)
    # On Windows, WIRESHARK_CONFIG_DIR controls personal plugin paths.
    # On Linux, HOME controls them. Set both for cross-platform support.
    env["WIRESHARK_CONFIG_DIR"] = temp_str
    env["HOME"] = temp_str
    return env


@pytest.fixture(scope="session")
def wireshark_plugin_dir(tmp_path_factory):
    """Deploy both plugins to a temporary Wireshark personal Lua plugin directory."""
    fake_home = tmp_path_factory.mktemp("wireshark_home")
    env = _build_tshark_env(fake_home)

    lua_plugin_dir = _get_personal_lua_plugin_dir(env)

    plugins = {
        "mvu": ["src/common", "src/mvu"],
        "aecp-diagnostics": ["src/common", "src/aecp-diagnostics"],
    }

    for plugin_name, src_dirs in plugins.items():
        plugin_dir = lua_plugin_dir / plugin_name
        plugin_dir.mkdir(parents=True, exist_ok=True)
        for src_rel in src_dirs:
            src_path = REPO_ROOT / src_rel
            for lua_file in src_path.glob("*.lua"):
                shutil.copy2(lua_file, plugin_dir / lua_file.name)

    return fake_home


@pytest.fixture(scope="session")
def tshark_env(wireshark_plugin_dir):
    """Environment variables for running tshark with the test plugins."""
    return _build_tshark_env(wireshark_plugin_dir)
