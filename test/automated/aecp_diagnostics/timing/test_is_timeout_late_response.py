"""Test is_timeout field: command with late response (>250ms)."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "is_timeout_late_response.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_command_is_timeout(tmp_path, tshark_env):
    """Command with a response after 250ms should be flagged as timeout."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    is_timeout = get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.expert.is_timeout")
    assert is_timeout == "1"
