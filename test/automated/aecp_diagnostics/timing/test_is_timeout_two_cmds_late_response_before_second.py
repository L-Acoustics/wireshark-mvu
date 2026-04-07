"""Test is_timeout field: two commands, late response before second command."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "is_timeout_two_cmds_late_response_before_second.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_first_command_is_timeout(tmp_path, tshark_env):
    """First command with late response (>250ms) should be flagged as timeout."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    is_timeout = get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.expert.is_timeout")
    assert is_timeout == "1"


def test_second_command_is_timeout(tmp_path, tshark_env):
    """Second command with no response should be flagged as timeout."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    is_timeout = get_field(packets, 2, "aecp_diagnostics", "aecp_diagnostics.expert.is_timeout")
    assert is_timeout == "1"
