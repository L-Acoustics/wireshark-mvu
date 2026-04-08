"""Test is_suspected_slow field for command: nominal case (single command, response in time)."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "is_suspected_slow_command_nominal.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_command_is_not_suspected_slow(tmp_path, tshark_env):
    """A single command with a response in time should not be suspected slow."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    is_suspected_slow = get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.expert.is_suspected_slow")
    assert is_suspected_slow == "0"


def test_response_is_not_suspected_slow(tmp_path, tshark_env):
    """A response within 250ms should not be suspected slow."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    is_suspected_slow = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.expert.is_suspected_slow")
    assert is_suspected_slow == "0"
