"""Test target_never_responded field: two commands without response."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "target_never_responded_two_commands_with_verylate_response.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_initial_command_is_flagged(tmp_path, tshark_env):
    """Command without a response should be flagged as target_never_responded."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.target_never_responded") == "1"

def test_retry_command_is_flagged(tmp_path, tshark_env):
    """Command without a response should be flagged as target_never_responded."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.target_never_responded") == "1"
