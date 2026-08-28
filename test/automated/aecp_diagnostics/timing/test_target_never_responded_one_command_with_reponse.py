"""Test target_never_responded field: one command with response."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "target_never_responded_one_command_with_reponse.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_initial_command_is_not_flagged(tmp_path, tshark_env):
    """Command with a response within 250ms should not be flagged as target_never_responded."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.target_never_responded") == None
