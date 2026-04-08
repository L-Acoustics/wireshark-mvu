"""Test aecp_diagnostics.expert.has_missing_retry_command field.

Scenario: A command is sent with no response and no follow-up retry.
The command should be flagged as having a missing retry.
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "has_missing_retry_command.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 1


def test_command_has_missing_retry(tmp_path, tshark_env):
    """Command with no response and no retry should be flagged as missing retry."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(
        packets, 0, "aecp_diagnostics", "aecp_diagnostics.expert.has_missing_retry_command"
    )
