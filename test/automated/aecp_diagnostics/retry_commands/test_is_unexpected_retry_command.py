"""Test aecp_diagnostics.expert.is_unexpected_retry_command field.

Scenario: Command gets a response in time, then a retry command is sent anyway.
The retry is unexpected because the original command was already answered.
"""

from pathlib import Path

from helpers import dissect_file, get_field, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "is_unexpected_retry_command.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_first_command_is_not_unexpected_retry(tmp_path, tshark_env):
    """First command should not be flagged as unexpected retry."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(
        packets, 0, "aecp_diagnostics", "aecp_diagnostics.expert.is_unexpected_retry_command"
    )


def test_retry_command_is_unexpected(tmp_path, tshark_env):
    """Retry command after a successful response should be flagged as unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(
        packets, 2, "aecp_diagnostics", "aecp_diagnostics.expert.is_unexpected_retry_command"
    )
