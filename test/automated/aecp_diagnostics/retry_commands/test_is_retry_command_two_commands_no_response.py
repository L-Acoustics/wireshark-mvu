"""Test is_retry_command field: two commands with same sequence ID, no response."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "is_retry_command_two_commands_no_response.txt"


def test_first_command_is_not_retry(tmp_path, tshark_env):
    """First command should not be flagged as a retry."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2
    is_retry = get_field(
        packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
    )
    assert is_retry != "1"


def test_second_command_is_retry(tmp_path, tshark_env):
    """Second command should be flagged as a retry."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    is_retry = get_field(
        packets, 1, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
    )
    assert is_retry == "1"
