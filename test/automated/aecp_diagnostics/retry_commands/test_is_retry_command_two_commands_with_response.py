"""Test is_retry_command field: two commands with response in between."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "is_retry_command_two_commands_with_response.txt"


def test_first_command_is_not_retry(tmp_path, tshark_env):
    """First command should not be flagged as a retry."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3
    is_retry = get_field(
        packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
    )
    assert is_retry != "1"


def test_second_command_is_retry(tmp_path, tshark_env):
    """Second command (third packet) should be flagged as a retry
    even though a response was received in between."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    is_retry = get_field(
        packets, 2, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
    )
    assert is_retry == "1"
