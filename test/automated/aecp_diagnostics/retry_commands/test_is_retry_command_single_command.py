"""Test is_retry_command field: single command with no response."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_FILE = Path(__file__).resolve().parent / "is_retry_command_single_command.txt"


def test_single_command_is_not_retry(tmp_path, tshark_env):
    """A single AEM command should not be flagged as a retry."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 1
    is_retry = get_field(
        packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
    )
    assert is_retry != "1"
