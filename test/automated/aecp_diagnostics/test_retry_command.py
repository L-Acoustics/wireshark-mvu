"""Test AECP retry command diagnostics."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_DIR = Path(__file__).resolve().parent / "data"


def test_first_command_is_not_retry(tmp_path, tshark_env):
    """First command should not be flagged as retry."""
    packets = dissect_file(DATA_DIR / "retry_command.txt", tmp_path, tshark_env)
    assert len(packets) == 3
    is_retry = get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command")
    assert is_retry != "1"


def test_second_command_is_retry(tmp_path, tshark_env):
    """Second command should be flagged as retry."""
    packets = dissect_file(DATA_DIR / "retry_command.txt", tmp_path, tshark_env)
    is_retry = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.is_retry_command")
    assert is_retry == "1"


def test_response_associated_with_retry_command(tmp_path, tshark_env):
    """Response should be associated with the second (retry) command."""
    packets = dissect_file(DATA_DIR / "retry_command.txt", tmp_path, tshark_env)
    command_frame = get_field(packets, 2, "aecp_diagnostics", "aecp_diagnostics.command")
    assert command_frame == "2"


def test_response_time_approximately_50ms(tmp_path, tshark_env):
    """Response time should be ~50ms (time between retry command and response)."""
    packets = dissect_file(DATA_DIR / "retry_command.txt", tmp_path, tshark_env)
    response_time = get_field(packets, 2, "aecp_diagnostics", "aecp_diagnostics.response_time")
    assert response_time is not None
    assert abs(float(response_time) - 0.050) < 0.01
