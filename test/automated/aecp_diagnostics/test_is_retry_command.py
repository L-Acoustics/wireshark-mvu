"""Tests for the is_retry_command field of the aecp-diagnostics plugin."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_DIR = Path(__file__).resolve().parent / "data"


class TestIsRetryCommandSingleCommand:
    """Case 1: Single command with no response."""

    def test_single_command_is_not_retry(self, tmp_path, tshark_env):
        """A single AEM command should not be flagged as a retry."""
        packets = dissect_file(
            DATA_DIR / "is_retry_command_single_command.txt", tmp_path, tshark_env
        )
        assert len(packets) == 1
        is_retry = get_field(
            packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
        )
        assert is_retry != "1"


class TestIsRetryCommandTwoCommandsNoResponse:
    """Case 2: Two commands with same sequence ID, no response in between."""

    def test_first_command_is_not_retry(self, tmp_path, tshark_env):
        """First command should not be flagged as a retry."""
        packets = dissect_file(
            DATA_DIR / "is_retry_command_two_commands_no_response.txt",
            tmp_path,
            tshark_env,
        )
        assert len(packets) == 2
        is_retry = get_field(
            packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
        )
        assert is_retry != "1"

    def test_second_command_is_retry(self, tmp_path, tshark_env):
        """Second command should be flagged as a retry."""
        packets = dissect_file(
            DATA_DIR / "is_retry_command_two_commands_no_response.txt",
            tmp_path,
            tshark_env,
        )
        is_retry = get_field(
            packets, 1, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
        )
        assert is_retry == "1"


class TestIsRetryCommandTwoCommandsWithResponse:
    """Case 3: Two commands with same sequence ID, one response in between."""

    def test_first_command_is_not_retry(self, tmp_path, tshark_env):
        """First command should not be flagged as a retry."""
        packets = dissect_file(
            DATA_DIR / "is_retry_command_two_commands_with_response.txt",
            tmp_path,
            tshark_env,
        )
        assert len(packets) == 3
        is_retry = get_field(
            packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
        )
        assert is_retry != "1"

    def test_second_command_is_retry(self, tmp_path, tshark_env):
        """Second command (third packet) should be flagged as a retry
        even though a response was received in between."""
        packets = dissect_file(
            DATA_DIR / "is_retry_command_two_commands_with_response.txt",
            tmp_path,
            tshark_env,
        )
        is_retry = get_field(
            packets, 2, "aecp_diagnostics", "aecp_diagnostics.is_retry_command"
        )
        assert is_retry == "1"
