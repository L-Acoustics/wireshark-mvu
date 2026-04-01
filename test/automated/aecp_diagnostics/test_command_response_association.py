"""Test AECP command/response association diagnostics."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_DIR = Path(__file__).resolve().parent / "data"


def test_command_has_associated_response(tmp_path, tshark_env):
    """The command packet should reference the response frame."""
    packets = dissect_file(DATA_DIR / "command_response_association.txt", tmp_path, tshark_env)
    assert len(packets) == 2
    # Command (frame 1) should reference response (frame 2)
    assert get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.response") == "2"


def test_response_has_associated_command(tmp_path, tshark_env):
    """The response packet should reference the command frame."""
    packets = dissect_file(DATA_DIR / "command_response_association.txt", tmp_path, tshark_env)
    # Response (frame 2) should reference command (frame 1)
    assert get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.command") == "1"


def test_command_is_not_retry(tmp_path, tshark_env):
    """A single command should not be flagged as retry."""
    packets = dissect_file(DATA_DIR / "command_response_association.txt", tmp_path, tshark_env)
    is_retry = get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.is_retry_command")
    assert is_retry != "1"


def test_conversation_index_present_and_same(tmp_path, tshark_env):
    """Both packets should share the same conversation index."""
    packets = dissect_file(DATA_DIR / "command_response_association.txt", tmp_path, tshark_env)
    conv_cmd = get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.conversation")
    conv_rsp = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.conversation")
    assert conv_cmd is not None
    assert conv_rsp is not None
    assert conv_cmd == conv_rsp


def test_response_time_approximately_50ms(tmp_path, tshark_env):
    """The response time should be approximately 50ms (0.050 seconds)."""
    packets = dissect_file(DATA_DIR / "command_response_association.txt", tmp_path, tshark_env)
    response_time = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.response_time")
    assert response_time is not None
    assert abs(float(response_time) - 0.050) < 0.01
