"""Test AECP late response diagnostics."""

from pathlib import Path

from helpers import dissect_file, get_field

DATA_DIR = Path(__file__).resolve().parent / "data"


def test_late_response_time(tmp_path, tshark_env):
    """Response time should be approximately 350ms."""
    packets = dissect_file(DATA_DIR / "late_response.txt", tmp_path, tshark_env)
    assert len(packets) == 2
    response_time = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.response_time")
    assert response_time is not None
    assert abs(float(response_time) - 0.350) < 0.01


def test_late_response_has_errors(tmp_path, tshark_env):
    """Response packet should have errors due to late response."""
    packets = dissect_file(DATA_DIR / "late_response.txt", tmp_path, tshark_env)
    has_errors = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.has_errors")
    assert has_errors == "1"


def test_conversation_has_errors(tmp_path, tshark_env):
    """The conversation should be flagged as having errors."""
    packets = dissect_file(DATA_DIR / "late_response.txt", tmp_path, tshark_env)
    conv_errors = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.conversation_has_errors")
    assert conv_errors == "1"
