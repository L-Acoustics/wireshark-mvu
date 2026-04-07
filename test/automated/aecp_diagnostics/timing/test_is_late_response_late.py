"""Test is_late_response: response arrives after 250ms — late.

Scenario: command at 0ms, response at 350ms (350ms > 250ms timeout).
Expected: is_late_response IS set on the response.
"""

from pathlib import Path

from helpers import dissect_file, get_field, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "late_response.txt"

IS_LATE_RESPONSE = "aecp_diagnostics.expert.is_late_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_response_is_late(tmp_path, tshark_env):
    """Response arriving after 250ms should be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 1, "aecp_diagnostics", IS_LATE_RESPONSE)


def test_response_has_errors(tmp_path, tshark_env):
    """A late response should have errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    has_errors = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.has_errors")
    assert has_errors == "1"
