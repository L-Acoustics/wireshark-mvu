"""Test is_unexpected_response: response appears before command in the capture.

Scenario: response (frame 1) at 0ms, command (frame 2) at 50ms, same IDs.
The association algorithm only looks backward; since the response precedes
the command in capture order, it has no associated command -> unexpected.
Expected: is_unexpected_response is set on the response (frame 1).
"""

from pathlib import Path

from helpers import dissect_file, get_field, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "unexpected_response_response_before_command.txt"

IS_UNEXPECTED_RESPONSE = "aecp_diagnostics.expert.is_unexpected_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_response_is_unexpected(tmp_path, tshark_env):
    """Response that precedes its command in the capture should be flagged as unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 0, "aecp_diagnostics", IS_UNEXPECTED_RESPONSE)


def test_response_has_errors(tmp_path, tshark_env):
    """Response should have errors because it is unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    has_errors = get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.has_errors")
    assert has_errors == "1"
