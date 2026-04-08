"""Test is_unexpected_response: matching command exists but arrives more than 250ms before the response.

Scenario: command at 0ms, response at 350ms (>250ms), same IDs.
The response arrives late, but it is still associated with the command
(the association algorithm is order-based, not time-based).
Expected: is_unexpected_response is NOT set (the response is associated, just late).
Note: is_late_response IS set because response_time > 250ms.
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "late_response.txt"

IS_UNEXPECTED_RESPONSE = "aecp_diagnostics.expert.is_unexpected_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_late_response_is_not_unexpected(tmp_path, tshark_env):
    """A late response that still has a matching command is associated and not unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "aecp_diagnostics", IS_UNEXPECTED_RESPONSE)
