"""Test is_late_response: response appears before command in the capture.

Scenario: response (frame 1) at 0ms, command (frame 2) at 50ms, same IDs.
Response has no associated command (precedes it in capture order) -> no response_time.
Expected: is_late_response is NOT set on the response.
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "unexpected_response_response_before_command.txt"

IS_LATE_RESPONSE = "aecp_diagnostics.expert.is_late_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_response_is_not_late(tmp_path, tshark_env):
    """Response without an associated command has no response_time and is not late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 0, "aecp_diagnostics", IS_LATE_RESPONSE)
