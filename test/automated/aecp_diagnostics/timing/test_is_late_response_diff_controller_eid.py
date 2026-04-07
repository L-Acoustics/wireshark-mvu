"""Test is_late_response: command has a different Controller Entity ID.

Scenario: command (different controller EID) at 0ms, response (standard IDs) at 50ms.
Different Controller Entity IDs -> different conversations -> response has no associated command.
Expected: is_late_response is NOT set on the response.
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "unexpected_response_cmd_diff_controller_eid.txt"

IS_LATE_RESPONSE = "aecp_diagnostics.expert.is_late_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_response_is_not_late(tmp_path, tshark_env):
    """Response with no associated command (different Controller EID) should not be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "aecp_diagnostics", IS_LATE_RESPONSE)
