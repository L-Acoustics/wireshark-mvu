"""Test is_late_response: standalone response with no matching command.

Scenario: a single VU_RSP with no preceding command.
No associated command -> no response_time computed -> is_late_response is NOT set.
Expected: is_late_response is NOT set on the response.
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "unexpected_response_standalone_response.txt"

IS_LATE_RESPONSE = "aecp_diagnostics.expert.is_late_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 1


def test_response_is_not_late(tmp_path, tshark_env):
    """Response with no associated command should not be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 0, "aecp_diagnostics", IS_LATE_RESPONSE)
