"""Test is_unexpected_response: response with a matching command within 250ms.

Scenario: command at 0ms, response at 50ms (same IDs, in time).
The response is properly associated with the command.
Expected: is_unexpected_response is NOT set on the response.
"""

from pathlib import Path

from helpers import dissect_file, get_field, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "is_timeout_nominal.txt"

IS_UNEXPECTED_RESPONSE = "aecp_diagnostics.expert.is_unexpected_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_response_is_not_unexpected(tmp_path, tshark_env):
    """Response with a matching command within 250ms should not be flagged as unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "aecp_diagnostics", IS_UNEXPECTED_RESPONSE)


def test_response_has_no_errors(tmp_path, tshark_env):
    """Response should not have any errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    has_errors = get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.has_errors")
    assert has_errors != "1"
