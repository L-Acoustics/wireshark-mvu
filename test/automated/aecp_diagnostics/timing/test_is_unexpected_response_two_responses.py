"""Test is_unexpected_response: two responses for the same command, both within 250ms.

Scenario: command at 0ms, R1 at 50ms, R2 at 100ms — all same IDs, all within 250ms.
R1 gets associated with the command.
R2 has no associated command (R1 already took the command's association).
Expected:
  - frame 2 (R1): is_unexpected_response = false (associated with command)
  - frame 3 (R2): is_unexpected_response = true  (no matching command left)
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "unexpected_response_two_responses_same_cmd.txt"

IS_UNEXPECTED_RESPONSE = "aecp_diagnostics.expert.is_unexpected_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_first_response_is_not_unexpected(tmp_path, tshark_env):
    """First response (associated with the command) should not be flagged as unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "aecp_diagnostics", IS_UNEXPECTED_RESPONSE)


def test_second_response_is_unexpected(tmp_path, tshark_env):
    """Second response (no command left to associate with) should be flagged as unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 2, "aecp_diagnostics", IS_UNEXPECTED_RESPONSE)
