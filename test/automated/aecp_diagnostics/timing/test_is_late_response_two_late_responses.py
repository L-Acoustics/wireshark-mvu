"""Test is_late_response: two responses for the same command, both arrive after 250ms.

Scenario: command at 0ms, R1 at 300ms, R2 at 400ms — all same IDs.
R1 is associated with the command (response_time = 300ms > 250ms -> late).
R2 has no associated command (R1 already took it) -> no response_time -> not late.
Expected:
  - frame 2 (R1): is_late_response = true  (associated, response_time > 250ms)
  - frame 3 (R2): is_late_response = false (no associated command)
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "late_response_two_late_responses.txt"

IS_LATE_RESPONSE = "aecp_diagnostics.expert.is_late_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_first_response_is_late(tmp_path, tshark_env):
    """First response (associated, arrives 300ms after command) should be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 1, "aecp_diagnostics", IS_LATE_RESPONSE)


def test_second_response_is_not_late(tmp_path, tshark_env):
    """Second response (no associated command) should not be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 2, "aecp_diagnostics", IS_LATE_RESPONSE)
