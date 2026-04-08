"""Test is_late_response: first response in time, second arrives after 250ms but unmatched.

Scenario: command at 0ms, R1 at 50ms (in time), R2 at 300ms — all same IDs.
R1 is associated with the command (response_time = 50ms, in time -> not late).
R2 has no associated command (R1 already took it) -> no response_time -> not late.
Expected:
  - frame 2 (R1): is_late_response = false (associated, in time)
  - frame 3 (R2): is_late_response = false (no associated command, even though 300ms elapsed)
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "late_response_in_time_then_unmatched.txt"

IS_LATE_RESPONSE = "aecp_diagnostics.expert.is_late_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_first_response_is_not_late(tmp_path, tshark_env):
    """First response (associated, arrives 50ms after command) should not be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "aecp_diagnostics", IS_LATE_RESPONSE)


def test_second_response_is_not_late(tmp_path, tshark_env):
    """Second response (no associated command) should not be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 2, "aecp_diagnostics", IS_LATE_RESPONSE)
