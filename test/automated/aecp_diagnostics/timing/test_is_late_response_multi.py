"""Test is_late_response: multiple conversations, some late, some without a matching command.

Scenario:
  - frame 1: command (seq=0) at 0ms
  - frame 2: response (seq=0) at 350ms — associated with frame 1, late (>250ms)
  - frame 3: response (seq=1) at 400ms — no matching command (seq=1 has no command)

Expected:
  - frame 2: is_late_response = true  (associated command, response_time > 250ms)
  - frame 3: is_late_response = false (no associated command, no response_time set)
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "late_response_multi_conversations.txt"

IS_LATE_RESPONSE = "aecp_diagnostics.expert.is_late_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_late_associated_response_is_flagged(tmp_path, tshark_env):
    """Response with an associated command that arrives late should be flagged."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 1, "aecp_diagnostics", IS_LATE_RESPONSE)


def test_unmatched_response_is_not_late(tmp_path, tshark_env):
    """Response with no associated command should not be flagged as late."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 2, "aecp_diagnostics", IS_LATE_RESPONSE)
