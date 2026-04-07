"""Test is_unexpected_response: multiple conversations, only some with matching commands.

Scenario:
  - frame 1: command (seq=0)
  - frame 2: response (seq=0, 50ms) — matches frame 1 -> NOT unexpected
  - frame 3: response (seq=1, 100ms) — no command with seq=1 -> IS unexpected

Expected:
  - frame 2 (seq=0 response): is_unexpected_response = false
  - frame 3 (seq=1 response): is_unexpected_response = true
"""

from pathlib import Path

from helpers import dissect_file, get_field, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "unexpected_response_multi_conversations.txt"

IS_UNEXPECTED_RESPONSE = "aecp_diagnostics.expert.is_unexpected_response"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_matched_response_is_not_unexpected(tmp_path, tshark_env):
    """Response with a matching command (seq=0) should not be flagged as unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "aecp_diagnostics", IS_UNEXPECTED_RESPONSE)


def test_unmatched_response_is_unexpected(tmp_path, tshark_env):
    """Response with no matching command (seq=1) should be flagged as unexpected."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 2, "aecp_diagnostics", IS_UNEXPECTED_RESPONSE)


def test_unmatched_response_has_errors(tmp_path, tshark_env):
    """The unmatched response (seq=1) should have errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    has_errors = get_field(packets, 2, "aecp_diagnostics", "aecp_diagnostics.has_errors")
    assert has_errors == "1"
