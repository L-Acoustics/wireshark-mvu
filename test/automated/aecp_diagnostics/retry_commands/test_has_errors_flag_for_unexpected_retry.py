"""Non-regression test: aecp_diagnostics.has_errors must be set whenever a
feature module inserts an error into the shared errors list.

This complements the MVU regression tests (which cover the actual bug fixed
in mvu_feature_bind_stream.lua / mvu_feature_stream_info_ex.lua) by asserting
the same has_errors aggregation contract on the aecp-diagnostics plugin,
whose features chain the errors list the same way
(AssociatedMessages -> Conversations -> Timing -> RetryCommands).

Reuses the existing is_unexpected_retry_command.txt capture (already
validated by test_is_unexpected_retry_command.py), where frame 3 is flagged
as an unexpected retry command and inserts an error into the errors list.
"""

from pathlib import Path

from helpers import dissect_file, get_field, has_expert_field

DATA_FILE = (
    Path(__file__).resolve().parent / "is_unexpected_retry_command.txt"
)


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_command_and_response_have_no_errors_flag(tmp_path, tshark_env):
    """The initial command/response pair has no errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert get_field(packets, 0, "aecp_diagnostics", "aecp_diagnostics.has_errors") != "1"
    assert get_field(packets, 1, "aecp_diagnostics", "aecp_diagnostics.has_errors") != "1"


def test_unexpected_retry_command_has_errors_flag(tmp_path, tshark_env):
    """The error inserted by the retry-commands feature must be reflected in
    aecp_diagnostics.has_errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(
        packets, 2, "aecp_diagnostics", "aecp_diagnostics.expert.is_unexpected_retry_command"
    )
    assert get_field(packets, 2, "aecp_diagnostics", "aecp_diagnostics.has_errors") == "1"
