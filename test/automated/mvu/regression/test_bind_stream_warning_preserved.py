"""Non-regression test: mvu.has_warnings must reflect header-stage warnings
even when the BIND_STREAM feature itself finds nothing wrong.

Companion to test_bind_stream_duplicate_preserves_header_error.py, covering
warnings rather than errors, to guard against a similar regression being
introduced for the warnings list.
"""

from pathlib import Path

from helpers import dissect_file, get_field, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "bind_stream_warning_preserved.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 1


def test_unexpected_trailing_bytes_are_detected(tmp_path, tshark_env):
    """The 4 trailing bytes beyond the Control Data Length are flagged."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 0, "mvu", "mvu.expert.control_data_length_warning")


def test_command_has_warnings_flag(tmp_path, tshark_env):
    """The header-stage warning must survive the bind_stream feature and be
    reflected in mvu.has_warnings."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert get_field(packets, 0, "mvu", "mvu.has_warnings") == "1"


def test_command_has_no_errors(tmp_path, tshark_env):
    """A warning alone should not be reported as an error."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert get_field(packets, 0, "mvu", "mvu.has_errors") != "1"
