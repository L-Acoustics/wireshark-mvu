"""Non-regression test: an error raised by the stream_info_ex feature must
not discard errors already found by earlier dissection stages.

Regression covered: mvu_feature_stream_info_ex.lua used to reset the local
`errors` variable to `{}` right before its "Check errors" section. Because
Lua's `local` only shadows within the enclosing block, this had no visible
effect unless the feature's own check (Descriptor Type) also found an
error: in that case the function returned the freshly-reset table,
discarding errors already found by earlier stages (e.g. the MVU header's
duplicate sequence ID detection).
"""

from pathlib import Path

from helpers import dissect_file, dissect_file_info_column, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "stream_info_ex_duplicate_preserves_header_error.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_first_command_has_no_errors(tmp_path, tshark_env):
    """The first command is not a duplicate and has no errors."""
    info_lines = dissect_file_info_column(DATA_FILE, tmp_path, tshark_env)
    assert "[ERRORS:" not in info_lines[0]


def test_duplicate_and_descriptor_errors_both_reported(tmp_path, tshark_env):
    """Frame 2 must report BOTH the header-stage duplicate error and the
    feature-level Descriptor Type error, not just the last one found.

    Before the fix, the stream_info_ex feature's local reset of `errors`
    discarded the duplicate sequence ID error as soon as it found its own
    Descriptor Type error, leaving only the latter in the Info column.
    """
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 1, "mvu", "mvu.expert.sequence_id_duplicate")
    assert has_expert_field(packets, 1, "mvu", "mvu.expert.descriptor_type_error")

    info_lines = dissect_file_info_column(DATA_FILE, tmp_path, tshark_env)
    frame_2_info = info_lines[1]
    assert "already parsed" in frame_2_info
    assert "Descriptor Type shall be set to STREAM_INPUT" in frame_2_info
