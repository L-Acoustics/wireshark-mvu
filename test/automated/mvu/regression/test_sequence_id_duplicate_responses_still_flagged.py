"""Non-regression test: AECP responses must still be subject to the MVU
conversations module's duplicate sequence ID detection.

Companion to test_sequence_id_duplicate_commands_exempt.py: commands are
exempt from duplicate detection (a controller may retry once), but a
target should only ever send one response per command, so a repeated
response with the same sequence ID must still be flagged.
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "sequence_id_duplicate_responses_still_flagged.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 3


def test_command_is_not_flagged(tmp_path, tshark_env):
    """The command is never subject to duplicate detection."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 0, "mvu", "mvu.expert.sequence_id_duplicate")


def test_first_response_is_not_flagged(tmp_path, tshark_env):
    """The first response is not a duplicate."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "mvu", "mvu.expert.sequence_id_duplicate")


def test_repeated_response_is_flagged(tmp_path, tshark_env):
    """A second response with the same sequence ID must still be flagged as
    a duplicate."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert has_expert_field(packets, 2, "mvu", "mvu.expert.sequence_id_duplicate")
