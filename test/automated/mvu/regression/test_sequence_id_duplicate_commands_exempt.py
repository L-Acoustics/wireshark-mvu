"""Non-regression test: AECP commands must be exempt from the MVU
conversations module's duplicate sequence ID detection.

Regression covered: conversations.lua's RegisterMessageByType() used to
flag any second message of the same AECP message type within a
conversation as a duplicate, including commands. AECP allows a controller
to retry a command once with the same sequence ID, so commands must not be
flagged.
"""

from pathlib import Path

from helpers import dissect_file, has_expert_field

DATA_FILE = Path(__file__).resolve().parent / "sequence_id_duplicate_commands_exempt.txt"


def test_no_lua_errors(tmp_path, tshark_env):
    """Processing the capture should not produce any Lua errors."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert len(packets) == 2


def test_initial_command_is_not_flagged(tmp_path, tshark_env):
    """The initial command is never flagged as a duplicate."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 0, "mvu", "mvu.expert.sequence_id_duplicate")


def test_retried_command_is_not_flagged(tmp_path, tshark_env):
    """A command retried with the same sequence ID must not be flagged as a
    duplicate, since AECP allows a single retry."""
    packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
    assert not has_expert_field(packets, 1, "mvu", "mvu.expert.sequence_id_duplicate")
