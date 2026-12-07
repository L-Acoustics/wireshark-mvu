"""Test mvu.expert.sequence_id_duplicate: duplicate sequence ID detection.

The MVU conversations module detects when two response messages share the
same sequence ID within a conversation, flagging the second as a duplicate.
AECP commands are exempt from this check, since the AECP specifications
allow a controller to retry a command once (same sequence ID) if it did
not receive a response in time.
"""

from helpers import build_mvu_packet_hex, dissect_hex_dump, has_expert_field, VU_CMD, MVU_CMD_GET_MILAN_INFO


def test_no_duplicate_for_command_response_pair(tmp_path, tshark_env):
    """A command and its response should not trigger a duplicate error."""
    from helpers import VU_RSP
    hex_dump = build_mvu_packet_hex(
        VU_CMD, MVU_CMD_GET_MILAN_INFO, 20,
        timestamp="2025-01-01T00:00:00.000000",
    )
    hex_dump += build_mvu_packet_hex(
        VU_RSP, MVU_CMD_GET_MILAN_INFO, 32,
        timestamp="2025-01-01T00:00:00.050000",
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 2
    assert not has_expert_field(packets, 0, "mvu", "mvu.expert.sequence_id_duplicate")
    assert not has_expert_field(packets, 1, "mvu", "mvu.expert.sequence_id_duplicate")


def test_no_duplicate_for_two_commands(tmp_path, tshark_env):
    """Two commands with the same sequence ID are exempt from duplicate
    detection, since a controller may legitimately retry a command once."""
    hex_dump = build_mvu_packet_hex(
        VU_CMD, MVU_CMD_GET_MILAN_INFO, 20,
        timestamp="2025-01-01T00:00:00.000000",
    )
    hex_dump += build_mvu_packet_hex(
        VU_CMD, MVU_CMD_GET_MILAN_INFO, 20,
        timestamp="2025-01-01T00:00:00.300000",
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 2
    assert not has_expert_field(packets, 0, "mvu", "mvu.expert.sequence_id_duplicate")
    assert not has_expert_field(packets, 1, "mvu", "mvu.expert.sequence_id_duplicate")


def test_no_duplicate_for_different_sequence_ids(tmp_path, tshark_env):
    """Two commands with different sequence IDs should not trigger duplicate."""
    hex_dump = build_mvu_packet_hex(
        VU_CMD, MVU_CMD_GET_MILAN_INFO, 20,
        timestamp="2025-01-01T00:00:00.000000",
        sequence_id=1,
    )
    hex_dump += build_mvu_packet_hex(
        VU_CMD, MVU_CMD_GET_MILAN_INFO, 20,
        timestamp="2025-01-01T00:00:00.300000",
        sequence_id=2,
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 2
    assert not has_expert_field(packets, 0, "mvu", "mvu.expert.sequence_id_duplicate")
    assert not has_expert_field(packets, 1, "mvu", "mvu.expert.sequence_id_duplicate")
