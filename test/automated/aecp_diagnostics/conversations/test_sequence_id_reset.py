"""Test conversation identification when sequence IDs reset to zero.

When a controller is restarted or a sequence ID wraps around, the sequence ID
may go back to zero. The conversation tracking must correctly identify these
as new, distinct conversations and not merge them with older conversations
that happened to use the same sequence ID.

Four scenarios are tested:
  - slow_nominal:  seq IDs 0, 1, 2 with >2s between conversations
  - fast_nominal:  seq IDs 0, 1, 2 with <2s between first cmd and last rsp
  - slow_reset:    seq IDs 0, 1, 0 with >2s between conversations
  - fast_reset:    seq IDs 0, 1, 0 with <2s between first cmd and last rsp
"""

from helpers import (
    build_mvu_packet_hex,
    dissect_hex_dump,
    get_field,
    VU_CMD,
    VU_RSP,
    MVU_CMD_GET_MILAN_INFO,
)

CONV_FIELD = "aecp_diagnostics.conversation"
LAYER = "aecp_diagnostics"

# CDL values for GET_MILAN_INFO
CDL_CMD = 20
CDL_RSP = 36


def _build_three_conversations(seq_ids, fast):
    """Build hex dump with three command/response conversation pairs.

    Args:
        seq_ids: Tuple of three sequence IDs for the three conversations.
        fast: If True, all packets are within 2s. If False, each conversation
              is spaced >2s apart.
    """
    hex_dump = ""
    for i, seq_id in enumerate(seq_ids):
        if fast:
            # All conversations within 2 seconds total
            cmd_time = f"2025-01-01T00:00:00.{i * 100000:06d}"
            rsp_time = f"2025-01-01T00:00:00.{i * 100000 + 50000:06d}"
        else:
            # Conversations spaced 3 seconds apart
            cmd_time = f"2025-01-01T00:00:{i * 3:02d}.000000"
            rsp_time = f"2025-01-01T00:00:{i * 3:02d}.050000"
        hex_dump += build_mvu_packet_hex(
            VU_CMD, MVU_CMD_GET_MILAN_INFO, CDL_CMD,
            timestamp=cmd_time, sequence_id=seq_id,
        )
        hex_dump += build_mvu_packet_hex(
            VU_RSP, MVU_CMD_GET_MILAN_INFO, CDL_RSP,
            timestamp=rsp_time, sequence_id=seq_id,
        )
    return hex_dump


def _get_conversation_ids(packets):
    """Return a list of conversation IDs (one per packet)."""
    return [
        get_field(packets, i, LAYER, CONV_FIELD)
        for i in range(len(packets))
    ]


# ── Slow Nominal: seq IDs 0, 1, 2 with >2s spacing ──────────────────────


def test_slow_nominal_packet_count(tmp_path, tshark_env):
    """Six packets should be parsed (three command/response pairs)."""
    hex_dump = _build_three_conversations((0, 1, 2), fast=False)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6


def test_slow_nominal_three_distinct_conversations(tmp_path, tshark_env):
    """Each conversation pair should have a distinct conversation ID."""
    hex_dump = _build_three_conversations((0, 1, 2), fast=False)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    conv_ids = _get_conversation_ids(packets)
    # Each pair should share the same conversation ID
    assert conv_ids[0] == conv_ids[1], "cmd0 and rsp0 should share conversation"
    assert conv_ids[2] == conv_ids[3], "cmd1 and rsp1 should share conversation"
    assert conv_ids[4] == conv_ids[5], "cmd2 and rsp2 should share conversation"
    # All three conversations should be distinct
    assert len({conv_ids[0], conv_ids[2], conv_ids[4]}) == 3, \
        f"Expected 3 distinct conversations, got IDs: {conv_ids}"


# ── Fast Nominal: seq IDs 0, 1, 2 with <2s spacing ──────────────────────


def test_fast_nominal_packet_count(tmp_path, tshark_env):
    """Six packets should be parsed (three command/response pairs)."""
    hex_dump = _build_three_conversations((0, 1, 2), fast=True)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6


def test_fast_nominal_three_distinct_conversations(tmp_path, tshark_env):
    """Each conversation pair should have a distinct conversation ID."""
    hex_dump = _build_three_conversations((0, 1, 2), fast=True)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    conv_ids = _get_conversation_ids(packets)
    # Each pair should share the same conversation ID
    assert conv_ids[0] == conv_ids[1], "cmd0 and rsp0 should share conversation"
    assert conv_ids[2] == conv_ids[3], "cmd1 and rsp1 should share conversation"
    assert conv_ids[4] == conv_ids[5], "cmd2 and rsp2 should share conversation"
    # All three conversations should be distinct
    assert len({conv_ids[0], conv_ids[2], conv_ids[4]}) == 3, \
        f"Expected 3 distinct conversations, got IDs: {conv_ids}"


# ── Slow Reset: seq IDs 0, 1, 0 with >2s spacing ────────────────────────


def test_slow_reset_packet_count(tmp_path, tshark_env):
    """Six packets should be parsed (three command/response pairs)."""
    hex_dump = _build_three_conversations((0, 1, 0), fast=False)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6


def test_slow_reset_three_distinct_conversations(tmp_path, tshark_env):
    """Repeated seq ID 0 after >2s gap should create a new conversation."""
    hex_dump = _build_three_conversations((0, 1, 0), fast=False)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    conv_ids = _get_conversation_ids(packets)
    # Each pair should share the same conversation ID
    assert conv_ids[0] == conv_ids[1], "cmd0 and rsp0 should share conversation"
    assert conv_ids[2] == conv_ids[3], "cmd1 and rsp1 should share conversation"
    assert conv_ids[4] == conv_ids[5], "cmd0' and rsp0' should share conversation"
    # All three conversations should be distinct
    assert len({conv_ids[0], conv_ids[2], conv_ids[4]}) == 3, \
        f"Expected 3 distinct conversations, got IDs: {conv_ids}"


# ── Fast Reset: seq IDs 0, 1, 0 with <2s spacing ────────────────────────


def test_fast_reset_packet_count(tmp_path, tshark_env):
    """Six packets should be parsed (three command/response pairs)."""
    hex_dump = _build_three_conversations((0, 1, 0), fast=True)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6


def test_fast_reset_three_distinct_conversations(tmp_path, tshark_env):
    """Repeated seq ID 0 within <2s should still create a new conversation
    when preceded by a command with seq ID > 0 from the same controller/target."""
    hex_dump = _build_three_conversations((0, 1, 0), fast=True)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    conv_ids = _get_conversation_ids(packets)
    # Each pair should share the same conversation ID
    assert conv_ids[0] == conv_ids[1], "cmd0 and rsp0 should share conversation"
    assert conv_ids[2] == conv_ids[3], "cmd1 and rsp1 should share conversation"
    assert conv_ids[4] == conv_ids[5], "cmd0' and rsp0' should share conversation"
    # All three conversations should be distinct
    assert len({conv_ids[0], conv_ids[2], conv_ids[4]}) == 3, \
        f"Expected 3 distinct conversations, got IDs: {conv_ids}"
