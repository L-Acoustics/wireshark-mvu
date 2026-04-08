"""Test MVU duplicate detection when sequence IDs reset to zero.

When a controller is restarted or a sequence ID wraps around, the sequence ID
may go back to zero. The conversation tracking must correctly identify these
as new, distinct conversations and not flag them as duplicates.

Four scenarios are tested:
  - slow_nominal:  seq IDs 0, 1, 2 with >2s between conversations
  - fast_nominal:  seq IDs 0, 1, 2 with <2s between first cmd and last rsp
  - slow_reset:    seq IDs 0, 1, 0 with >2s between conversations
  - fast_reset:    seq IDs 0, 1, 0 with <2s between first cmd and last rsp
"""

from helpers import (
    build_mvu_packet_hex,
    dissect_hex_dump,
    has_expert_field,
    VU_CMD,
    VU_RSP,
    MVU_CMD_GET_MILAN_INFO,
)

DUPLICATE_EXPERT = "mvu.expert.sequence_id_duplicate"
LAYER = "mvu"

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


# ── Slow Nominal: seq IDs 0, 1, 2 with >2s spacing ──────────────────────


def test_slow_nominal_no_duplicates(tmp_path, tshark_env):
    """Three distinct seq IDs spaced >2s apart should not trigger duplicates."""
    hex_dump = _build_three_conversations((0, 1, 2), fast=False)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6
    for i in range(6):
        assert not has_expert_field(packets, i, LAYER, DUPLICATE_EXPERT), \
            f"Packet {i} should not be flagged as duplicate"


# ── Fast Nominal: seq IDs 0, 1, 2 with <2s spacing ──────────────────────


def test_fast_nominal_no_duplicates(tmp_path, tshark_env):
    """Three distinct seq IDs within <2s should not trigger duplicates."""
    hex_dump = _build_three_conversations((0, 1, 2), fast=True)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6
    for i in range(6):
        assert not has_expert_field(packets, i, LAYER, DUPLICATE_EXPERT), \
            f"Packet {i} should not be flagged as duplicate"


# ── Slow Reset: seq IDs 0, 1, 0 with >2s spacing ────────────────────────


def test_slow_reset_no_duplicates(tmp_path, tshark_env):
    """Repeated seq ID 0 after >2s gap should not trigger duplicates."""
    hex_dump = _build_three_conversations((0, 1, 0), fast=False)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6
    for i in range(6):
        assert not has_expert_field(packets, i, LAYER, DUPLICATE_EXPERT), \
            f"Packet {i} should not be flagged as duplicate"


# ── Fast Reset: seq IDs 0, 1, 0 with <2s spacing ────────────────────────


def test_fast_reset_no_duplicates(tmp_path, tshark_env):
    """Repeated seq ID 0 within <2s (after seq ID > 0) should not trigger
    duplicates because the reset indicates a new conversation."""
    hex_dump = _build_three_conversations((0, 1, 0), fast=True)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 6
    for i in range(6):
        assert not has_expert_field(packets, i, LAYER, DUPLICATE_EXPERT), \
            f"Packet {i} should not be flagged as duplicate"
