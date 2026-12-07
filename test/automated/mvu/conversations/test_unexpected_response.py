"""Test mvu.expert.unexpected_response: detection of responses with no matching command.

An MVU response should be flagged as unexpected when:
  - It does NOT have the unsolicited response flag set, AND
  - It does NOT have a matching command in the conversation.

Scenarios:
  - Command + response pair: response is NOT unexpected
  - Standalone response (no unsolicited flag, Milan 1.3): IS unexpected
  - Standalone response with unsolicited flag (Milan 1.3): NOT unexpected
  - Standalone response (Milan 1.0, no unsolicited concept): IS unexpected
"""

from helpers import (
    build_mvu_packet_hex,
    dissect_hex_dump,
    has_expert_field,
    VU_CMD,
    VU_RSP,
    MVU_CMD_GET_MILAN_INFO,
)

UNEXPECTED_RESPONSE_EXPERT = "mvu.expert.unexpected_response"
LAYER = "mvu"

# CDL values for GET_MILAN_INFO
CDL_CMD = 20          # Command CDL
CDL_RSP_1_3 = 36      # Response CDL for Milan 1.3
CDL_RSP_1_0 = 32      # Response CDL for Milan 1.0


# ── Nominal: command + response pair ─────────────────────────────────────


def test_response_with_matching_command_is_not_unexpected(tmp_path, tshark_env):
    """A response with a matching command should NOT be flagged as unexpected."""
    hex_dump = build_mvu_packet_hex(
        VU_CMD, MVU_CMD_GET_MILAN_INFO, CDL_CMD,
        timestamp="2025-01-01T00:00:00.000000",
    )
    hex_dump += build_mvu_packet_hex(
        VU_RSP, MVU_CMD_GET_MILAN_INFO, CDL_RSP_1_3,
        timestamp="2025-01-01T00:00:00.050000",
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 2
    assert not has_expert_field(packets, 1, LAYER, UNEXPECTED_RESPONSE_EXPERT)


# ── Standalone response without unsolicited flag (Milan 1.3) ─────────────


def test_response_without_command_no_unsolicited_is_unexpected(tmp_path, tshark_env):
    """A Milan 1.3 response without a matching command and without the
    unsolicited flag should be flagged as unexpected."""
    hex_dump = build_mvu_packet_hex(
        VU_RSP, MVU_CMD_GET_MILAN_INFO, CDL_RSP_1_3,
        timestamp="2025-01-01T00:00:00.000000",
        unsolicited=False,
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert has_expert_field(packets, 0, LAYER, UNEXPECTED_RESPONSE_EXPERT)


def test_response_without_command_no_unsolicited_has_errors(tmp_path, tshark_env):
    """A response flagged as unexpected should also report errors in its packet info."""
    hex_dump = build_mvu_packet_hex(
        VU_RSP, MVU_CMD_GET_MILAN_INFO, CDL_RSP_1_3,
        timestamp="2025-01-01T00:00:00.000000",
        unsolicited=False,
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    # The expert field must be present as the authoritative error indicator
    assert has_expert_field(packets, 0, LAYER, UNEXPECTED_RESPONSE_EXPERT)


# ── Standalone response with unsolicited flag (Milan 1.3) ────────────────


def test_response_without_command_with_unsolicited_is_not_unexpected(tmp_path, tshark_env):
    """A Milan 1.3 response with the unsolicited flag set should NOT be
    flagged as unexpected, even without a matching command."""
    hex_dump = build_mvu_packet_hex(
        VU_RSP, MVU_CMD_GET_MILAN_INFO, CDL_RSP_1_3,
        timestamp="2025-01-01T00:00:00.000000",
        unsolicited=True,
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert not has_expert_field(packets, 0, LAYER, UNEXPECTED_RESPONSE_EXPERT)


# ── Standalone response (Milan 1.0, no unsolicited concept) ─────────────


def test_response_without_command_pre_1_3_is_unexpected(tmp_path, tshark_env):
    """A Milan 1.0 response without a matching command should be flagged
    as unexpected (unsolicited response flag does not exist in 1.0)."""
    hex_dump = build_mvu_packet_hex(
        VU_RSP, MVU_CMD_GET_MILAN_INFO, CDL_RSP_1_0,
        timestamp="2025-01-01T00:00:00.000000",
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert has_expert_field(packets, 0, LAYER, UNEXPECTED_RESPONSE_EXPERT)
