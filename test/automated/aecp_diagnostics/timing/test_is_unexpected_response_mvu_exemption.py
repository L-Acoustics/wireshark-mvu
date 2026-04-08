"""Test is_unexpected_response: MVU messages are exempt from unexpected response detection.

The AECP diagnostics plugin should only flag responses as unexpected when
they are NOT MVU messages. MVU messages support unsolicited responses, so
they should not trigger this error in the AECP diagnostics layer.

Scenarios:
  - MVU VU_RSP with no matching command: should NOT be flagged
  - AEM_RSP with no matching command: should be flagged
"""

from helpers import (
    build_aem_packet_hex,
    build_mvu_packet_hex,
    dissect_hex_dump,
    has_expert_field,
    AEM_RSP,
    AEM_CMD_READ_DESCRIPTOR,
    VU_RSP,
    MVU_CMD_GET_MILAN_INFO,
)

IS_UNEXPECTED_RESPONSE = "aecp_diagnostics.expert.is_unexpected_response"
LAYER = "aecp_diagnostics"

# CDL for GET_MILAN_INFO response (Milan 1.3)
MVU_CDL_RSP = 36

# CDL for a minimal AEM response (controller_eid + seq_id + command_type + padding)
AEM_CDL = 20


# ── MVU response without matching command ────────────────────────────────


def test_mvu_response_without_command_is_not_unexpected(tmp_path, tshark_env):
    """An MVU response with no matching command should NOT be flagged as
    unexpected in AECP diagnostics, because MVU supports unsolicited responses."""
    hex_dump = build_mvu_packet_hex(
        VU_RSP, MVU_CMD_GET_MILAN_INFO, MVU_CDL_RSP,
        timestamp="2025-01-01T00:00:00.000000",
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert not has_expert_field(packets, 0, LAYER, IS_UNEXPECTED_RESPONSE)


# ── AEM response without matching command ────────────────────────────────


def test_aem_response_without_command_is_unexpected(tmp_path, tshark_env):
    """An AEM response with no matching command should be flagged as
    unexpected in AECP diagnostics."""
    hex_dump = build_aem_packet_hex(
        AEM_RSP, AEM_CMD_READ_DESCRIPTOR, AEM_CDL,
        timestamp="2025-01-01T00:00:00.000000",
    )
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert has_expert_field(packets, 0, LAYER, IS_UNEXPECTED_RESPONSE)
