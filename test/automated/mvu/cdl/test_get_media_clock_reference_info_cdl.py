"""Test CDL warnings for GET_MEDIA_CLOCK_REFERENCE_INFO MVU command."""

from helpers import (
    MVU_CMD_GET_MEDIA_CLOCK_REFERENCE_INFO,
    MVU_MAX_CDL,
    VU_CMD,
    VU_RSP,
    build_mvu_packet_hex,
    dissect_hex_dump,
    get_field,
)

COMMAND_TYPE = MVU_CMD_GET_MEDIA_CLOCK_REFERENCE_INFO


def test_cmd_cdl_larger_than_expected_has_warnings(tmp_path, tshark_env):
    """VU command with CDL > max known should trigger has_warnings."""
    max_cdl = MVU_MAX_CDL[(COMMAND_TYPE, VU_CMD)]
    hex_dump = build_mvu_packet_hex(VU_CMD, COMMAND_TYPE, max_cdl + 4)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert get_field(packets, 0, "mvu", "mvu.has_warnings") == "1"


def test_cmd_cdl_at_max_expected_no_warnings(tmp_path, tshark_env):
    """VU command with CDL == max known should not trigger has_warnings."""
    max_cdl = MVU_MAX_CDL[(COMMAND_TYPE, VU_CMD)]
    hex_dump = build_mvu_packet_hex(VU_CMD, COMMAND_TYPE, max_cdl)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert get_field(packets, 0, "mvu", "mvu.has_warnings") != "1"


def test_rsp_cdl_larger_than_expected_has_warnings(tmp_path, tshark_env):
    """VU response with CDL > max known should trigger has_warnings."""
    max_cdl = MVU_MAX_CDL[(COMMAND_TYPE, VU_RSP)]
    hex_dump = build_mvu_packet_hex(VU_RSP, COMMAND_TYPE, max_cdl + 4)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert get_field(packets, 0, "mvu", "mvu.has_warnings") == "1"


def test_rsp_cdl_at_max_expected_no_warnings(tmp_path, tshark_env):
    """VU response with CDL == max known should not trigger has_warnings."""
    max_cdl = MVU_MAX_CDL[(COMMAND_TYPE, VU_RSP)]
    hex_dump = build_mvu_packet_hex(VU_RSP, COMMAND_TYPE, max_cdl)
    packets = dissect_hex_dump(hex_dump, tmp_path, tshark_env)
    assert len(packets) == 1
    assert get_field(packets, 0, "mvu", "mvu.has_warnings") != "1"
