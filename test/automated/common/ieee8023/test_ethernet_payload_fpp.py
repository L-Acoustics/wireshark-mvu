"""Tests for GetEthernetPayload - 802.3br Frame Preemption Protocol encapsulation."""

from pathlib import Path

from helpers import dissect_file, get_field, get_layer

DATA_FILE = Path(__file__).resolve().parent / "ethernet_payload_fpp.txt"

# LINKTYPE_ETHERNET_MPACKET for 802.3br FPP frames
LINKTYPE_ETHERNET_MPACKET = 274


class TestFpp:
    """MVU dissection through an 802.3br Frame Preemption Protocol express frame."""

    def test_single_packet_dissected(self, tmp_path, tshark_env):
        """Exactly one packet should be present in the capture."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env, link_type=LINKTYPE_ETHERNET_MPACKET)
        assert len(packets) == 1

    def test_mvu_layer_present(self, tmp_path, tshark_env):
        """The MVU protocol layer should be present in the dissection."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env, link_type=LINKTYPE_ETHERNET_MPACKET)
        mvu_layer = get_layer(packets, 0, "mvu")
        assert mvu_layer, "MVU layer not found in FPP dissection output"

    def test_command_type_is_get_milan_info(self, tmp_path, tshark_env):
        """The MVU command type should be GET_MILAN_INFO (0x0000)."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env, link_type=LINKTYPE_ETHERNET_MPACKET)
        cmd_type = get_field(packets, 0, "mvu", "mvu.command_type")
        assert cmd_type is not None, "mvu.command_type field not found"
        assert int(cmd_type, 0) == 0, f"Expected GET_MILAN_INFO (0), got {cmd_type}"

    def test_specifications_version(self, tmp_path, tshark_env):
        """The specifications version should be 1.0 for CDL=32 response."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env, link_type=LINKTYPE_ETHERNET_MPACKET)
        version = get_field(packets, 0, "mvu", "mvu.specifications_version")
        assert version is not None, "mvu.specifications_version field not found"
        assert "1.0" in version, f"Expected version containing '1.0', got '{version}'"

    def test_no_dissection_errors(self, tmp_path, tshark_env):
        """The MVU dissection should not report errors for FPP frame."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env, link_type=LINKTYPE_ETHERNET_MPACKET)
        has_errors = get_field(packets, 0, "mvu", "mvu.has_errors")
        assert has_errors != "1", "MVU dissection reported errors for FPP frame"

    def test_fcs_excluded_from_payload(self, tmp_path, tshark_env):
        """The CRC/FCS bytes should not cause warnings in the MVU dissection.

        If GetEthernetPayload includes FCS bytes in the returned buffer,
        the dissector may treat them as unexpected extra bytes and raise warnings.
        """
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env, link_type=LINKTYPE_ETHERNET_MPACKET)
        has_warnings = get_field(packets, 0, "mvu", "mvu.has_warnings")
        assert has_warnings != "1", (
            "MVU dissection reported warnings for FPP frame - "
            "FCS bytes may be leaking into the Ethernet payload"
        )
