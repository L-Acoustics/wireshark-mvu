"""Tests for GetEthernetPayload - VLAN tagged (802.1Q) Ethernet frame encapsulation."""

from pathlib import Path

from helpers import dissect_file, get_field, get_layer

DATA_FILE = Path(__file__).resolve().parent / "ethernet_payload_vlan.txt"


class TestVlanTagged:
    """MVU dissection through a VLAN tagged (802.1Q) Ethernet frame."""

    def test_single_packet_dissected(self, tmp_path, tshark_env):
        """Exactly one packet should be present in the capture."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
        assert len(packets) == 1

    def test_mvu_layer_present(self, tmp_path, tshark_env):
        """The MVU protocol layer should be present in the dissection."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
        mvu_layer = get_layer(packets, 0, "mvu")
        assert mvu_layer, "MVU layer not found in VLAN dissection output"

    def test_command_type_is_get_milan_info(self, tmp_path, tshark_env):
        """The MVU command type should be GET_MILAN_INFO (0x0000)."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
        cmd_type = get_field(packets, 0, "mvu", "mvu.command_type")
        assert cmd_type is not None, "mvu.command_type field not found"
        assert int(cmd_type, 0) == 0, f"Expected GET_MILAN_INFO (0), got {cmd_type}"

    def test_specifications_version(self, tmp_path, tshark_env):
        """The specifications version should be 1.0 for CDL=32 response."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
        version = get_field(packets, 0, "mvu", "mvu.specifications_version")
        assert version is not None, "mvu.specifications_version field not found"
        assert "1.0" in version, f"Expected version containing '1.0', got '{version}'"

    def test_no_dissection_errors(self, tmp_path, tshark_env):
        """The MVU dissection should not report any errors."""
        packets = dissect_file(DATA_FILE, tmp_path, tshark_env)
        has_errors = get_field(packets, 0, "mvu", "mvu.has_errors")
        assert has_errors != "1", "MVU dissection reported errors for VLAN frame"
