"""Helper functions for Wireshark plugin tests."""

import json
import subprocess
from pathlib import Path


def text2pcap(input_path, output_path, link_type=None):
    """Convert a hex dump text file to pcapng using text2pcap.

    Args:
        input_path: Path to the hex dump text file.
        output_path: Destination path for the pcapng file.
        link_type: Optional integer link-layer type (passed as -l to text2pcap).
            Use 274 for LINKTYPE_ETHERNET_MPACKET (802.3br FPP mPackets).
    """
    cmd = ["text2pcap", "-t", "ISO"]
    if link_type is not None:
        cmd += ["-l", str(link_type)]
    cmd += [str(input_path), str(output_path)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"text2pcap failed (rc={result.returncode}):\n"
            f"stderr: {result.stderr}\nstdout: {result.stdout}"
        )


def run_tshark(pcapng_path, env):
    """Run tshark with two-pass analysis and return parsed JSON packets."""
    result = subprocess.run(
        [
            "tshark",
            "-2",
            "-Y",
            "frame",
            "-r",
            str(pcapng_path),
            "-T",
            "json",
            "--no-duplicate-keys",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"tshark failed (rc={result.returncode}):\n"
            f"stderr: {result.stderr}\nstdout: {result.stdout}"
        )
    return json.loads(result.stdout)


def dissect_hex_dump(hex_dump_text, tmp_path, env):
    """Write hex dump to file, convert to pcapng via text2pcap, run tshark."""
    txt_file = tmp_path / "input.txt"
    pcapng_file = tmp_path / "output.pcapng"
    txt_file.write_text(hex_dump_text, encoding="utf-8")
    text2pcap(txt_file, pcapng_file)
    return run_tshark(pcapng_file, env)


def dissect_file(data_file, tmp_path, env, link_type=None):
    """Convert a hex dump file to pcapng, run tshark, return parsed packets.

    Args:
        data_file: Path to the hex dump text file.
        tmp_path: Temporary directory for intermediate files.
        env: Environment variables for tshark.
        link_type: Optional integer link-layer type (passed as -l to text2pcap).
            Use 274 for LINKTYPE_ETHERNET_MPACKET (802.3br FPP mPackets).
    """
    pcapng_file = tmp_path / "output.pcapng"
    text2pcap(data_file, pcapng_file, link_type=link_type)
    return run_tshark(pcapng_file, env)


def get_layer(packets, packet_index, layer_name):
    """Get a protocol layer dict from a specific packet (0-indexed)."""
    return packets[packet_index]["_source"]["layers"].get(layer_name, {})


def get_field(packets, packet_index, layer_name, field_name):
    """Get a field value from a specific layer of a specific packet."""
    return get_layer(packets, packet_index, layer_name).get(field_name)


def has_expert_field(packets, packet_index, layer_name, expert_abbr):
    """Return True if a ProtoExpert field with the given abbreviation is present.

    Lua ProtoExpert items added via add_tvb_expert_info appear in tshark JSON as
    nested objects whose key is the expert message string and whose value is a
    dict containing a '_ws.expert' sub-dict with the expert abbreviation as a key.
    """
    layer = get_layer(packets, packet_index, layer_name)
    for value in layer.values():
        if isinstance(value, dict):
            ws_expert = value.get("_ws.expert", {})
            if isinstance(ws_expert, dict) and expert_abbr in ws_expert:
                return True
    return False


def build_mvu_packet_hex(
    message_type,
    command_type,
    control_data_length,
    timestamp=None,
    sequence_id=1,
):
    """
    Build a text2pcap hex dump for a single MVU packet.

    Args:
        message_type: 6 for VU_CMD, 7 for VU_RSP.
        command_type: MVU command type (e.g. 0x0000 for GET_MILAN_INFO).
        control_data_length: The CDL value to encode in the packet.
        timestamp: Optional ISO timestamp (e.g. '2025-01-01T00:00:00.000000').
        sequence_id: Sequence ID (default 1).

    Returns:
        Hex dump text suitable for text2pcap input.
    """
    # MAC addresses
    if message_type == 6:  # VU_CMD: controller -> target
        dst_mac = bytes([0x00, 0x1B, 0x92, 0x02, 0x23, 0x3B])
        src_mac = bytes([0x00, 0xE0, 0x4C, 0x40, 0x90, 0x2A])
    else:  # VU_RSP: target -> controller
        dst_mac = bytes([0x00, 0xE0, 0x4C, 0x40, 0x90, 0x2A])
        src_mac = bytes([0x00, 0x1B, 0x92, 0x02, 0x23, 0x3B])

    # IEEE 1722 AVTP common header
    subtype = 0xFB  # AECP
    sv_ver_msgtype = message_type & 0x0F

    # Status (5 bits, value 0) + CDL (11 bits)
    status_cdl = control_data_length & 0x7FF

    # IEEE 1722.1 fields
    target_eid = bytes([0x00, 0x1B, 0x92, 0xFF, 0xFE, 0x02, 0x23, 0x3B])
    controller_eid = bytes([0x00, 0xE0, 0x4C, 0xFF, 0xFE, 0x40, 0x90, 0x2A])
    seq_id_bytes = sequence_id.to_bytes(2, "big")
    vu_protocol_id = bytes([0x00, 0x1B, 0xC5, 0x0A, 0xC1, 0x00])  # MVU

    # MVU payload: command type (2 bytes) + zero-filled remaining
    cmd_type_bytes = command_type.to_bytes(2, "big")
    mvu_overhead = 8 + 2 + 6  # controller_eid + seq_id + vu_protocol_id
    mvu_payload_len = max(0, control_data_length - mvu_overhead)
    remaining = max(0, mvu_payload_len - 2)

    # Assemble packet
    packet = bytearray()
    packet += dst_mac + src_mac
    packet += bytes([0x22, 0xF0])  # EtherType (IEEE 1722 AVTP)
    packet += bytes([subtype, sv_ver_msgtype])
    packet += status_cdl.to_bytes(2, "big")
    packet += target_eid
    packet += controller_eid + seq_id_bytes + vu_protocol_id
    packet += cmd_type_bytes + bytes(remaining)

    # Pad to minimum Ethernet frame size (60 bytes without FCS)
    if len(packet) < 60:
        packet += bytes(60 - len(packet))

    # Format as text2pcap hex dump
    lines = []
    if timestamp:
        lines.append(timestamp)
    for offset in range(0, len(packet), 16):
        chunk = packet[offset : offset + 16]
        hex_str = " ".join(f"{b:02x}" for b in chunk)
        lines.append(f"{offset:04x}  {hex_str}")
    lines.append("")
    return "\n".join(lines)


# ── MVU constants ──────────────────────────────────────────────────────────

VU_CMD = 6  # VENDOR_UNIQUE_COMMAND message type
VU_RSP = 7  # VENDOR_UNIQUE_RESPONSE message type

# MVU command type codes (from mvu_specs.lua)
MVU_CMD_GET_MILAN_INFO = 0x0000
MVU_CMD_SET_SYSTEM_UNIQUE_ID = 0x0001
MVU_CMD_GET_SYSTEM_UNIQUE_ID = 0x0002
MVU_CMD_SET_MEDIA_CLOCK_REFERENCE_INFO = 0x0003
MVU_CMD_GET_MEDIA_CLOCK_REFERENCE_INFO = 0x0004
MVU_CMD_BIND_STREAM = 0x0005
MVU_CMD_UNBIND_STREAM = 0x0006
MVU_CMD_GET_STREAM_INPUT_INFO_EX = 0x0007

# Maximum known CDL per (command_type, message_type) from mvu_specs.lua
MVU_MAX_CDL = {
    (MVU_CMD_GET_MILAN_INFO, VU_CMD): 20,
    (MVU_CMD_GET_MILAN_INFO, VU_RSP): 36,
    (MVU_CMD_SET_SYSTEM_UNIQUE_ID, VU_CMD): 92,
    (MVU_CMD_SET_SYSTEM_UNIQUE_ID, VU_RSP): 92,
    (MVU_CMD_GET_SYSTEM_UNIQUE_ID, VU_CMD): 20,
    (MVU_CMD_GET_SYSTEM_UNIQUE_ID, VU_RSP): 92,
    (MVU_CMD_SET_MEDIA_CLOCK_REFERENCE_INFO, VU_CMD): 92,
    (MVU_CMD_SET_MEDIA_CLOCK_REFERENCE_INFO, VU_RSP): 92,
    (MVU_CMD_GET_MEDIA_CLOCK_REFERENCE_INFO, VU_CMD): 20,
    (MVU_CMD_GET_MEDIA_CLOCK_REFERENCE_INFO, VU_RSP): 92,
    (MVU_CMD_BIND_STREAM, VU_CMD): 36,
    (MVU_CMD_BIND_STREAM, VU_RSP): 36,
    (MVU_CMD_UNBIND_STREAM, VU_CMD): 24,
    (MVU_CMD_UNBIND_STREAM, VU_RSP): 24,
    (MVU_CMD_GET_STREAM_INPUT_INFO_EX, VU_CMD): 24,
    (MVU_CMD_GET_STREAM_INPUT_INFO_EX, VU_RSP): 36,
}
