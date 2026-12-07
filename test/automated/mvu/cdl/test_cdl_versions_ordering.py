"""Static analysis tests for COMMAND_CDL_VERSIONS ordering in mvu_specs.lua.

These tests parse the Lua source file directly and do not require tshark or
any Wireshark fixtures to run.
"""

import re
from pathlib import Path

MVU_SPECS_LUA = (
    Path(__file__).resolve().parent.parent.parent.parent.parent
    / "src"
    / "common"
    / "mvu_specs.lua"
)

# Matches a single CDL entry: { cdl = N, version = "X.Y" }
_CDL_ENTRY_RE = re.compile(
    r'\{\s*cdl\s*=\s*(\d+)\s*,\s*version\s*=\s*"([\d.]+)"\s*\}'
)

# Matches a leaf table that contains only CDL entries (no nested tables)
_LEAF_ARRAY_RE = re.compile(
    r'\{(\s*\{\s*cdl\s*=\s*\d+\s*,\s*version\s*=\s*"[\d.]+"\s*\},?\s*)+\}',
    re.MULTILINE,
)


def _parse_version(version_str):
    """Parse a version string like '1.3' into a comparable tuple of ints."""
    return tuple(int(part) for part in version_str.split("."))


def _extract_leaf_arrays(lua_text):
    """Return all leaf CDL arrays from the COMMAND_CDL_VERSIONS table.

    Each returned item is a list of (cdl: int, version: str) tuples
    in the order they appear in the source.
    """
    arrays = []
    for match in _LEAF_ARRAY_RE.finditer(lua_text):
        entries = _CDL_ENTRY_RE.findall(match.group(0))
        if entries:
            arrays.append([(int(cdl), ver) for cdl, ver in entries])
    return arrays


def test_cdl_values_are_strictly_descending():
    """Every leaf array must list CDL thresholds in strictly descending order."""
    lua_text = MVU_SPECS_LUA.read_text(encoding="utf-8")
    leaf_arrays = _extract_leaf_arrays(lua_text)
    assert leaf_arrays, "No CDL leaf arrays found — check the regex or file path"

    for entries in leaf_arrays:
        cdl_values = [cdl for cdl, _ in entries]
        for i in range(len(cdl_values) - 1):
            assert cdl_values[i] > cdl_values[i + 1], (
                f"CDL values are not strictly descending: {cdl_values} "
                f"(found {cdl_values[i]} before {cdl_values[i + 1]})"
            )


def test_version_values_are_strictly_descending():
    """Every leaf array must list Milan versions in strictly descending order."""
    lua_text = MVU_SPECS_LUA.read_text(encoding="utf-8")
    leaf_arrays = _extract_leaf_arrays(lua_text)
    assert leaf_arrays, "No CDL leaf arrays found — check the regex or file path"

    for entries in leaf_arrays:
        versions = [ver for _, ver in entries]
        parsed = [_parse_version(v) for v in versions]
        for i in range(len(parsed) - 1):
            assert parsed[i] > parsed[i + 1], (
                f"Version values are not strictly descending: {versions} "
                f"(found '{versions[i]}' before '{versions[i + 1]}')"
            )
