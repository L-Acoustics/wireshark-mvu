--[[
	Copyright (c) 2026 by L-Acoustics.

	This file is part of the Milan Vendor Unique plugin for Wireshark
	---
		Holds fields belonging to the IEEE 802.3 fields
	---

	Authors: Benjamin Landrot

	Licensed under the GNU General Public License (GPL) version 2
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

		https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express of implied.
	See the License for the specific language governing permissions and
	limitations under the License.

]]

-- Init module object
local m = {}

---------------------
-- Private Members --
---------------------

-- Private list of Field objects
m._fields = {}

-- List of IEEE 802.3 Wireshark field names
-- (fields implemented in the existing Wireshark dissector for IEEE 802.3 protocol)
m._FIELD_NAMES = {
    ETH_TYPE = "eth.type",
	VLAN_ETYPE = "vlan.etype",
}

--------------------
-- Public Methods --
--------------------

--- Load all IEEE 802.3 fields to internal memory for future access using getter methods
--- Must be called before the protocol's dissector gets called
function m.LoadAllFields()
    m._GetField(m._FIELD_NAMES.ETH_TYPE)
    m._GetField(m._FIELD_NAMES.VLAN_ETYPE)
end

--- Read the value of Control Data Length field
--- @return any|nil tvb Ethernet frame payload
function m.GetEthernetPayload(buffer)
	-- Get fields
    local eth_type_f = m._GetField(m._FIELD_NAMES.ETH_TYPE)
	local vlan_etype_f = m._GetField(m._FIELD_NAMES.VLAN_ETYPE)
	local f = vlan_etype_f() or eth_type_f()
	if not f then return nil end
	-- Calculate payload offset based on the position and length of the Ethernet type field (which is before the payload) and return the corresponding TVB
	-- In Wireshark Lua, applying unary minus to a FieldInfo returns the field offset within the TVB.
	local field_offset = -f
	local payload_offset = field_offset + f.len
	local payload_tvb = buffer(payload_offset):tvb()
	return payload_tvb
end

---------------------
-- Private Methods --
---------------------

--- Get a Field object with the provided name.
--- Create the field object only the first time it is requested.
--- When requested again, get it from internal list.
--- @param field_name string Field name
--- @return userdata field
function m._GetField(field_name)

    -- If the field does not exist yet in the list
    if m._fields[field_name] == nil then
        -- Create and add new Field object to the list
        -- See documentation: https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Field.html#lua_fn_Field_new_fieldname_
        m._fields[field_name] = Field.new(field_name)
    end

    -- Return the existing or created field
    return m._fields[field_name]

end

-- Return the module object
return m
