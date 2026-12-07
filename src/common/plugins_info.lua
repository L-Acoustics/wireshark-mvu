--[[
	Copyright (c) 2026 by L-Acoustics.

	This file is part of the Milan Vendor Unique and AECP Diagnostics plugins for Wireshark
	---
		Constants and information about the Wireshark plugins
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

m._info = {
	-- Version format: year.week.patch (e.g. 26.16.0 means year 2026, week 16, patch 0)
	-- Parsed by the installer script to extract the product version (single source of truth)
	version = "26.50.1",
	-- Author information
	author = "L-Acoustics",
	url = "https://github.com/L-Acoustics/wireshark-aecp-diagnostics"
}

--------------------
-- Public Members --
--------------------

--- @return table plugins_common_info Table of plugin information
m.GetPluginsCommonInfo = function()
	local copy = {}
	for k, v in pairs(m._info) do
		copy[k] = v
	end
	return copy
end

-- Return module object
return m
