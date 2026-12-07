# Extract the product version from the single source of truth in the Lua plugin metadata.
# Expected format: year.week.patch (for example, 26.16.0 means year 2026, week 16, patch 0).
!searchparse /file "..\src\common\plugins_info.lua" 'version = "' PRODUCT_VERSION '"'

# The .0 at the end is required for NSIS to treat it as a four-part version number.
!define VERSION ${PRODUCT_VERSION}.0
