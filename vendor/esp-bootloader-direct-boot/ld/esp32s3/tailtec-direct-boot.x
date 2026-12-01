INCLUDE "hal-defaults.x"
ESP_HAL_DATA_CACHE_SIZE = 0x8000;
INCLUDE "direct_boot_memory.x"

REGION_ALIAS("ROTEXT", irom_seg);
REGION_ALIAS("RODATA", drom_seg);
REGION_ALIAS("RWTEXT", iram_seg);
REGION_ALIAS("RWDATA", dram_seg);

INCLUDE "direct_boot_layout.x"

INCLUDE "stack.x"
