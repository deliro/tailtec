use esp_hal::xtensa_lx::get_stack_pointer;

#[inline(never)]
pub fn report(phase: &str) {
    let heap = esp_alloc::HEAP.stats();
    let sp = get_stack_pointer().addr();
    esp_println::println!(
        "TAILTEC MEMORY phase={} capacity={} used={} free={} peak_since_boot={} allocated_since_boot={} freed_since_boot={} sp=0x{:08x}",
        phase,
        heap.size,
        heap.current_usage,
        heap.size.saturating_sub(heap.current_usage),
        heap.max_usage,
        heap.total_allocated,
        heap.total_freed,
        sp,
    );
}

#[cfg(feature = "xiao-memory-diagnostics")]
pub mod trials;
