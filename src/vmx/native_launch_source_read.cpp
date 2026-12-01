#include "vmm_internal.h"
#include "native_host_memory_internal.h"
#include "knhv_native_launch_source.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using namespace knhv;
using Source = NativeLaunchSourceState;
LONG ReadLong(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}
knhv_native::HostWindow* RootWindow(const VcpuContext& vcpu) {
    const auto& source = vcpu.NativeLaunchSource;
    const auto& record = vcpu.NativeLaunch;
    const auto& binding = record.binding;
    auto* memory = knhv_native::g_native_host_memory;
    const auto irql = KeGetCurrentIrql();
    if (!ValidateNativeLaunchLateSource(vcpu) || !source.ready || source.preparing ||
        source.failure != NativeLaunchSourceFailure::None || g_VcpuData == nullptr ||
        !IsNativeLaunchBindingValid(binding) || record.phase != NativeLaunchPhase::Armed ||
        binding.owner != reinterpret_cast<u64>(&vcpu) || binding.owner != source.owner ||
        binding.vmcs != vcpu.VmcsPhys || binding.vmcs != source.vmcs || binding.cpu != source.cpu ||
        binding.cpu_count != g_ProcessorCount || source.cpu >= g_ProcessorCount ||
        &g_VcpuData[source.cpu] != &vcpu || CurrentProcessorIndex() != source.cpu ||
        (irql != IPI_LEVEL && irql != HIGH_LEVEL) || ReadLong(g_HvLifecycle) != kHvLifecycleStarting ||
        ReadLong(vcpu.State) != VcpuLaunched || ReadLong(vcpu.VmcsCurrent) != VmcsCurrentStateActive ||
        !NativeLaunchFreezeHeld() || source.frozen_epoch != binding.epoch ||
        source.prepared_attempt == ~u64{0} || source.prepared_attempt + 1 != binding.attempt ||
        memory == nullptr || memory->ready != 1 || memory->cpu_count != binding.cpu_count ||
        memory->physical_bits < 32 || memory->physical_bits > 52 ||
        memory->physical_bits != source.paging.physical_bits || memory->self_slot != source.paging.self_slot ||
        memory->supports_1gb != source.paging.supports_1gb ||
        (source.source_cr3 & kNativePagingAddressMask) != source.paging.root ||
        (__readcr3() & kNativePagingAddressMask) != memory->root) return nullptr;
    auto* window = memory->windows[source.cpu];
    if (window == nullptr || window->vcpu != &vcpu || window->cpu != source.cpu ||
        ReadLong(window->ready) != 1 || ReadLong(window->busy) != 0 ||
        knhv_native::CheckNativePhysicalContext(*window, source.paging.cr0) != NativeMemoryStatus::Success)
        return nullptr;
    return window;
}
bool RootStackBounds(const Source& source, u64 address, u32 bytes) {
    if (source.stack_mdl == nullptr || source.stack_alias == nullptr || !source.stack_locked ||
        source.stack_pages == 0 || source.stack_pages > kNativeLaunchSourceStackPages ||
        source.table_count == 0 || source.table_count > kNativeLaunchSourceTableCapacity ||
        source.stack_low == 0 || source.stack_high <= source.stack_low ||
        source.stack_high > ~u64{0} - 0xFFFU || source.stack_high - source.stack_low > kNativeLaunchSourceStackBytes ||
        !IsNativeCallUpperAddress(source.stack_low, 48) || !IsNativeCallUpperAddress(source.stack_high - 1, 48) ||
        address < source.stack_low || address >= source.stack_high || bytes > source.stack_high - address) return false;
    const u64 page_low = source.stack_low & ~0xFFFULL;
    const u64 page_high = (source.stack_high + 0xFFFULL) & ~0xFFFULL;
    return page_high - page_low == source.stack_pages * 4096ULL;
}
struct RootSourceOps {
    VcpuContext& vcpu;
    knhv_native::HostWindow& window;
    bool Identity() const { return RootWindow(vcpu) == &window; }
    bool ReadEntry(u32, u32, u64 frame, u32 index, u64& value) const {
        const auto& source = vcpu.NativeLaunchSource;
        if (index >= 512 || source.table_count > kNativeLaunchSourceTableCapacity) return false;
        const NativeLaunchSourcePage* pinned = nullptr;
        for (u32 slot = 0; slot < source.table_count; ++slot) if (source.tables[slot].frame == frame) {
            if (pinned != nullptr) return false;
            pinned = &source.tables[slot];
        }
        // pin records are resident; their Windows-only MDL objects and aliases remain opaque
        if (pinned == nullptr || !pinned->locked || pinned->mdl == nullptr || pinned->alias == 0) return false;
        const NativePhysicalSpan span{frame + index * sizeof(u64), sizeof(value), 6};
        const auto result = knhv_native::ReadNativePhysical(window, &span, 1, &value, sizeof(value), source.paging.cr0);
        return result.status == NativeMemoryStatus::Success && result.transferred == sizeof(value);
    }
};
bool RootStackSpans(RootSourceOps& ops, u64 address, u32 bytes, NativePhysicalSpan (&spans)[2], u32& count) {
    const auto& source = ops.vcpu.NativeLaunchSource;
    const u64 page_low = source.stack_low & ~0xFFFULL;
    count = 0;
    while (bytes != 0 && count < 2) {
        NativeSourceWalk walk{};
        const u64 page = address & ~0xFFFULL;
        if (WalkNativeSourcePaging(ops, source.paging, page, walk) != NativeSourcePagingStatus::Success) return false;
        const auto& mapping = walk.translation;
        const u32 index = static_cast<u32>((page - page_low) >> 12U);
        if (index >= source.stack_pages || !mapping.supervisor || !mapping.writable ||
            ((source.paging.pat >> (mapping.cache_index * 8U)) & 0xFFU) != 6 ||
            source.stack_pfns[index] == 0 || source.stack_pfns[index] >= (1ULL << (source.paging.physical_bits - 12U)) ||
            mapping.physical != (source.stack_pfns[index] << 12U)) return false;
        const u32 offset = static_cast<u32>(address & 0xFFFU);
        const u32 span_bytes = bytes < PAGE_SIZE - offset ? bytes : PAGE_SIZE - offset;
        spans[count++] = {mapping.physical + offset, span_bytes, 6};
        address += span_bytes; bytes -= span_bytes;
    }
    return bytes == 0 && ops.Identity();
}
} // namespace
#endif

bool ReadFrozenNativeLaunchStack(VcpuContext& vcpu, u64 address, void* buffer, u32 bytes) {
#if KNHV_NATIVE_HOST_MEMORY
    if (buffer == nullptr || bytes == 0 || bytes > knhv::kNativeLaunchMinimumStack ||
        !RootStackBounds(vcpu.NativeLaunchSource, address, bytes)) return false;
    auto* window = RootWindow(vcpu);
    if (window == nullptr) return false;
    RootSourceOps ops{vcpu, *window};
    knhv::NativePhysicalSpan spans[2]{};
    u32 count = 0;
    if (!RootStackSpans(ops, address, bytes, spans, count)) return false;
    const auto result = knhv_native::ReadNativePhysical(*window, spans, count, buffer, bytes, vcpu.NativeLaunchSource.paging.cr0);
    return result.status == knhv::NativeMemoryStatus::Success && result.transferred == bytes && ops.Identity();
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(address);
    UNREFERENCED_PARAMETER(buffer); UNREFERENCED_PARAMETER(bytes);
    return false;
#endif
}
bool ValidateFrozenNativeLaunchReturnMappings(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* window = RootWindow(vcpu);
    const auto& source = vcpu.NativeLaunchSource;
    if (window == nullptr || !RootStackBounds(source, source.stack_low, 1) ||
        source.range_count < 3 || source.range_count > knhv::kNativeLaunchSourceRangeCapacity ||
        source.range_epoch != vcpu.NativeLaunch.binding.epoch) return false;
    knhv::NativeLaunchSourceRangeInput inputs[knhv::kNativeLaunchSourceRangeCapacity]{};
    const u32 count = NativeLaunchRecoverySourceRanges(vcpu, inputs, knhv::kNativeLaunchSourceRangeCapacity);
    if (count != source.range_count) return false;
    RootSourceOps ops{vcpu, *window};
    for (u32 index = 0; index < count; ++index)
        if (!knhv::native_launch_source_detail::SameRange(inputs[index], source.ranges[index].input) ||
            !knhv::native_launch_source_detail::CheckRange(ops, source.paging, source.ranges[index])) return false;
    return ops.Identity();
#else
    UNREFERENCED_PARAMETER(vcpu);
    return false;
#endif
}
