#include "vmm_internal.h"
#include "native_host_memory_internal.h"
#include "knhv_native_launch_source.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using namespace knhv;
using Source = NativeLaunchSourceState;
using Failure = NativeLaunchSourceFailure;

LONG ReadLong(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}

bool Fail(Source& source, Failure failure) {
    if (source.failure == Failure::None) source.failure = failure;
    return false;
}
bool HasResources(const Source& source) {
    if (source.stack_mdl != nullptr || source.stack_locked || source.stack_alias != nullptr ||
        source.table_count != 0 || source.range_count != 0) return true;
    for (const auto& page : source.tables)
        if (page.frame != 0 || page.address != 0 || page.verified) return true;
    for (const auto& range : source.ranges)
        if (range.mdl != nullptr || range.locked) return true;
    return false;
}
void DropResources(Source& source) {
    for (auto& range : source.ranges) {
        if (range.mdl != nullptr) {
            auto* mdl = static_cast<PMDL>(range.mdl);
            if (range.locked) MmUnlockPages(mdl);
            IoFreeMdl(mdl);
        }
        range = {};
    }
    for (auto& page : source.tables) page = {};
    if (source.stack_mdl != nullptr) {
        auto* mdl = static_cast<PMDL>(source.stack_mdl);
        if (source.stack_locked) MmUnlockPages(mdl);
        IoFreeMdl(mdl);
    }
    const auto failure = source.failure;
    RtlZeroMemory(&source, sizeof(source));
    source.failure = failure;
}
bool Probe(PMDL mdl) {
    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool Identity(const VcpuContext& vcpu, bool frozen) {
    const auto& source = vcpu.NativeLaunchSource;
    const auto* memory = knhv_native::g_native_host_memory;
    u64 current = 0;
    if (g_VcpuData == nullptr || source.cpu >= g_ProcessorCount ||
        &g_VcpuData[source.cpu] != &vcpu || CurrentProcessorIndex() != source.cpu ||
        source.owner != reinterpret_cast<u64>(&vcpu) || source.vmcs != vcpu.VmcsPhys ||
        ReadLong(g_HvLifecycle) != kHvLifecycleStarting ||
        ReadLong(vcpu.State) != VcpuVmxOn ||
        ReadLong(vcpu.VmcsCurrent) != VmcsCurrentStateActive ||
        !vcpu.NativeLaunchPrepared.ready || memory == nullptr || memory->ready != 1 ||
        source.cpu >= memory->cpu_count || memory->self_slot != source.paging.self_slot ||
        memory->physical_bits != source.paging.physical_bits ||
        __readcr3() != source.source_cr3 || __readcr0() != source.paging.cr0 ||
        __readcr4() != source.paging.cr4 || __readmsr(MSR_IA32_EFER) != source.paging.efer ||
        __readmsr(MSR_IA32_PAT) != source.paging.pat ||
        source.thread != reinterpret_cast<u64>(KeGetCurrentThread()) ||
        source.process != reinterpret_cast<u64>(PsGetCurrentProcess()) ||
        !VmxOk(HvVmPtrSt(&current)) || current != source.vmcs)
        return false;
    if (!frozen) return KeGetCurrentIrql() <= DISPATCH_LEVEL && !NativeLaunchFreezeHeld();
    const auto& record = vcpu.NativeLaunch;
    return KeGetCurrentIrql() == IPI_LEVEL && record.phase == NativeLaunchPhase::Bound &&
        IsNativeLaunchBindingValid(record.binding) && record.binding.owner == source.owner &&
        record.binding.vmcs == source.vmcs && record.binding.cpu == source.cpu &&
        source.prepared_attempt != ~u64{0} && record.binding.attempt == source.prepared_attempt + 1 &&
        (source.frozen_epoch == 0 || source.frozen_epoch == record.binding.epoch) &&
        MatchesFrozenNativeLaunch(source.cpu, record.binding.epoch);
}
PMDL Allocate(Source& source, u64 address, u32 bytes) {
    auto* mdl = IoAllocateMdl(reinterpret_cast<void*>(address), bytes, FALSE, FALSE, nullptr);
    if (mdl == nullptr) Fail(source, Failure::Allocate);
    return mdl;
}
bool Lock(Source& source, PMDL mdl, bool& locked) {
    const bool probed = Probe(mdl);
    locked = (mdl->MdlFlags & MDL_PAGES_LOCKED) != 0;
    if (!probed || !locked) return Fail(source, Failure::Probe);
    return true;
}
void* Map(Source& source, PMDL mdl) {
    void* alias = MmGetSystemAddressForMdlSafe(mdl,
        NormalPagePriority | MdlMappingNoWrite | MdlMappingNoExecute);
    if (alias == nullptr || (reinterpret_cast<u64>(alias) & 0xFFFU) != 0) {
        Fail(source, Failure::Map);
        return nullptr;
    }
    return alias;
}
bool PinStack(VcpuContext& vcpu) {
    auto& source = vcpu.NativeLaunchSource;
    ULONG_PTR low = 0, high = 0;
    IoGetStackLimits(&low, &high);
    const u64 current = reinterpret_cast<u64>(_AddressOfReturnAddress());
    if (low == 0 || high <= low || high > ~u64{0} - 0xFFFU ||
        high - low > kNativeLaunchSourceStackBytes || high - low < kNativeLaunchStackBudget ||
        current < low || current > high - sizeof(u64) ||
        !IsNativeCallUpperAddress(low, 48) || !IsNativeCallUpperAddress(high - 1, 48))
        return Fail(source, Failure::StackBounds);
    const u64 page_low = low & ~0xFFFULL, page_high = (high + 0xFFFULL) & ~0xFFFULL;
    if (page_high - page_low > kNativeLaunchSourceStackBytes) return Fail(source, Failure::StackBounds);
    source.stack_low = low; source.stack_high = high;
    source.stack_pages = static_cast<u32>((page_high - page_low) / PAGE_SIZE);
    auto* mdl = Allocate(source, page_low, static_cast<u32>(page_high - page_low));
    source.stack_mdl = mdl;
    if (mdl == nullptr || !Lock(source, mdl, source.stack_locked)) return false;
    if (MmGetMdlByteCount(mdl) != page_high - page_low) return Fail(source, Failure::PhysicalMismatch);
    const auto* pfns = MmGetMdlPfnArray(mdl);
    for (u32 i = 0; i < source.stack_pages; ++i) source.stack_pfns[i] = pfns[i];
    source.stack_alias = Map(source, mdl);
    return source.stack_alias != nullptr && Identity(vcpu, false);
}
const NativeLaunchSourcePage* RecordTable(VcpuContext& vcpu, u32 level, u32 path, u64 frame) {
    auto& source = vcpu.NativeLaunchSource;
    if (source.table_count == kNativeLaunchSourceTableCapacity) {
        Fail(source, Failure::TableCapacity); return nullptr;
    }
    u64 original = 0;
    if (!NativeRecursiveTableVa(source.paging.self_slot, level, path, original) ||
        !native_host_paging_detail::ValidFrame(frame, source.paging.physical_bits)) {
        Fail(source, Failure::Input); return nullptr;
    }
    // the active DPC and locked leaf ranges retain this lineage until the broadcast joins
    // recursive paging structures must never be passed to the MDL locking APIs
    if (!Identity(vcpu, false) || !MmIsAddressValid(reinterpret_cast<void*>(original)) ||
        static_cast<u64>(MmGetPhysicalAddress(reinterpret_cast<void*>(original)).QuadPart) != frame ||
        !Identity(vcpu, false)) {
        Fail(source, Failure::PhysicalMismatch); return nullptr;
    }
    auto& page = source.tables[source.table_count];
    page = {frame, original, level, path, true};
    ++source.table_count;
    return &page;
}
struct SourceOps {
    VcpuContext& vcpu;
    bool frozen;
    bool Identity() const { return ::Identity(vcpu, frozen); }
    bool ReadEntry(u32 level, u32 path, u64 frame, u32 index, u64& value) {
        auto& source = vcpu.NativeLaunchSource;
        const NativeLaunchSourcePage* page = nullptr;
        if (index >= 512 || !Identity() ||
            !native_launch_source_detail::FindTable(source, level, path, frame, page)) return false;
        if (page == nullptr && !frozen) page = RecordTable(vcpu, level, path, frame);
        if (page == nullptr || !Identity()) return false;
        const auto* address = reinterpret_cast<const volatile LONG64*>(page->address);
        if ((!frozen && !MmIsAddressValid(const_cast<LONG64*>(address))) ||
            static_cast<u64>(MmGetPhysicalAddress(const_cast<LONG64*>(address)).QuadPart) != frame ||
            !Identity()) return false;
        const u64 read = static_cast<u64>(ReadNoFence64(address + index));
        if (static_cast<u64>(MmGetPhysicalAddress(const_cast<LONG64*>(address)).QuadPart) != frame ||
            !Identity()) return false;
        value = read;
        return true;
    }
};
bool PinRanges(VcpuContext& vcpu) {
    auto& source = vcpu.NativeLaunchSource;
    NativeLaunchSourceRangeInput inputs[kNativeLaunchSourceRangeCapacity]{};
    const u32 count = NativeLaunchRecoverySourceRanges(vcpu, inputs, kNativeLaunchSourceRangeCapacity);
    if (count > kNativeLaunchSourceRangeCapacity) return Fail(source, Failure::Input);
    source.range_count = count;
    for (u32 index = 0; index < count; ++index) {
        if (!native_launch_source_detail::RangeInputValid(inputs[index])) return Fail(source, Failure::Input);
        auto& range = source.ranges[index];
        range.input = inputs[index]; range.pages = native_launch_source_detail::RangePages(range.input);
        if (range.pages == 0 || range.pages > kNativeLaunchSourceRangePages) return Fail(source, Failure::Input);
        auto* mdl = Allocate(source, range.input.base & ~0xFFFULL, range.pages * PAGE_SIZE);
        range.mdl = mdl;
        if (mdl == nullptr || !Lock(source, mdl, range.locked)) return false;
        if (MmGetMdlByteCount(mdl) != range.pages * PAGE_SIZE) return Fail(source, Failure::PhysicalMismatch);
        const auto* pfns = MmGetMdlPfnArray(mdl);
        for (u32 page = 0; page < range.pages; ++page) range.pfns[page] = pfns[page];
        if (!Identity(vcpu, false)) return Fail(source, Failure::Identity);
    }
    return true;
}
bool CheckRanges(VcpuContext& vcpu, bool frozen) {
    auto& source = vcpu.NativeLaunchSource;
    NativeLaunchSourceRangeInput inputs[kNativeLaunchSourceRangeCapacity]{};
    const u32 count = NativeLaunchRecoverySourceRanges(vcpu, inputs, kNativeLaunchSourceRangeCapacity);
    if (count != source.range_count || count > kNativeLaunchSourceRangeCapacity) return Fail(source, Failure::Input);
    SourceOps ops{vcpu, frozen};
    for (u32 index = 0; index < count; ++index)
        if (!native_launch_source_detail::SameRange(inputs[index], source.ranges[index].input) ||
            !native_launch_source_detail::CheckRange(ops, source.paging, source.ranges[index]))
            return Fail(source, Failure::Walk);
    return count == 0 || Identity(vcpu, frozen);
}
bool CheckStack(VcpuContext& vcpu, bool frozen) {
    auto& source = vcpu.NativeLaunchSource;
    if (source.stack_mdl == nullptr || !source.stack_locked || source.stack_alias == nullptr ||
        source.stack_pages == 0 || source.stack_pages > kNativeLaunchSourceStackPages ||
        source.stack_high <= source.stack_low || source.stack_high > ~u64{0} - 0xFFFU ||
        (static_cast<PMDL>(source.stack_mdl)->MdlFlags & MDL_PAGES_LOCKED) == 0)
        return Fail(source, Failure::Input);
    const u64 page_low = source.stack_low & ~0xFFFULL;
    const u64 page_high = (source.stack_high + 0xFFFULL) & ~0xFFFULL;
    if (page_high - page_low != source.stack_pages * 4096ULL) return Fail(source, Failure::Input);
    SourceOps ops{vcpu, frozen};
    for (u32 i = 0; i < source.stack_pages; ++i) {
        const auto status = WalkNativeSourcePaging(ops, source.paging, page_low + i * 4096ULL, source.scratch);
        if (status != NativeSourcePagingStatus::Success) return Fail(source, Failure::Walk);
        const auto& translated = source.scratch.translation;
        if (!translated.supervisor || !translated.writable) return Fail(source, Failure::Permission);
        if (((source.paging.pat >> (translated.cache_index * 8U)) & 0xFFU) != 6) return Fail(source, Failure::Cache);
        if (translated.physical != (source.stack_pfns[i] << 12U)) return Fail(source, Failure::PhysicalMismatch);
    }
    return Identity(vcpu, frozen);
}
}  // namespace
#endif

bool CanReleaseNativeLaunchSource(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const auto& source = vcpu.NativeLaunchSource;
    if (source.preparing) return false;
    if (!HasResources(source)) return true;
    const auto phase = vcpu.NativeLaunch.phase;
    return KeGetCurrentIrql() <= DISPATCH_LEVEL && !NativeLaunchFreezeHeld() &&
        source.owner == reinterpret_cast<u64>(&vcpu) && source.vmcs == vcpu.VmcsPhys &&
        source.table_count <= kNativeLaunchSourceTableCapacity && source.range_count <= kNativeLaunchSourceRangeCapacity &&
        (phase == NativeLaunchPhase::Idle || phase == NativeLaunchPhase::Joined || phase == NativeLaunchPhase::Cancelled);
#else
    UNREFERENCED_PARAMETER(vcpu);
    return true;
#endif
}
bool ReleaseNativeLaunchSource(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    if (!CanReleaseNativeLaunchSource(vcpu)) return false;
    if (!HasResources(vcpu.NativeLaunchSource)) {
        RtlZeroMemory(&vcpu.NativeLaunchSource, sizeof(vcpu.NativeLaunchSource));
        return true;
    }
    DropResources(vcpu.NativeLaunchSource);
    RtlZeroMemory(&vcpu.NativeLaunchSource, sizeof(vcpu.NativeLaunchSource));
#else
    UNREFERENCED_PARAMETER(vcpu);
#endif
    return true;
}
bool PrepareNativeLaunchSource(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const u32 cpu = CurrentProcessorIndex();
    if (KeGetCurrentIrql() != DISPATCH_LEVEL || g_VcpuData == nullptr || cpu >= g_ProcessorCount ||
        &g_VcpuData[cpu] != &vcpu || ReadLong(g_HvLifecycle) != kHvLifecycleStarting ||
        ReadLong(vcpu.State) != VcpuVmxOn || !vcpu.NativeLaunchPrepared.ready ||
        !CanReleaseNativeLaunchSource(vcpu) ||
        !ReleaseNativeLaunchSource(vcpu)) return false;
    auto& source = vcpu.NativeLaunchSource;
    const auto* memory = knhv_native::g_native_host_memory;
    if (memory == nullptr || memory->ready != 1 || g_VcpuData == nullptr || cpu >= g_ProcessorCount ||
        &g_VcpuData[cpu] != &vcpu || g_LinearAddressBits != 48) return Fail(source, Failure::Input);
    source.preparing = true; source.owner = reinterpret_cast<u64>(&vcpu);
    source.vmcs = vcpu.VmcsPhys; source.cpu = cpu;
    source.thread = reinterpret_cast<u64>(KeGetCurrentThread());
    source.process = reinterpret_cast<u64>(PsGetCurrentProcess());
    source.source_cr3 = __readcr3(); source.prepared_attempt = vcpu.NativeLaunch.binding.attempt;
    source.paging = {source.source_cr3 & kNativePagingAddressMask, __readcr0(), __readcr4(),
        __readmsr(MSR_IA32_EFER), __readmsr(MSR_IA32_PAT), memory->physical_bits,
        memory->self_slot, memory->supports_1gb};
    if (!Identity(vcpu, false) || !PinStack(vcpu) || !PinRanges(vcpu) ||
        !CheckStack(vcpu, false) || !CheckRanges(vcpu, false)) {
        Fail(source, Failure::Identity); DropResources(source); return false;
    }
    source.preparing = false; source.ready = true;
    return true;
#else
    UNREFERENCED_PARAMETER(vcpu);
    return true;
#endif
}
bool ValidateFrozenNativeLaunchSource(VcpuContext& vcpu, knhv::NativeLaunchStackGuard& guard) {
#if KNHV_NATIVE_HOST_MEMORY
    auto& source = vcpu.NativeLaunchSource;
    if (!source.ready || source.preparing || !Identity(vcpu, true)) return false;
    ULONG_PTR low = 0, high = 0;
    IoGetStackLimits(&low, &high);
    const u64 current = reinterpret_cast<u64>(_AddressOfReturnAddress());
    if (low != source.stack_low || high != source.stack_high || current < low || current > high - 8 ||
        !CheckStack(vcpu, true) || !CheckRanges(vcpu, true)) return false;
    const u64 epoch = vcpu.NativeLaunch.binding.epoch;
    const knhv::NativeLaunchStackGuard checked{epoch, source.stack_low, source.stack_high, knhv::kNativeLaunchStackBudget};
    if (!Identity(vcpu, true)) return false;
    source.frozen_epoch = epoch;
    source.range_epoch = source.range_count != 0 ? epoch : 0;
    guard = checked;
    return true;
#else
    UNREFERENCED_PARAMETER(vcpu);
    UNREFERENCED_PARAMETER(guard);
    return true;
#endif
}
