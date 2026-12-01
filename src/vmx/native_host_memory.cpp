#include "native_host_memory_internal.h"
#include "native_l2_probe_internal.h"
#include "nested_vmx_internal.h"
#include <ntimage.h>

extern "C" PDRIVER_OBJECT g_HvDriverObject;

namespace knhv_native {

HostMemory* g_native_host_memory = nullptr;

bool HostMemoryFailure(const HostMemory& memory, const char* stage,
                       u64 value0, u64 value1, u32 index) {
    KNHV_PASSIVE_PRINT("[KNHV] host memory failure: stage=%s cpu=%u resource=%s index=%u\n",
        stage, memory.resource_cpu, memory.resource_name, index);
    KNHV_PASSIVE_PRINT("[KNHV] host memory detail: value0=0x%llX value1=0x%llX "
                       "tables=%u/%u proofs=%u/%u protected=%u\n",
        value0, value1, memory.used_tables, memory.table_capacity,
        memory.proof_count, kHostProofCapacity, memory.protected_count);
    return false;
}

namespace {

u32 FrameHash(u64 frame) {
    return static_cast<u32>((frame >> 12) * 0x9E3779B97F4A7C15ULL) & (kHostTableHashSize - 1);
}

bool RegisterFrames(HostMemory& memory) {
    for (u32 index = 0; index < memory.table_capacity; ++index) {
        const u64 frame = static_cast<u64>(MmGetPhysicalAddress(memory.arena + index * PAGE_SIZE).QuadPart);
        if (!knhv::native_host_paging_detail::ValidFrame(frame, memory.physical_bits) ||
            frame == memory.source_root) return HostMemoryFailure(memory, "arena-frame", frame, memory.source_root, index);
        memory.frames[index] = frame;
        u32 slot = FrameHash(frame);
        for (u32 attempt = 0; attempt < kHostTableHashSize; ++attempt) {
            const u32 previous = memory.frame_hash[slot];
            if (previous == 0) { memory.frame_hash[slot] = index + 1; break; }
            if (memory.frames[previous - 1] == frame) return HostMemoryFailure(memory, "arena-duplicate", frame, previous - 1, index);
            slot = (slot + 1) & (kHostTableHashSize - 1);
            if (attempt + 1 == kHostTableHashSize) return HostMemoryFailure(memory, "arena-hash-full", frame, slot, index);
        }
    }
    return true;
}

bool RecordResource(HostMemory& memory, const char* name, const void* resource, u64 length, u32 flags = 1) {
    memory.resource_name = name;
    if (resource == nullptr || length == 0) return HostMemoryFailure(memory, "resource-empty", reinterpret_cast<u64>(resource), length);
    u64 linear = reinterpret_cast<u64>(resource);
    if (linear > ~u64{0} - length || (linear >> 48) != 0xFFFFU) return HostMemoryFailure(memory, "resource-range", linear, length);
    while (length != 0) {
        if (memory.proof_count == kHostProofCapacity || memory.protected_count == kHostProofCapacity)
            return HostMemoryFailure(memory, "resource-capacity", linear, length);
        const u32 chunk = static_cast<u32>(min(length, PAGE_SIZE - (linear & (PAGE_SIZE - 1))));
        const u64 physical = static_cast<u64>(MmGetPhysicalAddress(reinterpret_cast<void*>(linear)).QuadPart);
        if (physical == 0 || physical >= (1ULL << memory.physical_bits) ||
            chunk > (1ULL << memory.physical_bits) - physical)
            return HostMemoryFailure(memory, "resource-physical", linear, physical);
        memory.proofs[memory.proof_count++] = {linear, physical, chunk, flags};
        memory.protected_bytes[memory.protected_count++] = {physical, physical + chunk};
        linear += chunk;
        length -= chunk;
    }
    return true;
}

bool RecordDriverImage(HostMemory& memory) {
    memory.resource_name = "driver-image";
    if (g_HvDriverObject == nullptr || g_HvDriverObject->DriverStart == nullptr)
        return HostMemoryFailure(memory, "image-object", reinterpret_cast<u64>(g_HvDriverObject));
    const auto* base = static_cast<const u8*>(g_HvDriverObject->DriverStart);
    const u64 size = g_HvDriverObject->DriverSize;
    if (size < sizeof(IMAGE_NT_HEADERS64) + sizeof(IMAGE_DOS_HEADER)) return HostMemoryFailure(memory, "image-size", size);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        static_cast<u64>(dos->e_lfanew) > size - sizeof(IMAGE_NT_HEADERS64))
        return HostMemoryFailure(memory, "image-dos", dos->e_magic, static_cast<u32>(dos->e_lfanew));
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 96)
        return HostMemoryFailure(memory, "image-nt", nt->Signature, nt->FileHeader.NumberOfSections);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    const u64 section_offset = reinterpret_cast<const u8*>(sections) - base;
    if (section_offset > size || sizeof(IMAGE_SECTION_HEADER) * nt->FileHeader.NumberOfSections > size - section_offset)
        return HostMemoryFailure(memory, "image-sections", section_offset, size);
    if (!RecordResource(memory, "driver-header", base, min(size, static_cast<u64>(PAGE_SIZE)), 0)) return false;
    for (u32 index = 0; index < nt->FileHeader.NumberOfSections; ++index) {
        const auto& section = sections[index];
        if ((section.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0 ||
            RtlCompareMemory(section.Name, "PAGE", 4) == 4 || section.Misc.VirtualSize == 0) continue;
        if (section.VirtualAddress >= size || section.Misc.VirtualSize > size - section.VirtualAddress)
            return HostMemoryFailure(memory, "image-section-range", section.VirtualAddress, section.Misc.VirtualSize, index);
        const u32 flags = ((section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0 ? 1U : 0U) |
            ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 ? 2U : 0U);
        if (!RecordResource(memory, "driver-section", base + section.VirtualAddress, section.Misc.VirtualSize, flags)) {
            KNHV_PASSIVE_PRINT("[KNHV] host image section: index=%u name=%.8s flags=0x%X\n",
                index, section.Name, flags);
            return false;
        }
    }
    return true;
}

bool RecordVcpuResources(HostMemory& memory, VcpuContext& vcpu) {
    if (!RecordResource(memory, "vmxon", vcpu.VmxOnVirt, PAGE_SIZE) ||
        !RecordResource(memory, "vmcs01", vcpu.VmcsVirt, PAGE_SIZE) ||
        !RecordResource(memory, "msr-bitmap", vcpu.MsrBitmapVirt, PAGE_SIZE) ||
        !RecordResource(memory, "host-stack", vcpu.HostStack, kVmxHostStackSize) ||
        !RecordResource(memory, "host-idt", vcpu.VmxHostIdt, knhv::kNativeHostIdtBytes) ||
        !RecordResource(memory, "trace-ring", vcpu.TraceRing, sizeof(HvTraceRecord) * vcpu.TraceCapacity) ||
        !RecordResource(memory, "nested-state", vcpu.NestedState, sizeof(knhv::NestedVcpu)) ||
        !RecordResource(memory, "native-entry", vcpu.NativeEntry, sizeof(EntryState)) ||
        !RecordResource(memory, "saved-l1", vcpu.NativeEntry->saved_l1, sizeof(GuestContext))) return false;
    if (vcpu.NativeEntry->merged_msr_bitmap != nullptr &&
        !RecordResource(memory, "merged-msr-bitmap", vcpu.NativeEntry->merged_msr_bitmap, PAGE_SIZE)) return false;
    if (vcpu.NativeEntry->entry_msr_shadow_buffer != nullptr &&
        !RecordResource(memory, "entry-msr-shadow", vcpu.NativeEntry->entry_msr_shadow_buffer, knhv::kNativeEntryMsrShadowBytes)) return false;
    if (vcpu.NativeVmcs02Virt != nullptr && !RecordResource(memory, "vmcs02", vcpu.NativeVmcs02Virt, PAGE_SIZE)) return false;
    if (vcpu.NativeRecoveryVmcsVirt != nullptr &&
        !RecordResource(memory, "recovery-vmcs", vcpu.NativeRecoveryVmcsVirt, PAGE_SIZE)) return false;
    return vcpu.NativeL2 == nullptr || RecordResource(memory, "l2-probe", vcpu.NativeL2, sizeof(knhv::NativeL2Probe));
}

void SiftRanges(knhv::NativePhysicalRange* ranges, u32 root, u32 count) {
    while (root < count / 2) {
        u32 child = root * 2 + 1;
        if (child + 1 < count && ranges[child].begin < ranges[child + 1].begin) ++child;
        if (ranges[root].begin >= ranges[child].begin) break;
        const auto temporary = ranges[root]; ranges[root] = ranges[child]; ranges[child] = temporary;
        root = child;
    }
}

void SortAndMergeProtected(HostMemory& memory) {
    auto* ranges = memory.protected_bytes;
    const u32 count = memory.protected_count;
    for (u32 index = count / 2; index != 0; --index) SiftRanges(ranges, index - 1, count);
    for (u32 end = count; end > 1; --end) {
        const auto temporary = ranges[0]; ranges[0] = ranges[end - 1]; ranges[end - 1] = temporary;
        SiftRanges(ranges, 0, end - 1);
    }
    u32 merged = 0;
    for (u32 index = 0; index < count; ++index) {
        if (merged != 0 && ranges[index].begin <= ranges[merged - 1].end) {
            ranges[merged - 1].end = max(ranges[merged - 1].end, ranges[index].end);
        } else ranges[merged++] = ranges[index];
    }
    memory.protected_count = merged;
}

bool CaptureRam(HostMemory& memory) {
    auto* ranges = MmGetPhysicalMemoryRangesEx2(nullptr, 0);
    if (ranges == nullptr) return HostMemoryFailure(memory, "ram-query");
    bool valid = false;
    for (u32 index = 0; index <= kHostRamCapacity; ++index) {
        const u64 begin = static_cast<u64>(ranges[index].BaseAddress.QuadPart);
        const u64 length = static_cast<u64>(ranges[index].NumberOfBytes.QuadPart);
        if (begin == 0 && length == 0) { valid = index != 0; break; }
        if (index == kHostRamCapacity || length == 0 || begin >= (1ULL << memory.physical_bits) ||
            length > (1ULL << memory.physical_bits) - begin ||
            (index != 0 && begin < memory.ram[index - 1].end)) {
            HostMemoryFailure(memory, "ram-range", begin, length, index);
            break;
        }
        memory.ram[memory.ram_count++] = {begin, begin + length};
    }
    ExFreePool(ranges);
    return valid || HostMemoryFailure(memory, "ram-map", memory.ram_count);
}

bool PrepareBacking(HostMemory& memory) {
    memory.resource_name = "backing";
    memory.arena = static_cast<u8*>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
        static_cast<SIZE_T>(memory.table_capacity) * PAGE_SIZE, TAG_HV00));
    memory.proofs = static_cast<MappingProof*>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
        sizeof(MappingProof) * kHostProofCapacity, TAG_HV00));
    memory.protected_bytes = static_cast<knhv::NativePhysicalRange*>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
        sizeof(knhv::NativePhysicalRange) * kHostProofCapacity, TAG_HV00));
    if (memory.arena == nullptr || memory.proofs == nullptr || memory.protected_bytes == nullptr)
        return HostMemoryFailure(memory, "backing-allocation", memory.arena == nullptr,
            (memory.proofs == nullptr ? 1ULL : 0ULL) | (memory.protected_bytes == nullptr ? 2ULL : 0ULL));
    if ((reinterpret_cast<u64>(memory.arena) & (PAGE_SIZE - 1)) != 0)
        return HostMemoryFailure(memory, "arena-alignment", reinterpret_cast<u64>(memory.arena));
    if (!RegisterFrames(memory) || !CaptureRam(memory)) return false;
    for (u32 cpu = 0; cpu < memory.cpu_count; ++cpu) {
        memory.resource_cpu = cpu;
        memory.resource_name = "host-window";
        auto* window = static_cast<HostWindow*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(HostWindow), TAG_HV00));
        memory.windows[cpu] = window;
        if (window == nullptr || (reinterpret_cast<u64>(window) & (PAGE_SIZE - 1)) != 0)
            return HostMemoryFailure(memory, "window-allocation", reinterpret_cast<u64>(window));
        window->cpu = cpu;
        window->vcpu = &g_VcpuData[cpu];
        for (u32 page = 0; page < 2; ++page) {
            window->test_frames[page] = static_cast<u64>(MmGetPhysicalAddress(window->test_pages + page * PAGE_SIZE).QuadPart);
        }
        if (!RecordResource(memory, "host-window", window, sizeof(HostWindow), 5) || !RecordVcpuResources(memory, g_VcpuData[cpu])) return false;
    }
    memory.resource_cpu = kHostCpuCapacity;
    return RecordResource(memory, "host-memory", &memory, sizeof(memory)) &&
        RecordResource(memory, "table-arena", memory.arena, static_cast<u64>(memory.table_capacity) * PAGE_SIZE, 5) &&
        RecordResource(memory, "mapping-proofs", memory.proofs, sizeof(MappingProof) * kHostProofCapacity) &&
        RecordResource(memory, "protected-ranges", memory.protected_bytes, sizeof(knhv::NativePhysicalRange) * kHostProofCapacity) &&
        RecordResource(memory, "vcpu-array", g_VcpuData, sizeof(VcpuContext) * memory.cpu_count) &&
        RecordResource(memory, "cpu-workers", g_HvTargetCpuWork, sizeof(TargetCpuWork) * memory.cpu_count) &&
        RecordResource(memory, "launch-workers", g_HvTargetLaunchDpcWork, sizeof(TargetLaunchDpcWork) * memory.cpu_count) &&
        RecordResource(memory, "crash-blob", g_HvCrashBlob, g_HvCrashBlobSize) && RecordDriverImage(memory);
}

}  // namespace

u64* FindOwnedTable(HostMemory& memory, u64 frame) {
    u32 slot = FrameHash(frame);
    for (u32 attempt = 0; attempt < kHostTableHashSize; ++attempt) {
        const u32 stored = memory.frame_hash[slot];
        if (stored == 0) return nullptr;
        const u32 index = stored - 1;
        if (memory.frames[index] == frame) return index < memory.used_tables ?
            reinterpret_cast<u64*>(memory.arena + index * PAGE_SIZE) : nullptr;
        slot = (slot + 1) & (kHostTableHashSize - 1);
    }
    return nullptr;
}

bool AllocateOwnedTable(HostMemory& memory, u64& frame, u64*& entries) {
    if (memory.used_tables >= memory.table_capacity) return false;
    const u32 index = memory.used_tables++;
    frame = memory.frames[index];
    entries = reinterpret_cast<u64*>(memory.arena + index * PAGE_SIZE);
    return true;
}

}  // namespace knhv_native

bool PrepareNativeHostMemory() {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        using namespace knhv_native;
        if (g_native_host_memory != nullptr || KeGetCurrentIrql() != PASSIVE_LEVEL ||
            KeQueryActiveGroupCount() != 1 || g_ProcessorCount == 0 || g_ProcessorCount > kHostCpuCapacity ||
            g_LinearAddressBits != 48 || (__readcr4() & CR4_LA57) != 0 ||
            (__readcr0() & kHostCacheDisableMask) != 0) {
            KNHV_PASSIVE_PRINT("[KNHV] host memory preconditions failed: existing=%u irql=%u "
                               "groups=%u cpus=%u linear_bits=%u cr0=0x%llX cr4=0x%llX\n",
                g_native_host_memory != nullptr ? 1U : 0U, static_cast<u32>(KeGetCurrentIrql()),
                static_cast<u32>(KeQueryActiveGroupCount()), g_ProcessorCount, g_LinearAddressBits,
                __readcr0(), __readcr4());
            return false;
        }
        u32 capacity = knhv::kNativeHostInitialTableCapacity;
        for (;;) {
            void* storage = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(HostMemory), TAG_HV00);
            if (storage == nullptr) {
                KNHV_PASSIVE_PRINT("[KNHV] host memory allocation failed: bytes=%llu\n", static_cast<u64>(sizeof(HostMemory)));
                return false;
            }
            auto& memory = *new (storage) HostMemory{};
            g_native_host_memory = &memory;
            memory.table_capacity = capacity;
            memory.cpu_count = g_ProcessorCount;
            memory.source_root = g_HostCr3 & knhv::kNativePagingAddressMask;
            int registers[4]{};
            __cpuidex(registers, 0x80000008, 0);
            memory.physical_bits = static_cast<u32>(registers[0]) & 0xFFU;
            __cpuidex(registers, 0x80000001, 0);
            memory.supports_1gb = (static_cast<u32>(registers[3]) & (1U << 26)) != 0;
            if (memory.physical_bits < 32 || memory.physical_bits > 52)
                return HostMemoryFailure(memory, "physical-width", memory.physical_bits);
            if (!PrepareBacking(memory)) return false;
            SortAndMergeProtected(memory);
            if (!BootstrapOwnedHostPaging(memory)) {
                const u32 next = memory.abort_clone == 0 && memory.ready == 0 &&
                    static_cast<u64>(memory.arrived) == memory.expected_mask ?
                    knhv::NextNativeHostTableCapacity(capacity, memory.clone.status) : 0;
                if (next == 0) return false;
                KNHV_PASSIVE_PRINT("[KNHV] host table capacity retry: old=%u next=%u max=%u\n",
                    capacity, next, kHostMaxTableCapacity);
                // no VMX owner exists yet; rebuild proofs and zeroed tables after the freeze ends
                ReleaseNativeHostMemory();
                capacity = next;
                continue;
            }
            MemoryBarrier();
            InterlockedExchange(&memory.ready, 1);
            KNHV_PASSIVE_PRINT("[KNHV] owned host paging: root=0x%llX tables=%u/%u protected=%u "
                               "cpus=%u hot_remove=unsupported\n", memory.root, memory.used_tables,
                               memory.table_capacity, memory.protected_count, memory.cpu_count);
            return true;
        }
    } else {
        return true;
    }
}

u64 SelectNativeHostCr3(u64 original) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        const auto* memory = knhv_native::g_native_host_memory;
        return memory != nullptr && memory->ready == 1 ? memory->root : 0;
    } else {
        return original;
    }
}

bool VerifyNativeHostMemoryProbes() {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        const auto* memory = knhv_native::g_native_host_memory;
        if (memory == nullptr || memory->ready != 1) return false;
        bool passed = true;
        for (u32 cpu = 0; cpu < memory->cpu_count; ++cpu) {
            if (!ShouldLaunchOnThisProcessor(cpu)) continue;
            const auto& window = *memory->windows[cpu];
            const LONG status = InterlockedCompareExchange(const_cast<volatile LONG*>(&window.probe_status), 0, 0);
            KNHV_PASSIVE_PRINT("[KNHV] CPU %u owned host window: status=%ld failure=%u\n",
                cpu, status, window.probe_failure);
            passed = passed && status == 2 && window.probe_failure == 0;
        }
        return passed;
    } else {
        return true;
    }
}

bool CanReleaseNativeHostMemory() {
    if (InterlockedCompareExchange64(&g_HvRootNmiCaptureFailures, 0, 0) != 0) return false;
    if (g_VcpuData != nullptr) {
        for (u32 cpu = 0; cpu < g_ProcessorCount; ++cpu)
            if (!CanReleaseNativeRootNmi(g_VcpuData[cpu])) return false;
    }
    const auto* memory = knhv_native::g_native_host_memory;
    if (memory == nullptr) return true;
    for (u32 cpu = 0; cpu < memory->cpu_count; ++cpu) {
        if (g_VcpuData != nullptr && cpu < g_ProcessorCount) {
            const auto* control = NativeEntryControl(g_VcpuData[cpu]);
            if (InterlockedCompareExchange(&g_VcpuData[cpu].State, 0, 0) == VcpuParked ||
                (control != nullptr && control->phase == knhv::NativeVmEntryPhase::Aborted02)) return false;
        }
        const auto* window = memory->windows[cpu];
        if (window == nullptr) continue;
        if (InterlockedCompareExchange(const_cast<volatile LONG*>(&window->busy), 0, 0) != 0 ||
            InterlockedCompareExchange(const_cast<volatile LONG*>(&window->probe_status), 0, 0) == 1) return false;
        for (u32 slot = 0; slot < 2; ++slot) if (window->ptes[slot] != nullptr && *window->ptes[slot] != 0) return false;
    }
    return true;
}

void ReleaseNativeHostMemory() {
    using namespace knhv_native;
    auto* memory = g_native_host_memory;
    if (memory == nullptr) return;
    if (!CanReleaseNativeHostMemory()) HvFailVmcsClear();
    g_native_host_memory = nullptr;
    for (u32 cpu = 0; cpu < memory->cpu_count; ++cpu) {
        if (memory->windows[cpu] != nullptr) ExFreePoolWithTag(memory->windows[cpu], TAG_HV00);
    }
    if (memory->arena != nullptr) ExFreePoolWithTag(memory->arena, TAG_HV00);
    if (memory->proofs != nullptr) ExFreePoolWithTag(memory->proofs, TAG_HV00);
    if (memory->protected_bytes != nullptr) ExFreePoolWithTag(memory->protected_bytes, TAG_HV00);
    memory->~HostMemory();
    ExFreePoolWithTag(memory, TAG_HV00);
}

extern "C" void RestoreNativeSystemCr3ForFatal() {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        if (g_HostCr3 != 0 && (__readcr3() & knhv::kNativePagingAddressMask) !=
            (g_HostCr3 & knhv::kNativePagingAddressMask)) {
            const u64 cr4 = __readcr4();
            const u64 source = NormalizeCr3(g_HostCr3, cr4);
            // the second PGE transition drains all old PCIDs after the System root is installed
            __writecr4(cr4 ^ (1ULL << 7));
            __writecr3(source);
            __writecr4(cr4);
        }
    }
}
