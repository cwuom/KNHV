#include "native_host_memory_internal.h"

namespace knhv_native {
namespace {

struct PagingOps {
    HostMemory& memory;
    u32 source_paths[5] = {~0U, ~0U, ~0U, ~0U, ~0U};
    u64 source_aliases[5]{};

    bool WithinBudget() const {
        return InterlockedCompareExchange(&memory.abort_clone, 0, 0) == 0 &&
            __rdtsc() - memory.start_tsc < kHostCloneBudget;
    }
    bool AllocateTable(u64& frame, u64*& entries) { return AllocateOwnedTable(memory, frame, entries); }
    bool ReadSourceEntry(u32 level, u32 path, u32 index, u64& value) {
        if (level == 0 || level > 4 || index >= 512) return false;
        if (source_paths[level] != path) {
            u64 alias = 0;
            if (!knhv::NativeRecursiveTableVa(memory.self_slot, level, path, alias)) return false;
            // an in-flight Windows shootdown must not leave a stale recursive table alias
            __invlpg(reinterpret_cast<void*>(alias));
            source_aliases[level] = alias;
            source_paths[level] = path;
        }
        value = reinterpret_cast<volatile const u64*>(source_aliases[level])[index];
        return true;
    }
    bool ReadTargetEntry(u64 frame, u32 index, u64& value) {
        auto* table = FindOwnedTable(memory, frame);
        if (table == nullptr || index >= 512) return false;
        value = table[index];
        return true;
    }
};

bool CloneExpired(HostMemory& memory) { return __rdtsc() - memory.start_tsc >= kHostCloneBudget; }

ULONG_PTR CloneOnFrozenProcessors(ULONG_PTR context) {
    auto& memory = *reinterpret_cast<HostMemory*>(context);
    PROCESSOR_NUMBER processor{};
    KeGetCurrentProcessorNumberEx(&processor);
    const u32 cpu = processor.Number;
    const bool valid_cpu = processor.Group == 0 && cpu < memory.cpu_count;
    if (!valid_cpu) InterlockedExchange(&memory.abort_clone, 1);
    if (valid_cpu) {
        int identity[4]{};
        __cpuidex(identity, 1, 0);
        if ((static_cast<u32>(identity[3]) & (1U << 13)) == 0) InterlockedExchange(&memory.abort_clone, 1);
        memory.cpu_seals[cpu] = __readmsr(MSR_GS_BASE);
        __cpuidex(identity, 7, 0);
        memory.windows[cpu]->supports_cet =
            (static_cast<u32>(identity[2]) & (1U << 7)) != 0 ||
            (static_cast<u32>(identity[3]) & (1U << 20)) != 0;
        __cpuidex(identity, 0x80000001, 0);
        memory.windows[cpu]->supports_1gb = (static_cast<u32>(identity[3]) & (1U << 26)) != 0;
        const u64 bit = 1ULL << cpu;
        const u64 previous = static_cast<u64>(InterlockedOr64(&memory.arrived, static_cast<LONG64>(bit)));
        if ((previous & bit) != 0) InterlockedExchange(&memory.abort_clone, 1);
    }
    bool coordinator = false;
    if (valid_cpu && (__readcr3() & knhv::kNativePagingAddressMask) == memory.source_root) {
        if ((__readcr4() & CR4_LA57) != 0 || (__readcr0() & kHostCacheDisableMask) != 0 ||
            __readmsr(MSR_IA32_PAT) != memory.source_pat) InterlockedExchange(&memory.abort_clone, 1);
        coordinator = InterlockedCompareExchange(&memory.coordinator, static_cast<LONG>(cpu), -1) == -1;
    }
    if (coordinator) {
        while (static_cast<u64>(InterlockedCompareExchange64(&memory.arrived, 0, 0)) != memory.expected_mask &&
               InterlockedCompareExchange(&memory.abort_clone, 0, 0) == 0) {
            if (CloneExpired(memory)) InterlockedExchange(&memory.abort_clone, 1);
            YieldProcessor();
        }
        PagingOps ops{memory};
        const knhv::NativePagingInput input{memory.source_root, memory.physical_bits,
            memory.self_slot, true, memory.supports_1gb};
        if (ops.WithinBudget()) memory.clone = knhv::CloneNativeHostPaging(ops, input);
        MemoryBarrier();
        InterlockedExchange(&memory.release, 1);
    } else {
        while (InterlockedCompareExchange(&memory.release, 0, 0) == 0) {
            if (CloneExpired(memory)) {
                InterlockedExchange(&memory.abort_clone, 1);
                // after a coordinator has claimed the source, only it may release the freeze
                if (InterlockedCompareExchange(&memory.coordinator, -2, -1) == -1) {
                    InterlockedExchange(&memory.release, 1);
                }
            }
            YieldProcessor();
        }
    }
    return 0;
}

bool FindSourceSelfSlot(HostMemory& memory) {
    MM_COPY_ADDRESS address{};
    address.PhysicalAddress.QuadPart = static_cast<LONGLONG>(memory.source_root);
    SIZE_T copied = 0;
    const NTSTATUS status = MmCopyMemory(memory.arena, address, PAGE_SIZE,
        MM_COPY_MEMORY_PHYSICAL, &copied);
    bool found = false;
    if (NT_SUCCESS(status) && copied == PAGE_SIZE) {
        const auto* entries = reinterpret_cast<const u64*>(memory.arena);
        for (u32 index = 256; index < 512; ++index) {
            if ((entries[index] & 1U) != 0 &&
                (entries[index] & knhv::kNativePagingAddressMask) == memory.source_root) {
                memory.self_slot = index;
                found = true;
                break;
            }
        }
    }
    RtlZeroMemory(memory.arena, PAGE_SIZE);
    return found;
}

bool InstallScratchTables(HostMemory& memory) {
    u64 pdpt_frame = 0, pd_frame = 0, pt_frame = 0;
    u64* pdpt = nullptr; u64* pd = nullptr; u64* pt = nullptr;
    auto* root = FindOwnedTable(memory, memory.root);
    if (root == nullptr || root[1] != 0 || !AllocateOwnedTable(memory, pdpt_frame, pdpt) ||
        !AllocateOwnedTable(memory, pd_frame, pd) || !AllocateOwnedTable(memory, pt_frame, pt)) return false;
    constexpr u64 flags = 3ULL | knhv::kNativePagingNx;
    pd[0] = pt_frame | flags;
    pdpt[0] = pd_frame | flags;
    root[1] = pdpt_frame | flags;
    for (u32 cpu = 0; cpu < memory.cpu_count; ++cpu) {
        auto& window = *memory.windows[cpu];
        window.host_gs_base = memory.cpu_seals[cpu];
        for (u32 slot = 0; slot < 2; ++slot) {
            const u32 index = cpu * 8 + slot;
            window.ptes[slot] = reinterpret_cast<volatile LONG64*>(&pt[index]);
            window.virtual_pages[slot] = kHostScratchBase + static_cast<u64>(index) * PAGE_SIZE;
        }
    }
    return true;
}

}  // namespace

bool ValidateOwnedMapping(HostMemory& memory, u64 linear, u64 physical, u32 length, u32 flags) {
    if (length == 0 || length > PAGE_SIZE - (linear & (PAGE_SIZE - 1))) return false;
    PagingOps ops{memory};
    knhv::NativeHostTranslation translated{};
    if (!knhv::WalkNativeHostPaging(ops, memory.root, memory.physical_bits, linear, translated) ||
        translated.physical != physical || !translated.supervisor ||
        ((flags & 1U) != 0 && !translated.writable) ||
        ((flags & 2U) != 0 && !translated.executable)) return false;
    return (flags & 4U) == 0 || ((memory.source_pat >> (translated.cache_index * 8U)) & 0xFFU) == 6;
}

bool ValidateOwnedRange(HostMemory& memory, u64 linear, u64 length, u32 flags) {
    if (length == 0 || linear > ~u64{0} - length || (linear >> 48) != 0xFFFFU) return false;
    while (length != 0) {
        const u32 chunk = static_cast<u32>(min(length, PAGE_SIZE - (linear & (PAGE_SIZE - 1))));
        if (!MmIsAddressValid(reinterpret_cast<void*>(linear))) return false;
        const u64 physical = static_cast<u64>(MmGetPhysicalAddress(reinterpret_cast<void*>(linear)).QuadPart);
        if (!ValidateOwnedMapping(memory, linear, physical, chunk, flags)) return false;
        linear += chunk;
        length -= chunk;
    }
    return true;
}

bool BootstrapOwnedHostPaging(HostMemory& memory) {
    KAPC_STATE attach{};
    KeStackAttachProcess(reinterpret_cast<PRKPROCESS>(PsInitialSystemProcess), &attach);
    memory.source_pat = __readmsr(MSR_IA32_PAT);
    bool valid = (__readcr3() & knhv::kNativePagingAddressMask) == memory.source_root &&
        (__readmsr(MSR_IA32_EFER) & (1ULL << 11)) != 0 &&
        (memory.source_pat & 0xFFU) == 6 && FindSourceSelfSlot(memory);
    const u64 mask = static_cast<u64>(KeQueryGroupAffinity(0));
    const u64 expected = memory.cpu_count == 64 ? ~u64{0} : ((1ULL << memory.cpu_count) - 1);
    valid = valid && mask == expected && KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS) == memory.cpu_count;
    if (valid) {
        memory.expected_mask = expected;
        memory.start_tsc = __rdtsc();
        KeIpiGenericCall(CloneOnFrozenProcessors, reinterpret_cast<ULONG_PTR>(&memory));
        valid = memory.abort_clone == 0 && static_cast<u64>(memory.arrived) == expected &&
            memory.clone.status == knhv::NativePagingStatus::Success && memory.clone.root != 0;
    }
    KeUnstackDetachProcess(&attach);
    if (!valid || !knhv::NativeHostSealsValid(memory.cpu_seals, memory.cpu_count)) return false;
    memory.root = memory.clone.root;
    if (!InstallScratchTables(memory)) return false;
    for (u32 index = 0; index < memory.proof_count; ++index) {
        const auto& proof = memory.proofs[index];
        if (!ValidateOwnedMapping(memory, proof.linear, proof.physical, proof.length, proof.flags)) return false;
    }
    return true;
}

}  // namespace knhv_native

bool ConfigureNativeHostMemoryCpu(VcpuContext& vcpu, u32 cpu, u64 cr0, u64 cr3,
                                 u64 cr4, u64 pat, u64 gs_base) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        using namespace knhv_native;
        auto* memory = g_native_host_memory;
        if (KeGetCurrentIrql() > DISPATCH_LEVEL || memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count ||
            memory->windows[cpu] == nullptr || memory->windows[cpu]->vcpu != &vcpu ||
            gs_base != memory->windows[cpu]->host_gs_base ||
            cr3 != memory->root || pat != memory->source_pat || (pat & 0xFFU) != 6 ||
            (cr0 & kHostCacheDisableMask) != 0 || (cr4 & (CR4_LA57 | CR4_CET)) != 0 ||
            !ValidateOwnedRange(*memory, vcpu.HostGdtBase, vcpu.HostGdtLimit + 1, 0) ||
            !ValidateOwnedRange(*memory, vcpu.HostIdtBase, vcpu.HostIdtLimit + 1, 0) ||
            !ValidateOwnedRange(*memory, vcpu.HostTrBase, vcpu.HostTrLimit + 1, 1) ||
            !ValidateOwnedRange(*memory, gs_base, PAGE_SIZE, 1)) return false;
        const auto* gates = static_cast<const HvIdtGate64*>(vcpu.VmxHostIdt);
        for (u32 vector = 0; vector < 256; ++vector) {
            const u32 ist = gates[vector].Ist & 7U;
            if ((gates[vector].TypeAttributes & 0x80U) == 0 || ist == 0) continue;
            const u32 offset = 36 + (ist - 1) * sizeof(u64);
            if (vcpu.HostTrLimit < offset + sizeof(u64) - 1) return false;
            u64 top = 0;
            RtlCopyMemory(&top, reinterpret_cast<const u8*>(vcpu.HostTrBase) + offset, sizeof(top));
            // this checks bounded exception-frame headroom, not the full Windows handler stack
            if (top < 2 * PAGE_SIZE || !ValidateOwnedRange(*memory, top - 2 * PAGE_SIZE, 2 * PAGE_SIZE, 1)) return false;
        }
        auto& window = *memory->windows[cpu];
        window.host_cr0 = cr0;
        window.host_cr4 = cr4;
        window.host_pat = pat;
        MemoryBarrier();
        InterlockedExchange(&window.ready, 1);
        return true;
    } else {
        return true;
    }
}
