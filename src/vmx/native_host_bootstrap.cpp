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
    bool AllocateTable(u64& frame, u64*& entries) {
        return knhv::NativeHostCloneTableAvailable(memory.used_tables, memory.table_capacity) &&
            AllocateOwnedTable(memory, frame, entries);
    }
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

enum class CloneAbort : LONG {
    InvalidCpu = 1, MissingPge = 2, DuplicateCpu = 4,
    SourceContext = 8, ArrivalDeadline = 16, ReleaseDeadline = 32
};

void AbortClone(HostMemory& memory, CloneAbort reason, u32 cpu) {
    InterlockedOr(&memory.clone_abort_reasons, static_cast<LONG>(reason));
    if (cpu < kHostCpuCapacity) InterlockedOr64(&memory.clone_abort_cpus, static_cast<LONG64>(1ULL << cpu));
    InterlockedExchange(&memory.abort_clone, 1);
}

ULONG_PTR CloneOnFrozenProcessors(ULONG_PTR context) {
    auto& memory = *reinterpret_cast<HostMemory*>(context);
    PROCESSOR_NUMBER processor{};
    KeGetCurrentProcessorNumberEx(&processor);
    const u32 cpu = processor.Number;
    const bool valid_cpu = processor.Group == 0 && cpu < memory.cpu_count;
    if (!valid_cpu) AbortClone(memory, CloneAbort::InvalidCpu, kHostCpuCapacity);
    if (valid_cpu) {
        int identity[4]{};
        __cpuidex(identity, 1, 0);
        if ((static_cast<u32>(identity[3]) & (1U << 13)) == 0) AbortClone(memory, CloneAbort::MissingPge, cpu);
        memory.cpu_seals[cpu] = __readmsr(MSR_GS_BASE);
        __cpuidex(identity, 7, 0);
        memory.windows[cpu]->supports_cet =
            (static_cast<u32>(identity[2]) & (1U << 7)) != 0 ||
            (static_cast<u32>(identity[3]) & (1U << 20)) != 0;
        __cpuidex(identity, 0x80000001, 0);
        memory.windows[cpu]->supports_1gb = (static_cast<u32>(identity[3]) & (1U << 26)) != 0;
        const u64 bit = 1ULL << cpu;
        const u64 previous = static_cast<u64>(InterlockedOr64(&memory.arrived, static_cast<LONG64>(bit)));
        if ((previous & bit) != 0) AbortClone(memory, CloneAbort::DuplicateCpu, cpu);
    }
    bool coordinator = false;
    if (valid_cpu && (__readcr3() & knhv::kNativePagingAddressMask) == memory.source_root) {
        if ((__readcr4() & CR4_LA57) != 0 || (__readcr0() & kHostCacheDisableMask) != 0 ||
            __readmsr(MSR_IA32_PAT) != memory.source_pat) AbortClone(memory, CloneAbort::SourceContext, cpu);
        coordinator = InterlockedCompareExchange(&memory.coordinator, static_cast<LONG>(cpu), -1) == -1;
    }
    if (coordinator) {
        while (static_cast<u64>(InterlockedCompareExchange64(&memory.arrived, 0, 0)) != memory.expected_mask &&
               InterlockedCompareExchange(&memory.abort_clone, 0, 0) == 0) {
            if (CloneExpired(memory)) AbortClone(memory, CloneAbort::ArrivalDeadline, cpu);
            YieldProcessor();
        }
        PagingOps ops{memory};
        const knhv::NativePagingInput input{memory.source_root, memory.physical_bits,
            memory.self_slot, true, memory.supports_1gb};
        if (ops.WithinBudget()) memory.clone = knhv::CloneNativeHostPaging(ops, input);
        else if (CloneExpired(memory)) memory.clone.status = knhv::NativePagingStatus::Deadline;
        MemoryBarrier();
        InterlockedExchange(&memory.release, 1);
    } else {
        while (InterlockedCompareExchange(&memory.release, 0, 0) == 0) {
            if (CloneExpired(memory)) {
                AbortClone(memory, CloneAbort::ReleaseDeadline, valid_cpu ? cpu : kHostCpuCapacity);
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
    return found || HostMemoryFailure(memory, "source-self-slot", static_cast<u32>(status), copied);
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
    memory.resource_name = "bootstrap";
    KAPC_STATE attach{};
    KeStackAttachProcess(reinterpret_cast<PRKPROCESS>(PsInitialSystemProcess), &attach);
    memory.source_pat = __readmsr(MSR_IA32_PAT);
    const u64 current_root = __readcr3() & knhv::kNativePagingAddressMask;
    const u64 efer = __readmsr(MSR_IA32_EFER);
    bool valid = current_root == memory.source_root && (efer & (1ULL << 11)) != 0 &&
        (memory.source_pat & 0xFFU) == 6;
    if (!valid) {
        KNHV_PASSIVE_PRINT("[KNHV] host source context: cr3=0x%llX expected=0x%llX "
                           "pat=0x%llX efer=0x%llX\n",
            current_root, memory.source_root, memory.source_pat, efer);
    }
    if (valid) valid = FindSourceSelfSlot(memory);
    const u64 mask = static_cast<u64>(KeQueryGroupAffinity(0));
    const u64 expected = memory.cpu_count == 64 ? ~u64{0} : ((1ULL << memory.cpu_count) - 1);
    const u32 active = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    if (mask != expected || active != memory.cpu_count) {
        KNHV_PASSIVE_PRINT("[KNHV] host source topology: mask=0x%llX expected=0x%llX "
                           "active=%u expected_cpus=%u\n", mask, expected, active, memory.cpu_count);
        valid = false;
    }
    if (valid) {
        memory.expected_mask = expected;
        memory.start_tsc = __rdtsc();
        KeIpiGenericCall(CloneOnFrozenProcessors, reinterpret_cast<ULONG_PTR>(&memory));
        valid = memory.abort_clone == 0 && static_cast<u64>(memory.arrived) == expected &&
            memory.clone.status == knhv::NativePagingStatus::Success && memory.clone.root != 0;
        if (!valid) {
            KNHV_PASSIVE_PRINT("[KNHV] host clone: status=%u tables=%u/%u leaves=%u/%u/%u "
                               "elapsed=0x%llX budget=0x%llX\n",
                static_cast<u32>(memory.clone.status), memory.used_tables, memory.table_capacity,
                memory.clone.leaves_4k, memory.clone.leaves_2m, memory.clone.leaves_1g,
                __rdtsc() - memory.start_tsc, kHostCloneBudget);
            KNHV_PASSIVE_PRINT("[KNHV] host freeze: arrived=0x%llX expected=0x%llX "
                               "coordinator=%ld abort=%ld reasons=0x%lX cpus=0x%llX\n",
                static_cast<u64>(memory.arrived), expected, memory.coordinator, memory.abort_clone,
                memory.clone_abort_reasons, static_cast<u64>(memory.clone_abort_cpus));
            KNHV_PASSIVE_PRINT("[KNHV] host clone entry: level=%u path=0x%X index=%u entry=0x%llX\n",
                memory.clone.failure_level, memory.clone.failure_path,
                memory.clone.failure_index, memory.clone.failure_entry);
        }
    }
    KeUnstackDetachProcess(&attach);
    if (!valid) return HostMemoryFailure(memory, "bootstrap-source-or-clone");
    if (!knhv::NativeHostSealsValid(memory.cpu_seals, memory.cpu_count)) {
        for (u32 cpu = 0; cpu < memory.cpu_count; ++cpu)
            KNHV_PASSIVE_PRINT("[KNHV] host CPU seal: cpu=%u gs=0x%llX\n", cpu, memory.cpu_seals[cpu]);
        return HostMemoryFailure(memory, "cpu-seals");
    }
    memory.root = memory.clone.root;
    if (!InstallScratchTables(memory)) return HostMemoryFailure(memory, "scratch-tables", memory.root);
    for (u32 index = 0; index < memory.proof_count; ++index) {
        const auto& proof = memory.proofs[index];
        if (!ValidateOwnedMapping(memory, proof.linear, proof.physical, proof.length, proof.flags)) {
            PagingOps ops{memory};
            knhv::NativeHostTranslation translated{};
            const bool walked = knhv::WalkNativeHostPaging(ops, memory.root,
                memory.physical_bits, proof.linear, translated);
            KNHV_PASSIVE_PRINT("[KNHV] host mapping proof: index=%u va=0x%llX expected_pa=0x%llX "
                               "bytes=%u flags=0x%X\n", index, proof.linear, proof.physical, proof.length, proof.flags);
            KNHV_PASSIVE_PRINT("[KNHV] host mapping actual: walked=%u pa=0x%llX rw=%u exec=%u "
                               "supervisor=%u cache=%u pat=0x%llX\n", walked ? 1U : 0U, translated.physical,
                translated.writable ? 1U : 0U, translated.executable ? 1U : 0U,
                translated.supervisor ? 1U : 0U, translated.cache_index, memory.source_pat);
            return HostMemoryFailure(memory, "mapping-proof", proof.linear, proof.physical, index);
        }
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
