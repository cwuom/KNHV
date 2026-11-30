#pragma once

#include "vmm_internal.h"
#include "knhv_native_host_paging.h"
#include "knhv_native_memory.h"

namespace knhv_native {

constexpr u32 kHostMaxTableCapacity = knhv::kNativeHostMaxTableCapacity;
constexpr u32 kHostTableHashSize = kHostMaxTableCapacity * 2;
constexpr u32 kHostProofCapacity = kHostMaxTableCapacity * 2;
constexpr u32 kHostRamCapacity = 1024;
constexpr u32 kHostCpuCapacity = 64;
constexpr u64 kHostScratchBase = 1ULL << 39;
constexpr u64 kHostCacheDisableMask = (1ULL << 29) | (1ULL << 30);
constexpr u64 kHostCloneBudget = 1ULL << 30;

struct MappingProof {
    u64 linear;
    u64 physical;
    u32 length;
    u32 flags;
};

struct HostWindow {
    u8 staging[PAGE_SIZE];
    u8 test_pages[2 * PAGE_SIZE];
    volatile LONG busy;
    volatile LONG ready;
    volatile LONG probe_status;
    u32 probe_failure;
    u32 cpu;
    VcpuContext* vcpu;
    volatile LONG64* ptes[2];
    u64 virtual_pages[2];
    u64 test_frames[2];
    u64 host_cr0;
    u64 host_cr4;
    u64 host_pat;
    u64 host_gs_base;
    bool supports_cet;
    bool supports_1gb;
};
static_assert(offsetof(HostWindow, test_pages) == PAGE_SIZE);

struct HostMemory {
    static void* operator new(SIZE_T, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    u8* arena = nullptr;
    MappingProof* proofs = nullptr;
    knhv::NativePhysicalRange* protected_bytes = nullptr;
    HostWindow* windows[kHostCpuCapacity]{};
    u64 frames[kHostMaxTableCapacity]{};
    u64 cpu_seals[kHostCpuCapacity]{};
    u32 frame_hash[kHostTableHashSize]{};
    knhv::NativePhysicalRange ram[kHostRamCapacity]{};
    u32 ram_count = 0;
    u32 proof_count = 0;
    u32 protected_count = 0;
    u32 used_tables = 0;
    u32 table_capacity = knhv::kNativeHostInitialTableCapacity;
    u32 cpu_count = 0;
    u32 physical_bits = 0;
    u32 self_slot = 0;
    bool supports_1gb = false;
    u64 source_root = 0;
    u64 source_pat = 0;
    u64 root = 0;
    u64 start_tsc = 0;
    u64 expected_mask = 0;
    volatile LONG64 arrived = 0;
    volatile LONG coordinator = -1;
    volatile LONG abort_clone = 0;
    volatile LONG clone_abort_reasons = 0;
    volatile LONG64 clone_abort_cpus = 0;
    volatile LONG release = 0;
    volatile LONG ready = 0;
    knhv::NativePagingResult clone{};
    const char* resource_name = "none";
    u32 resource_cpu = kHostCpuCapacity;
};

extern HostMemory* g_native_host_memory;
bool HostMemoryFailure(const HostMemory& memory, const char* stage,
                       u64 value0 = 0, u64 value1 = 0, u32 index = ~0U);
knhv::NativeMemoryStatus CheckNativePhysicalContext(const HostWindow& window, u64 guest_cr0);
bool AllocateOwnedTable(HostMemory& memory, u64& frame, u64*& entries);
u64* FindOwnedTable(HostMemory& memory, u64 frame);
bool BootstrapOwnedHostPaging(HostMemory& memory);
bool ValidateOwnedMapping(HostMemory& memory, u64 linear, u64 physical,
                          u32 length, u32 flags);
bool ValidateOwnedRange(HostMemory& memory, u64 linear, u64 length, u32 flags);

knhv::NativeMemoryStatus ValidateNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan* spans, u32 count, knhv::NativeMemoryAccess access, u64 guest_cr0);

knhv::NativeMemoryResult ReadNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan* spans, u32 count, void* destination,
    u32 length, u64 guest_cr0, bool selftest = false);
knhv::NativeMemoryResult WriteNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan* spans, u32 count, const void* source,
    u32 length, u64 guest_cr0, bool selftest = false);
knhv::NativeMemoryResult CompareExchangeNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan& span, u64 expected, u64 desired,
    u64* observed, u64 guest_cr0, bool selftest = false);

}  // namespace knhv_native
