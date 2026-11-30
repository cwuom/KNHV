#include "native_host_memory_internal.h"

namespace knhv_native {
namespace {

knhv::NativeMemoryStatus CheckWindowContext(const HostWindow& window, u64 guest_cr0) {
    const auto* memory = g_native_host_memory;
    if (memory == nullptr || memory->ready != 1 || window.ready != 1 ||
        window.cpu >= memory->cpu_count || memory->windows[window.cpu] != &window ||
        window.vcpu != &g_VcpuData[window.cpu] || (GetRflags() & (1U << 9)) != 0 ||
        (__readcr3() & knhv::kNativePagingAddressMask) != memory->root ||
        __readmsr(MSR_GS_BASE) != window.host_gs_base ||
        __readcr4() != window.host_cr4 || __readmsr(MSR_IA32_PAT) != window.host_pat ||
        (__readcr0() & kHostCacheDisableMask) != (window.host_cr0 & kHostCacheDisableMask)) {
        return knhv::NativeMemoryStatus::HostFailure;
    }
    return (guest_cr0 & kHostCacheDisableMask) == (window.host_cr0 & kHostCacheDisableMask) ?
        knhv::NativeMemoryStatus::Success : knhv::NativeMemoryStatus::UnsupportedCache;
}

class WindowOps {
public:
    WindowOps(HostMemory& memory, HostWindow& window, bool selftest)
        : memory_(memory), window_(window), selftest_(selftest) {}

    bool Acquire() { return InterlockedCompareExchange(&window_.busy, 1, 0) == 0; }
    void Release() { InterlockedExchange(&window_.busy, 0); }
    u8* StageBuffer() { return window_.staging; }

    knhv::NativeMemoryStatus Validate(const knhv::NativePhysicalSpan& span, knhv::NativeMemoryAccess) const {
        u32 protected_count = memory_.protected_count;
        const u64 frame = span.address & knhv::kNativePagingAddressMask;
        if (selftest_ && (frame == window_.test_frames[0] || frame == window_.test_frames[1])) protected_count = 0;
        const auto policy = knhv::CheckNativePhysicalSpan(span, memory_.physical_bits,
            memory_.ram, memory_.ram_count, memory_.protected_bytes, protected_count);
        if (policy != knhv::NativeMemoryStatus::Success) return policy;
        u32 index = 0;
        return knhv::FindNativePatIndex(window_.host_pat, span.cache_type, index) ?
            knhv::NativeMemoryStatus::Success : knhv::NativeMemoryStatus::UnsupportedCache;
    }

    bool Map(u32 slot, const knhv::NativePhysicalSpan& span, knhv::NativeMemoryAccess access) {
        u32 pat_index = 0;
        if (slot >= 2 || window_.ptes[slot] == nullptr ||
            !knhv::FindNativePatIndex(window_.host_pat, span.cache_type, pat_index)) return false;
        const u64 cache = static_cast<u64>((pat_index & 3U) << 3U) | ((pat_index & 4U) << 5U);
        const u64 write = access == knhv::NativeMemoryAccess::Read ? 0U : 2U;
        const u64 entry = (span.address & knhv::kNativePagingAddressMask) | cache | write | 1U | knhv::kNativePagingNx;
        if (InterlockedCompareExchange64(window_.ptes[slot], static_cast<LONG64>(entry), 0) != 0) return false;
        installed_[slot] = entry;
        __invlpg(reinterpret_cast<void*>(window_.virtual_pages[slot]));
        return true;
    }

    void Unmap(u32 slot) {
        const u64 previous = static_cast<u64>(InterlockedExchange64(window_.ptes[slot], 0));
        __invlpg(reinterpret_cast<void*>(window_.virtual_pages[slot]));
        if (((previous ^ installed_[slot]) & ~0x60ULL) != 0) HvFailVmcsClear();
        installed_[slot] = 0;
    }

    void Read(u32 slot, u32 offset, void* destination, u32 length) const {
        const auto* source = reinterpret_cast<volatile const u8*>(window_.virtual_pages[slot] + offset);
        if (length == sizeof(u64) && (offset & 7U) == 0) {
            const u64 value = *reinterpret_cast<volatile const u64*>(source);
            knhv::native_memory_detail::CopyBytes(destination, &value, sizeof(value));
        } else if (length == sizeof(u32) && (offset & 3U) == 0) {
            const u32 value = *reinterpret_cast<volatile const u32*>(source);
            knhv::native_memory_detail::CopyBytes(destination, &value, sizeof(value));
        } else {
            auto* target = static_cast<u8*>(destination);
            for (u32 index = 0; index < length; ++index) target[index] = source[index];
        }
    }

    void Write(u32 slot, u32 offset, const void* source, u32 length) const {
        auto* target = reinterpret_cast<volatile u8*>(window_.virtual_pages[slot] + offset);
        if (length == sizeof(u64) && (offset & 7U) == 0) {
            u64 value = 0;
            knhv::native_memory_detail::CopyBytes(&value, source, sizeof(value));
            *reinterpret_cast<volatile u64*>(target) = value;
        } else if (length == sizeof(u32) && (offset & 3U) == 0) {
            u32 value = 0;
            knhv::native_memory_detail::CopyBytes(&value, source, sizeof(value));
            *reinterpret_cast<volatile u32*>(target) = value;
        } else {
            const auto* input = static_cast<const u8*>(source);
            for (u32 index = 0; index < length; ++index) target[index] = input[index];
        }
    }

    u64 CompareExchange(u32 slot, u32 offset, u64 expected, u64 desired) const {
        auto* target = reinterpret_cast<volatile LONG64*>(window_.virtual_pages[slot] + offset);
        return static_cast<u64>(InterlockedCompareExchange64(target,
            static_cast<LONG64>(desired), static_cast<LONG64>(expected)));
    }

private:
    HostMemory& memory_;
    HostWindow& window_;
    bool selftest_;
    u64 installed_[2]{};
};

u32 ExerciseWindow(HostWindow& window) {
    using namespace knhv;
    constexpr u64 first = 0x1020304050607080ULL;
    constexpr u64 second = 0x8877665544332211ULL;
    const u64 input[] = {first, second};
    u64 output[2]{};
    const NativePhysicalSpan spans[] = {{window.test_frames[1] + PAGE_SIZE - 8, 8, 6},
        {window.test_frames[0], 8, 6}};
    auto result = WriteNativePhysical(window, spans, 2, input, sizeof(input), window.host_cr0, true);
    if (result.status != NativeMemoryStatus::Success || result.transferred != sizeof(input)) return 1;
    u64 actual[2]{};
    RtlCopyMemory(&actual[0], window.test_pages + 2 * PAGE_SIZE - 8, sizeof(u64));
    RtlCopyMemory(&actual[1], window.test_pages, sizeof(u64));
    if (actual[0] != first || actual[1] != second) return 2;
    result = ReadNativePhysical(window, spans, 2, output, sizeof(output), window.host_cr0, true);
    if (result.status != NativeMemoryStatus::Success || output[0] != first || output[1] != second) return 3;
    const NativePhysicalSpan swapped[] = {spans[1], spans[0]};
    result = ReadNativePhysical(window, swapped, 2, output, sizeof(output), window.host_cr0, true);
    if (result.status != NativeMemoryStatus::Success || output[0] != second || output[1] != first) return 4;
    u64 observed = 0;
    result = CompareExchangeNativePhysical(window, spans[1], second, first, &observed, window.host_cr0, true);
    if (result.status != NativeMemoryStatus::Success || observed != second) return 5;
    result = CompareExchangeNativePhysical(window, spans[1], second, 0, &observed, window.host_cr0, true);
    RtlCopyMemory(&actual[0], window.test_pages, sizeof(u64));
    if (result.status != NativeMemoryStatus::Success || observed != first || actual[0] != first) return 6;
    const NativePhysicalSpan denied[] = {spans[1], {g_native_host_memory->frames[0], 8, 6}};
    const u64 rejected_input[] = {second, first};
    result = WriteNativePhysical(window, denied, 2, rejected_input, sizeof(rejected_input), window.host_cr0, true);
    RtlCopyMemory(&actual[0], window.test_pages, sizeof(u64));
    if (result.status != NativeMemoryStatus::HostPolicyDenied || actual[0] != first) return 7;
    if (InterlockedCompareExchange(&window.busy, 1, 0) != 0) return 8;
    result = ReadNativePhysical(window, spans, 2, output, sizeof(output), window.host_cr0, true);
    InterlockedExchange(&window.busy, 0);
    if (result.status != NativeMemoryStatus::Reentrant) return 9;
    const u64 original_seal = window.host_gs_base;
    window.host_gs_base = original_seal ^ PAGE_SIZE;
    result = ReadNativePhysical(window, spans, 2, output, sizeof(output), window.host_cr0, true);
    window.host_gs_base = original_seal;
    if (result.status != NativeMemoryStatus::HostFailure) return 10;
    return *window.ptes[0] == 0 && *window.ptes[1] == 0 && window.busy == 0 ? 0 : 11;
}

}  // namespace

knhv::NativeMemoryStatus CheckNativePhysicalContext(const HostWindow& window, u64 guest_cr0) {
    return CheckWindowContext(window, guest_cr0);
}

knhv::NativeMemoryStatus ValidateNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan* spans, u32 count, knhv::NativeMemoryAccess access, u64 guest_cr0) {
    const auto status = CheckWindowContext(window, guest_cr0);
    if (status != knhv::NativeMemoryStatus::Success) return status;
    if (spans == nullptr || count == 0 || count > 2) return knhv::NativeMemoryStatus::InvalidRange;
    u32 length = 0;
    for (u32 index = 0; index < count; ++index) {
        if (spans[index].length > PAGE_SIZE) return knhv::NativeMemoryStatus::InvalidRange;
        length += spans[index].length;
    }
    if (!knhv::native_memory_detail::ValidSpans(spans, count, length)) return knhv::NativeMemoryStatus::InvalidRange;
    WindowOps ops(*g_native_host_memory, window, false);
    knhv::native_memory_detail::WindowScope<WindowOps> scope(ops);
    if (!scope.Acquired()) return knhv::NativeMemoryStatus::Reentrant;
    for (u32 index = 0; index < count; ++index) {
        const auto checked = ops.Validate(spans[index], access);
        if (checked != knhv::NativeMemoryStatus::Success) return checked;
    }
    return knhv::NativeMemoryStatus::Success;
}

knhv::NativeMemoryResult ReadNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan* spans, u32 count, void* destination, u32 length,
    u64 guest_cr0, bool selftest) {
    const auto status = CheckWindowContext(window, guest_cr0);
    if (status != knhv::NativeMemoryStatus::Success) return {status, 0};
    WindowOps ops(*g_native_host_memory, window, selftest);
    return knhv::ReadNativeWindow(ops, spans, count, destination, length);
}

knhv::NativeMemoryResult WriteNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan* spans, u32 count, const void* source, u32 length,
    u64 guest_cr0, bool selftest) {
    const auto status = CheckWindowContext(window, guest_cr0);
    if (status != knhv::NativeMemoryStatus::Success) return {status, 0};
    WindowOps ops(*g_native_host_memory, window, selftest);
    return knhv::WriteNativeWindow(ops, spans, count, source, length);
}

knhv::NativeMemoryResult CompareExchangeNativePhysical(HostWindow& window,
    const knhv::NativePhysicalSpan& span, u64 expected, u64 desired, u64* observed,
    u64 guest_cr0, bool selftest) {
    const auto status = CheckWindowContext(window, guest_cr0);
    if (status != knhv::NativeMemoryStatus::Success) return {status, 0};
    WindowOps ops(*g_native_host_memory, window, selftest);
    return knhv::CompareExchangeNativeWindow(ops, span, expected, desired, observed);
}

}  // namespace knhv_native

void RunNativeHostMemoryAfterFirstExit(VcpuContext& vcpu, u32 cpu, u32 reason) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        using namespace knhv_native;
        auto* memory = g_native_host_memory;
        if (!CanPrepareNativeStartupOnCpu(vcpu, cpu, reason) || memory == nullptr ||
            InterlockedCompareExchange(&memory->ready, 0, 0) != 1 || cpu >= memory->cpu_count ||
            cpu >= kHostCpuCapacity || memory->windows[cpu] == nullptr) return;
        auto& window = *memory->windows[cpu];
        if (window.vcpu != &vcpu || InterlockedCompareExchange(&window.probe_status, 1, 0) != 0) return;
        window.probe_failure = ExerciseWindow(window);
        InterlockedExchange(&window.probe_status, window.probe_failure == 0 ? 2 : 3);
        if (window.probe_failure != 0) HvFailVmcsClear();
    }
}
