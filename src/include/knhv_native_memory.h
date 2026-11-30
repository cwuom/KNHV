#pragma once

#include "knhv_nested.h"

namespace knhv {

enum class NativeMemoryStatus : u32 {
    Success, InvalidRange, HostPolicyDenied, UnsupportedCache, Reentrant, HostFailure
};

enum class NativeMemoryAccess : u32 { Read, Write, Atomic };

struct NativePhysicalSpan {
    u64 address;
    u32 length;
    u32 cache_type;
};

struct NativeMemoryResult {
    NativeMemoryStatus status = NativeMemoryStatus::InvalidRange;
    u32 transferred = 0;
};

struct NativePhysicalRange { u64 begin; u64 end; };

inline bool NativeHostSealsValid(const u64* seals, u32 count) {
    if (seals == nullptr || count == 0 || count > 64) return false;
    for (u32 cpu = 0; cpu < count; ++cpu) {
        if (seals[cpu] < 0xFFFF800000000000ULL) return false;
        for (u32 previous = 0; previous < cpu; ++previous) if (seals[previous] == seals[cpu]) return false;
    }
    return true;
}

inline bool FindNativePatIndex(u64 pat, u32 type, u32& index) {
    index = 0;
    if (type > 7 || type == 2 || type == 3) return false;
    for (u32 slot = 0; slot < 8; ++slot) {
        if (((pat >> (slot * 8U)) & 0xFFU) == type) { index = slot; return true; }
    }
    return false;
}

inline NativeMemoryStatus CheckNativePhysicalSpan(const NativePhysicalSpan& span, u32 bits,
    const NativePhysicalRange* ram, u32 ram_count, const NativePhysicalRange* protected_bytes,
    u32 protected_count) {
    if (bits < 32 || bits > 52 || span.length == 0 || span.length > 0x1000 ||
        span.length > 0x1000 - (span.address & 0xFFFU) ||
        span.address >= (1ULL << bits) || span.length > (1ULL << bits) - span.address) {
        return NativeMemoryStatus::InvalidRange;
    }
    if (ram == nullptr || ram_count == 0 || (protected_count != 0 && protected_bytes == nullptr)) {
        return NativeMemoryStatus::HostPolicyDenied;
    }
    // both lists are sorted, non-overlapping half-open byte ranges
    const u64 end = span.address + span.length;
    u32 first = 0, last = ram_count;
    while (first < last) {
        const u32 middle = first + (last - first) / 2;
        if (ram[middle].end <= span.address) first = middle + 1;
        else last = middle;
    }
    if (first == ram_count || ram[first].begin > span.address || ram[first].end < end) {
        return NativeMemoryStatus::HostPolicyDenied;
    }
    first = 0;
    last = protected_count;
    while (first < last) {
        const u32 middle = first + (last - first) / 2;
        if (protected_bytes[middle].end <= span.address) first = middle + 1;
        else last = middle;
    }
    if (first < protected_count && protected_bytes[first].begin < end) return NativeMemoryStatus::HostPolicyDenied;
    return NativeMemoryStatus::Success;
}

namespace native_memory_detail {

// staging is private storage with at least one page, separate from operands and metadata
// map failure leaves its slot untouched; transfer faults stop the backend without resuming

inline bool ValidSpans(const NativePhysicalSpan* spans, u32 count, u32 length) {
    if (spans == nullptr || count == 0 || count > 2 || length == 0 || length > 0x1000) return false;
    u32 total = 0;
    for (u32 index = 0; index < count; ++index) {
        const auto& span = spans[index];
        if (span.length == 0 || span.length > 0x1000 ||
            span.length > 0x1000 - static_cast<u32>(span.address & 0xFFFU) ||
            span.address > ~u64{0} - (span.length - 1U)) return false;
        total += span.length;
    }
    return total == length;
}

inline void CopyBytes(void* destination, const void* source, u32 length) {
    auto* target = static_cast<u8*>(destination);
    const auto* input = static_cast<const u8*>(source);
    for (u32 index = 0; index < length; ++index) target[index] = input[index];
}

template <typename Ops>
class WindowScope {
public:
    explicit WindowScope(Ops& ops) : ops_(ops), acquired_(ops_.Acquire()) {}
    ~WindowScope() {
        if (!acquired_) return;
        while (mapped_ != 0) ops_.Unmap(--mapped_);
        ops_.Release();
    }
    WindowScope(const WindowScope&) = delete;
    WindowScope& operator=(const WindowScope&) = delete;

    bool Acquired() const { return acquired_; }
    NativeMemoryStatus Prepare(const NativePhysicalSpan* spans, u32 count, NativeMemoryAccess access) {
        for (u32 index = 0; index < count; ++index) {
            const auto status = ops_.Validate(spans[index], access);
            if (status != NativeMemoryStatus::Success) return status;
        }
        for (u32 index = 0; index < count; ++index) {
            // a failed map leaves its slot untouched so earlier mappings can be drained
            if (!ops_.Map(index, spans[index], access)) return NativeMemoryStatus::HostFailure;
            ++mapped_;
        }
        return NativeMemoryStatus::Success;
    }

private:
    Ops& ops_;
    bool acquired_;
    u32 mapped_ = 0;
};

}  // namespace native_memory_detail

template <typename Ops>
NativeMemoryResult ReadNativeWindow(Ops& ops, const NativePhysicalSpan* spans, u32 count,
                                    void* destination, u32 length) {
    using namespace native_memory_detail;
    if (destination == nullptr || !ValidSpans(spans, count, length)) return {};
    WindowScope<Ops> scope(ops);
    if (!scope.Acquired()) return {NativeMemoryStatus::Reentrant, 0};
    u8* staging = ops.StageBuffer();
    if (staging == nullptr) return {NativeMemoryStatus::HostFailure, 0};
    const auto status = scope.Prepare(spans, count, NativeMemoryAccess::Read);
    if (status != NativeMemoryStatus::Success) return {status, 0};
    u32 offset = 0;
    for (u32 index = 0; index < count; ++index) {
        ops.Read(index, static_cast<u32>(spans[index].address & 0xFFFU),
                 staging + offset, spans[index].length);
        offset += spans[index].length;
    }
    CopyBytes(destination, staging, length);
    return {NativeMemoryStatus::Success, length};
}

template <typename Ops>
NativeMemoryResult WriteNativeWindow(Ops& ops, const NativePhysicalSpan* spans, u32 count,
                                     const void* source, u32 length) {
    using namespace native_memory_detail;
    if (source == nullptr || !ValidSpans(spans, count, length)) return {};
    WindowScope<Ops> scope(ops);
    if (!scope.Acquired()) return {NativeMemoryStatus::Reentrant, 0};
    u8* staging = ops.StageBuffer();
    if (staging == nullptr) return {NativeMemoryStatus::HostFailure, 0};
    CopyBytes(staging, source, length);
    const auto status = scope.Prepare(spans, count, NativeMemoryAccess::Write);
    if (status != NativeMemoryStatus::Success) return {status, 0};
    u32 offset = 0;
    for (u32 index = 0; index < count; ++index) {
        ops.Write(index, static_cast<u32>(spans[index].address & 0xFFFU),
                  staging + offset, spans[index].length);
        offset += spans[index].length;
    }
    return {NativeMemoryStatus::Success, length};
}

template <typename Ops>
NativeMemoryResult CompareExchangeNativeWindow(Ops& ops, const NativePhysicalSpan& span,
                                               u64 expected, u64 desired, u64* observed) {
    using namespace native_memory_detail;
    if (observed == nullptr || span.length != sizeof(u64) || (span.address & 7U) != 0 ||
        !ValidSpans(&span, 1, sizeof(u64))) return {};
    WindowScope<Ops> scope(ops);
    if (!scope.Acquired()) return {NativeMemoryStatus::Reentrant, 0};
    const auto status = scope.Prepare(&span, 1, NativeMemoryAccess::Atomic);
    if (status != NativeMemoryStatus::Success) return {status, 0};
    *observed = ops.CompareExchange(0, static_cast<u32>(span.address & 0xFFFU), expected, desired);
    return {NativeMemoryStatus::Success, sizeof(u64)};
}

}  // namespace knhv
