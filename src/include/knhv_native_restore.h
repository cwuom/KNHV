#pragma once

#include <cstddef>
#include <cstdint>

namespace knhv {

struct NativeRestoreImage {
    std::uint64_t GdtBase;
    std::uint64_t GdtLimit;
    std::uint64_t DataSelectors;
};

static_assert(offsetof(NativeRestoreImage, GdtBase) == 0,
              "native GDT base offset changed");
static_assert(offsetof(NativeRestoreImage, GdtLimit) == 8,
              "native GDT limit offset changed");
static_assert(offsetof(NativeRestoreImage, DataSelectors) == 16,
              "native data selector offset changed");
static_assert(sizeof(NativeRestoreImage) == 24,
              "native restore image size changed");

struct NativeDataSegmentCache {
    std::uint64_t Selector;
    std::uint64_t Base;
    std::uint64_t Limit;
    std::uint64_t AccessRights;
};

struct NativeStopCompletion {
    bool ProcessorStopped;
    bool StageStopped;
    bool Quiesced;
    bool RequestConsumed;
    bool VmcsCleared;
};

constexpr bool IsNativeStopCompletionConfirmed(const NativeStopCompletion& completion) {
    return completion.ProcessorStopped && completion.StageStopped &&
           completion.Quiesced && completion.RequestConsumed && completion.VmcsCleared;
}

enum class NativeStopReturnDisposition { Deferred, Native, Unresolved };
struct NativeStopReturn {
    std::uint32_t Request = 0;
    bool VmcsActive = false;
    bool VmcsCleared = false;
    bool VisibleVmxe = false;
    bool Owned = false;
};

constexpr NativeStopReturnDisposition ClassifyNativeStopReturn(const NativeStopReturn& returned,
    bool vmxoff_confirmed = false) {
    using Disposition = NativeStopReturnDisposition;
    if (!returned.Owned || returned.VmcsActive == returned.VmcsCleared) return Disposition::Unresolved;
    if (returned.Request == 1 && returned.VmcsActive && !vmxoff_confirmed) return Disposition::Deferred;
    if (returned.Request == 0 && returned.VmcsCleared && vmxoff_confirmed) return Disposition::Native;
    return Disposition::Unresolved;
}

struct NativeLaunchRelease {
    bool NeverStarted;
    bool FailedInReleaseStage;
    bool RequestConsumed;
    bool VmcsCleared;
};

constexpr bool IsNativeLaunchReleaseConfirmed(const NativeLaunchRelease& release) {
    return release.NeverStarted != release.FailedInReleaseStage &&
           release.RequestConsumed && release.VmcsCleared;
}

enum class LaunchDpcTimeoutDisposition { Cancelled, Completed, Unresolved };

template <typename CancelQueued, typename WaitForCompletion>
LaunchDpcTimeoutDisposition ResolveLaunchDpcTimeout(CancelQueued&& cancelQueued,
                                                    WaitForCompletion&& waitForCompletion) {
    if (cancelQueued()) return LaunchDpcTimeoutDisposition::Cancelled;
    return waitForCompletion() ? LaunchDpcTimeoutDisposition::Completed
                               : LaunchDpcTimeoutDisposition::Unresolved;
}

struct TargetWorkTimeout {
    bool Cancelled;
    bool Terminal;
    bool StopExecuting;
};

enum class TargetWorkTimeoutDisposition { Unresolved, Drained, StopConfirmed };

template <typename JoinWorker, typename ConfirmStop>
TargetWorkTimeoutDisposition ResolveTargetWorkTimeout(const TargetWorkTimeout& timeout,
                                                       JoinWorker&& joinWorker,
                                                       ConfirmStop&& confirmStop) {
    const bool shouldJoin = timeout.Cancelled || timeout.Terminal || timeout.StopExecuting;
    if (!shouldJoin || !joinWorker()) {
        return TargetWorkTimeoutDisposition::Unresolved;
    }
    return !timeout.Cancelled && confirmStop() ? TargetWorkTimeoutDisposition::StopConfirmed
                                              : TargetWorkTimeoutDisposition::Drained;
}

inline bool IsNativeDataSegmentRestorable(
    const NativeDataSegmentCache& cache, std::uint64_t descriptor,
    std::uint64_t gdtLimit, bool hasMsrBase, unsigned linearBits) {
    if ((linearBits != 48 && linearBits != 57) ||
        cache.Selector > 0xFFFFULL || gdtLimit > 0xFFFFULL ||
        cache.Limit > 0xFFFFFFFFULL || cache.AccessRights > 0xFFFFFFFFULL ||
        (cache.Selector & 4U) != 0) {
        return false;
    }
    if (hasMsrBase) {
        const auto highMask = ~((1ULL << linearBits) - 1);
        const auto sign = 1ULL << (linearBits - 1);
        const auto expectedHigh = (cache.Base & sign) != 0 ? highMask : 0;
        if ((cache.Base & highMask) != expectedHigh) return false;
    }
    if ((cache.Selector & ~3ULL) == 0) {
        // unusable caches have unspecified limit and attribute values
        constexpr auto kUnusable = 1ULL << 16;
        constexpr auto kDefinedAccessRights = 0x1F0FFULL;
        return (cache.AccessRights & kUnusable) != 0 &&
               (cache.AccessRights & ~kDefinedAccessRights) == 0;
    }
    const auto offset = cache.Selector & 0xFFF8ULL;
    if (offset > gdtLimit || gdtLimit - offset < 7) return false;
    const auto access = static_cast<unsigned>((descriptor >> 40) & 0xFF);
    const auto type = access & 0xF;
    const bool code = (type & 8U) != 0;
    if ((access & 0x90U) != 0x90U || (type & 1U) == 0 ||
        (code && (type & 2U) == 0)) {
        return false;
    }
    if ((descriptor & (1ULL << 53)) != 0 &&
        (!code || (descriptor & (1ULL << 54)) != 0)) {
        return false;
    }
    const auto dpl = (access >> 5) & 3U;
    if ((type & 0xCU) != 0xCU && dpl < (cache.Selector & 3U)) return false;
    const auto base = ((descriptor >> 16) & 0xFFFFFFULL) |
                      ((descriptor >> 32) & 0xFF000000ULL);
    const auto limit20 = (descriptor & 0xFFFFULL) |
                         ((descriptor >> 32) & 0xF0000ULL);
    const auto limit = (descriptor & (1ULL << 55)) != 0
        ? (limit20 << 12) | 0xFFFULL : limit20;
    const auto ar = (descriptor >> 40) & 0xF0FFULL;
    return (hasMsrBase || cache.Base == base) &&
           cache.Limit == limit && cache.AccessRights == ar;
}

}  // namespace knhv
