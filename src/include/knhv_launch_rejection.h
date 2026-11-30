#pragma once

#include <stdint.h>
#include "knhv_cet_user_state.h"

enum LaunchRejectReason : long {
    LaunchRejectNone = 0,
    LaunchRejectPtMsrRead = 1,
    LaunchRejectPtTraceActive = 2,
    LaunchRejectWaitpkgMsrRead = 3,
    LaunchRejectWaitpkgControl = 4,
    LaunchRejectUCetMsrRead = 5,
    LaunchRejectUCetActive = 6,
    LaunchRejectPl3SspMsrRead = 7,
    LaunchRejectPl3SspActive = 8,
    LaunchRejectFredActive = 9,
    LaunchRejectXssMsrRead = 10,
    LaunchRejectXssChanged = 11,
    LaunchRejectXssSnapshotMismatch = 12,
    LaunchRejectXsaveSizeMismatch = 13,
    LaunchRejectUCetInvalid = 14,
    LaunchRejectPl3SspInvalid = 15,
};

namespace knhv {

constexpr uint32_t kLaunchWaitpkgControlMsr = 0x48B;
constexpr uint32_t kLaunchWaitpkgEnableMask = 1U << 26;
constexpr uint32_t kLaunchUserCetMsr = 0x6A0;
constexpr uint64_t kLaunchCetEnableMask = 7;
constexpr uint32_t kLaunchPl3SspMsr = 0x6A7;
constexpr uint64_t kLaunchFredEnableMask = 1ULL << 32;
constexpr uint32_t kLaunchXssMsr = 0xDA0;

struct LaunchRejection {
    LaunchRejectReason Reason = LaunchRejectNone;
    uint64_t Arg0 = 0;
    // fred uses its CR4 mask here because no MSR is involved
    uint64_t Arg1 = 0;
};

inline LaunchRejection CheckLaunchWaitpkg(bool read, uint64_t capability) {
    if (!read) {
        return {LaunchRejectWaitpkgMsrRead, capability,
                kLaunchWaitpkgControlMsr};
    }
    const uint32_t allowed = static_cast<uint32_t>(capability) |
                             static_cast<uint32_t>(capability >> 32);
    if ((allowed & kLaunchWaitpkgEnableMask) == 0) {
        return {LaunchRejectWaitpkgControl, capability,
                kLaunchWaitpkgControlMsr};
    }
    return {};
}

inline LaunchRejection CheckLaunchUserCet(bool read, uint64_t value, const CetUserContract& contract) {
    if (!read) return {LaunchRejectUCetMsrRead, value, kLaunchUserCetMsr};
    if (!IsCetUserControlValid(value, contract)) return {LaunchRejectUCetInvalid, value, kLaunchUserCetMsr};
    if (value != 0 && !contract.preserved) {
        return {LaunchRejectUCetActive, value, kLaunchUserCetMsr};
    }
    return {};
}

inline LaunchRejection CheckLaunchPl3Ssp(bool read, uint64_t value, const CetUserContract& contract) {
    if (!read) return {LaunchRejectPl3SspMsrRead, value, kLaunchPl3SspMsr};
    if (!IsCetPl3SspValid(value, contract.linear_bits) || (value != 0 && !contract.shadow_stack))
        return {LaunchRejectPl3SspInvalid, value, kLaunchPl3SspMsr};
    if (value != 0 && !contract.preserved) {
        return {LaunchRejectPl3SspActive, value, kLaunchPl3SspMsr};
    }
    return {};
}

inline LaunchRejection CheckLaunchFred(uint64_t cr4) {
    if ((cr4 & kLaunchFredEnableMask) != 0) {
        return {LaunchRejectFredActive, cr4, kLaunchFredEnableMask};
    }
    return {};
}

inline LaunchRejection CheckLaunchXsaveSize(uint32_t observed,
                                           uint32_t expected) {
    if (observed != expected) {
        return {LaunchRejectXsaveSizeMismatch, observed, expected};
    }
    return {};
}

inline LaunchRejection CheckLaunchXss(bool read, uint64_t current,
                                      uint64_t host, uint64_t guest) {
    if (!read) return {LaunchRejectXssMsrRead, current, kLaunchXssMsr};
    if (current != host) return {LaunchRejectXssChanged, current, host};
    if (guest != host) return {LaunchRejectXssSnapshotMismatch, guest, host};
    return {};
}

template <typename Destination, typename PublishReason>
bool PublishLaunchRejection(Destination& destination,
                            const LaunchRejection& rejection,
                            PublishReason publishReason) {
    if (rejection.Reason == LaunchRejectNone) return false;
    destination.LaunchRejectArg0 = rejection.Arg0;
    destination.LaunchRejectArg1 = rejection.Arg1;
    // the caller supplies the release barrier used by passive-level readers
    publishReason(&destination.LaunchRejectReason,
                  static_cast<long>(rejection.Reason));
    return true;
}

}  // namespace knhv
