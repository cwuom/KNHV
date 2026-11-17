#include "test_support.h"
#include "knhv_native_selector_snapshot.h"

namespace knhv_tests {

void RunNativeSelectorSnapshotContract(TestState& state) {
    // the ordering matches the VMCS snapshot printed by the stop callback
    const std::uint64_t baseline[8] = {0x10, 0x18, 0x2B, 0x2B,
                                      0x53, 0, 0, 0x40};
    constexpr std::uint64_t hostLow = 0x002B002B00180010ULL;
    constexpr std::uint64_t hostHigh = 0x0040000000000053ULL;
    const auto same = knhv::CaptureNativeSelectorSnapshot(
        baseline, hostLow, hostHigh);
    Check(state, "selector evidence preserves all eight selector positions",
          same.GuestLow == hostLow && same.GuestHigh == hostHigh &&
              same.MismatchMask == 0 && same.InvalidWidthMask == 0);

    for (unsigned index = 0; index < 8; ++index) {
        std::uint64_t selectors[8]{};
        for (unsigned slot = 0; slot < 8; ++slot) {
            selectors[slot] = baseline[slot];
        }
        selectors[index] ^= 8;
        const auto changed = knhv::CaptureNativeSelectorSnapshot(
            selectors, hostLow, hostHigh);
        Check(state, "selector evidence identifies each isolated selector drift",
              changed.MismatchMask == (1U << index) &&
                  changed.InvalidWidthMask == 0);
        selectors[index] = baseline[index] | 0x10000ULL;
        const auto overflow = knhv::CaptureNativeSelectorSnapshot(
            selectors, hostLow, hostHigh);
        Check(state, "selector evidence exposes overflow despite a packed collision",
              overflow.GuestLow == hostLow && overflow.GuestHigh == hostHigh &&
                  overflow.MismatchMask == (1U << index) &&
                  overflow.InvalidWidthMask == (1U << index));
    }

    const std::uint64_t maximum[8] = {0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF,
                                     0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF};
    const auto boundary = knhv::CaptureNativeSelectorSnapshot(
        maximum, ~0ULL, ~0ULL);
    Check(state, "selector evidence accepts the full sixteen-bit boundary",
          boundary.GuestLow == ~0ULL && boundary.GuestHigh == ~0ULL &&
              boundary.MismatchMask == 0 && boundary.InvalidWidthMask == 0);
    const std::uint64_t invalid[8] = {~0ULL, ~0ULL, ~0ULL, ~0ULL,
                                     ~0ULL, ~0ULL, ~0ULL, ~0ULL};
    const auto allInvalid = knhv::CaptureNativeSelectorSnapshot(
        invalid, ~0ULL, ~0ULL);
    Check(state, "selector evidence keeps simultaneous overflow and mismatch bits",
          allInvalid.MismatchMask == 0xFF &&
              allInvalid.InvalidWidthMask == 0xFF);
    const std::uint64_t nulls[8]{};
    const auto empty = knhv::CaptureNativeSelectorSnapshot(nulls, 0, 0);
    Check(state, "null selector evidence does not imply descriptor validity",
          empty.GuestLow == 0 && empty.GuestHigh == 0 &&
              empty.MismatchMask == 0 && empty.InvalidWidthMask == 0);
}

}  // namespace knhv_tests
