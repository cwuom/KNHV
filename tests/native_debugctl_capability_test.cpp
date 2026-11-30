#include "test_support.h"
#include "knhv_debugctl_capability.h"
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture {
    u32 maximum = 7;
    u32 ecx = 0, edx = 0;
    std::vector<u32> calls;
    bool subleaf_zero = true;

    void operator()(u32 leaf, u32 subleaf, u32 (&registers)[4]) {
        calls.push_back(leaf);
        subleaf_zero &= subleaf == 0;
        for (auto& value : registers) value = 0;
        if (leaf == 0) registers[0] = maximum;
        if (leaf == 7) { registers[2] = ecx; registers[3] = edx; }
    }
};

}  // namespace

void RunNativeDebugctlCapabilityContract(const fs::path& root, TestState& state) {
    constexpr u64 baseline = 0xFEDCBA9876543217ULL;
    Fixture bus;
    bus.ecx = 1U << 24;
    const auto present = CaptureNativeDebugctlMask(bus, baseline);
    Check(state, "BUS LOCK DETECT in leaf7 ECX preserves DEBUGCTL BLD without requiring AMX TILE",
        present == baseline && bus.calls == std::vector<u32>{0, 7} && bus.subleaf_zero);
    Fixture amx;
    amx.edx = 1U << 24;
    const auto absent = CaptureNativeDebugctlMask(amx, baseline);
    Check(state, "AMX TILE in leaf7 EDX cannot enable an unsupported DEBUGCTL bus lock bit",
        absent == (baseline & ~kNativeDebugctlBusLock));
    Fixture old;
    old.maximum = 6;
    old.ecx = old.edx = 1U << 24;
    Check(state, "unsupported structured CPUID leaves are never queried or used for DEBUGCTL capability",
        CaptureNativeDebugctlMask(old, baseline) == absent && old.calls == std::vector<u32>{0});
    Fixture both;
    both.ecx = both.edx = 1U << 24;
    Fixture neither;
    Check(state, "unrelated DEBUGCTL baseline bits remain unchanged for every structured feature combination",
        CaptureNativeDebugctlMask(both, baseline) == present && CaptureNativeDebugctlMask(neither, baseline) == absent &&
            ((present ^ absent) & ~kNativeDebugctlBusLock) == 0);
    Check(state, "per LP DEBUGCTL capture does not reuse or merge the preceding CPU feature bits",
        CaptureNativeDebugctlMask(amx, baseline) == absent && CaptureNativeDebugctlMask(bus, baseline) == present &&
            CaptureNativeDebugctlMask(bus, baseline) == present && CaptureNativeDebugctlMask(amx, baseline) == absent);
    const auto actual = ReadText(root / "src/vmx/vmx_diagnostics.cpp", state);
    Check(state, "the actual startup and per CPU DEBUGCTL mask use the tested CPUID reader",
        Contains(actual, "knhv::CaptureNativeDebugctlMask(cpuid, kDebugctlArchitecturalMask)"));
}

}  // namespace knhv_tests
