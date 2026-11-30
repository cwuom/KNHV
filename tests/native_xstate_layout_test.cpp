#include "test_support.h"
#include "knhv_xstate_layout.h"

#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture {
    u32 maximum_leaf = 0x20;
    u64 user = 0x207, supervisor = 0x19900;
    u32 instruction_features = 0x1F;
    std::array<CpuidResult, 63> components{};
    std::array<u32, 63> component_reads{};
    u32 failed_leaf = ~u32{0}, failed_subleaf = 0;

    Fixture() {
        components[2] = {256, 576, 0, 0};
        components[8] = {128, 0, 1, 0};
        components[9] = {8, 2688, 0, 0};
        components[11] = {16, 0, 1, 0};
        components[12] = {24, 0, 1, 0};
        components[15] = {808, 0, 3, 0};
        components[16] = {8, 0, 1, 0};
    }

    static bool Read(void* context, u32 leaf, u32 subleaf, CpuidResult& result) {
        auto& self = *static_cast<Fixture*>(context);
        result = {};
        if (leaf == self.failed_leaf && subleaf == self.failed_subleaf) return false;
        if (leaf == 0 && subleaf == 0) { result.eax = self.maximum_leaf; return true; }
        if (leaf != 0xD || subleaf >= self.components.size()) return false;
        ++self.component_reads[subleaf];
        if (subleaf == 0) {
            result = {static_cast<u32>(self.user), 576, 4096, static_cast<u32>(self.user >> 32)};
        } else if (subleaf == 1) {
            result = {self.instruction_features, 576, static_cast<u32>(self.supervisor),
                      static_cast<u32>(self.supervisor >> 32)};
        } else result = self.components[subleaf];
        return true;
    }
};

bool Capture(Fixture& source, XstateCapabilities& result) {
    return CaptureXstateCapabilities(Fixture::Read, &source, result) == XstateStatus::Success;
}

bool IsEmpty(const XstateCapabilities& caps) {
    if (caps.ready || caps.user_supported != 0 || caps.supervisor_supported != 0 ||
        caps.instruction_features != 0) return false;
    for (const auto& component : caps.components)
        if (component.size != 0 || component.standard_offset != 0 || component.flags != 0) return false;
    return true;
}

void CheckCapture(TestState& state) {
    Fixture fixture;
    XstateCapabilities caps{};
    const bool captured = Capture(fixture, caps);
    Check(state, "XSTATE capture records the user supervisor and instruction capability masks",
          captured && caps.ready && caps.user_supported == 0x207 && caps.supervisor_supported == 0x19900 &&
              caps.instruction_features == 0x1F && caps.components[15].size == 808 &&
              caps.components[15].flags == 3 && caps.components[9].standard_offset == 2688);
    bool exact_reads = true;
    for (u32 index = 2; index < fixture.component_reads.size(); ++index) {
        const bool supported = ((fixture.user | fixture.supervisor) & (1ULL << index)) != 0;
        exact_reads &= fixture.component_reads[index] == (supported ? 1U : 0U);
    }
    Check(state, "XSTATE capture queries each supported extended component once without probing unsupported ones",
          captured && exact_reads && fixture.component_reads[0] == 1 && fixture.component_reads[1] == 1);
    Fixture x87_only;
    x87_only.user = 1;
    x87_only.supervisor = 0;
    Check(state, "XSTATE capture permits a capability set containing only the legacy x87 state",
          Capture(x87_only, caps) && caps.user_supported == 1);
    const auto context_free = [](void*, u32 leaf, u32 subleaf, CpuidResult& value) {
        value = {};
        if (leaf == 0 && subleaf == 0) { value.eax = 0xD; return true; }
        if (leaf == 0xD && subleaf == 0) { value.eax = 1; return true; }
        return leaf == 0xD && subleaf == 1;
    };
    Check(state, "a physical CPUID adapter may use a null callback context",
          CaptureXstateCapabilities(context_free, nullptr, caps) == XstateStatus::Success && caps.ready);
}

void CheckLayouts(TestState& state) {
    Fixture fixture;
    XstateCapabilities caps{};
    const bool captured = Capture(fixture, caps);
    struct Case { u64 xcr0, xss; u32 standard, compacted; };
    constexpr Case cases[] = {
        {1, 0x900, 576, 720}, {3, 0x900, 576, 720},
        {7, 0x900, 832, 976}, {0x207, 0x900, 2696, 984},
        {1, 0x19900, 576, 1584}, {3, 0x19900, 576, 1584},
        {7, 0x19900, 832, 1840}, {0x207, 0x19900, 2696, 1840},
        {1, 0, 576, 576}, {3, 0, 576, 576}, {0x207, 0, 2696, 840}, {5, 0, 832, 832},
    };
    for (const auto& test : cases) {
        XstateLayout layout{1, 2};
        const auto status = ComputeXstateLayout(caps, test.xcr0, test.xss, layout);
        Check(state, "XSTATE computes standard holes and ordered compacted alignment for each selector",
              captured && status == XstateStatus::Success && layout.standard_bytes == test.standard &&
                  layout.compacted_bytes == test.compacted,
              std::to_string(test.xcr0) + "/" + std::to_string(test.xss));
    }
    Fixture high;
    high.user |= 1ULL << 40;
    high.supervisor |= 1ULL << 62;
    high.components[40] = {48, 4096, 2, 0};
    high.components[62] = {33, 0, 3, 0};
    XstateLayout layout{};
    Check(state, "XSTATE joins high CPUID mask halves and sizes component 62 without shifting past its array",
          Capture(high, caps) && caps.user_supported == high.user && caps.supervisor_supported == high.supervisor &&
              ComputeXstateLayout(caps, 1 | (1ULL << 40), 1ULL << 62, layout) == XstateStatus::Success &&
              layout.standard_bytes == 4144 && layout.compacted_bytes == 673);
    Fixture large;
    large.user = 7;
    large.components[2] = {4096, 576, 0, 0};
    Check(state, "XSTATE layout calculation has no caller-specific 4096-byte capacity limit",
          Capture(large, caps) && ComputeXstateLayout(caps, 7, 0, layout) == XstateStatus::Success &&
              layout.standard_bytes == 4672 && layout.compacted_bytes == 4672);
    Fixture unordered;
    unordered.components[2].ebx = 2000;
    unordered.components[9].ebx = 576;
    Check(state, "standard XSTATE extent uses the largest component end rather than component index order",
          Capture(unordered, caps) && ComputeXstateLayout(caps, 0x207, 0, layout) == XstateStatus::Success &&
              layout.standard_bytes == 2256 && layout.compacted_bytes == 840);
}

void CheckCaptureFailures(TestState& state) {
    XstateCapabilities caps{};
    caps.ready = true;
    caps.user_supported = 7;
    Check(state, "a missing XSTATE CPUID callback clears the previous published capability data",
          CaptureXstateCapabilities(nullptr, nullptr, caps) == XstateStatus::InvalidInput && IsEmpty(caps));
    for (const auto& location : std::array<std::array<u32, 2>, 4>{{{0, 0}, {0xD, 0}, {0xD, 1}, {0xD, 12}}}) {
        Fixture unreadable;
        unreadable.failed_leaf = location[0]; unreadable.failed_subleaf = location[1];
        caps.ready = true; caps.user_supported = 7;
        Check(state, "a failed CPUID read cannot publish a partial XSTATE capture",
              CaptureXstateCapabilities(Fixture::Read, &unreadable, caps) == XstateStatus::Unavailable && IsEmpty(caps));
    }
    Fixture unavailable;
    unavailable.maximum_leaf = 0xC;
    Check(state, "CPUID without leaf D leaves XSTATE capability unavailable",
          CaptureXstateCapabilities(Fixture::Read, &unavailable, caps) == XstateStatus::Unavailable &&
              IsEmpty(caps) && unavailable.component_reads[0] == 0);
    for (u32 invalid = 0; invalid < 10; ++invalid) {
        Fixture malformed;
        switch (invalid) {
            case 0: malformed.supervisor |= 4; break;
            case 1: malformed.user |= 1ULL << 63; break;
            case 2: malformed.supervisor |= 1ULL << 63; break;
            case 3: malformed.components[2].eax = 0; break;
            case 4: malformed.components[12].eax = 0; break;
            case 5: malformed.components[2].ecx |= 1; break;
            case 6: malformed.components[12].ecx = 0; break;
            case 7: malformed.components[9].ebx = 575; break;
            case 8: malformed.components[9].ebx = ~u32{0} - 3; break;
            case 9: malformed.user &= ~1ULL; break;
        }
        caps.ready = true; caps.user_supported = 7;
        Check(state, "contradictory XSTATE component metadata cannot publish a ready capability set",
              CaptureXstateCapabilities(Fixture::Read, &malformed, caps) == XstateStatus::InvalidCpuid && IsEmpty(caps),
              std::to_string(invalid));
    }
    Fixture legacy_supervisor;
    legacy_supervisor.user = 1;
    legacy_supervisor.supervisor = 2;
    Check(state, "legacy SSE state cannot be enumerated as an XSS component",
          CaptureXstateCapabilities(Fixture::Read, &legacy_supervisor, caps) == XstateStatus::InvalidCpuid && IsEmpty(caps));
}

void CheckComputeFailures(TestState& state) {
    Fixture fixture;
    XstateCapabilities caps{};
    const bool captured = Capture(fixture, caps);
    XstateLayout layout{111, 222};
    XstateCapabilities unavailable{};
    Check(state, "an unpublished XSTATE capability set cannot produce a layout",
          ComputeXstateLayout(unavailable, 7, 0x900, layout) == XstateStatus::Unavailable &&
              layout.standard_bytes == 0 && layout.compacted_bytes == 0);
    constexpr std::array<std::array<u64, 2>, 6> invalid{{{0, 0}, {2, 0}, {7 | (1ULL << 33), 0},
        {7, 1ULL << 33}, {7, 4}, {1ULL << 63, 0}}};
    for (const auto& selection : invalid) {
        layout = {111, 222};
        Check(state, "unsupported or x87-free XSTATE selectors clear both layout sizes",
              captured && ComputeXstateLayout(caps, selection[0], selection[1], layout) ==
                  XstateStatus::UnsupportedSelection && layout.standard_bytes == 0 && layout.compacted_bytes == 0);
    }
    for (u32 invalid_metadata = 0; invalid_metadata < 7; ++invalid_metadata) {
        auto malformed = caps;
        switch (invalid_metadata) {
            case 0: malformed.components[2].flags = 1; break;
            case 1: malformed.components[2].size = 0; break;
            case 2: malformed.components[2].standard_offset = 575; break;
            case 3: malformed.components[2].standard_offset = ~u32{0}; break;
            case 4: malformed.supervisor_supported |= 4; break;
            case 5: malformed.user_supported |= 1ULL << 63; break;
            case 6: malformed.user_supported &= ~1ULL; break;
        }
        layout = {111, 222};
        Check(state, "malformed ready XSTATE metadata cannot produce a layout or retain stale sizes",
              captured && ComputeXstateLayout(malformed, 7, 0, layout) == XstateStatus::InvalidCpuid &&
                  layout.standard_bytes == 0 && layout.compacted_bytes == 0, std::to_string(invalid_metadata));
    }
    Fixture huge;
    huge.user = 7; huge.supervisor = 1ULL << 8;
    huge.components[2] = {~u32{0} - 576, 576, 0, 0};
    huge.components[8] = {1, 0, 1, 0};
    const bool huge_captured = Capture(huge, caps);
    Check(state, "an exactly representable u32 XSTATE size is accepted",
          huge_captured && ComputeXstateLayout(caps, 7, 0, layout) == XstateStatus::Success &&
              layout.standard_bytes == ~u32{0} && layout.compacted_bytes == ~u32{0});
    layout = {111, 222};
    Check(state, "a compacted component addition overflowing u32 clears the result",
          huge_captured && ComputeXstateLayout(caps, 7, 1ULL << 8, layout) == XstateStatus::CapacityExceeded &&
              layout.standard_bytes == 0 && layout.compacted_bytes == 0);
    caps.components[8].flags |= 2;
    layout = {111, 222};
    Check(state, "compacted 64-byte alignment cannot wrap a u32 layout size",
          huge_captured && ComputeXstateLayout(caps, 7, 1ULL << 8, layout) == XstateStatus::CapacityExceeded &&
              layout.standard_bytes == 0 && layout.compacted_bytes == 0);
}

void CheckCompatibility(TestState& state) {
    Fixture fixture;
    XstateCapabilities first{}, second{};
    const bool captured = Capture(fixture, first);
    second = first;
    Check(state, "identical selected XSTATE component layouts are compatible",
          captured && AreXstateLayoutsCompatible(first, second, 7, 0x900));
    second.components[8].size += 8;
    second.components[11].size -= 8;
    XstateLayout left{}, right{};
    Check(state, "equal total XSTATE sizes cannot hide different selected component sizes",
          captured && ComputeXstateLayout(first, 7, 0x900, left) == XstateStatus::Success &&
              ComputeXstateLayout(second, 7, 0x900, right) == XstateStatus::Success &&
              left.standard_bytes == right.standard_bytes && left.compacted_bytes == right.compacted_bytes &&
              !AreXstateLayoutsCompatible(first, second, 7, 0x900));
    second = first;
    second.components[2].standard_offset += 64;
    Check(state, "equal maximum standard sizes cannot hide a moved selected user component",
          captured && ComputeXstateLayout(first, 0x207, 0, left) == XstateStatus::Success &&
              ComputeXstateLayout(second, 0x207, 0, right) == XstateStatus::Success &&
              left.standard_bytes == right.standard_bytes && left.compacted_bytes == right.compacted_bytes &&
              !AreXstateLayoutsCompatible(first, second, 0x207, 0));
    second = first;
    second.components[2].flags |= 2;
    Check(state, "selected XSTATE alignment requirements must agree even when existing offsets are aligned",
          captured && !AreXstateLayoutsCompatible(first, second, 7, 0x900));
    second = first;
    second.components[12].size += 8;
    second.components[8].standard_offset = 12345;
    second.components[2].flags |= 4;
    Check(state, "unselected sizes supervisor standard offsets and XFD flags do not change selected layout compatibility",
          captured && AreXstateLayoutsCompatible(first, second, 7, 0x900));
    second.ready = false;
    Check(state, "unavailable or unsupported XSTATE selections cannot compare as compatible",
          captured && !AreXstateLayoutsCompatible(first, second, 7, 0x900) &&
              !AreXstateLayoutsCompatible(first, first, 1ULL << 33, 0));
}
}  // namespace

void RunNativeXstateLayoutContract(TestState& state) {
    CheckCapture(state);
    CheckLayouts(state);
    CheckCaptureFailures(state);
    CheckComputeFailures(state);
    CheckCompatibility(state);
}
}  // namespace knhv_tests
