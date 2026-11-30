#include "test_support.h"
#include "knhv_native_call.h"
#include <array>

extern "C" knhv::u64 HvTestNativeCallLayout(knhv::u64 rsp, knhv::u32 bits, knhv::u64* output);
extern "C" void HvTestNativeCallOwnedWrites(knhv::u64* base, const knhv::u64* values, knhv::u64* output);

namespace knhv_tests {
namespace {
using namespace knhv;
bool Empty(const NativeCallLayout& layout) {
    return layout.stack_base == 0 && layout.iret_frame == 0 && layout.spill == 0 && layout.used_end == 0 &&
        layout.caller_return == 0 && layout.mapping_end == 0 && layout.return_rsp == 0;
}

void CheckLayout(TestState& test) {
    struct Case { u64 rsp; u32 bits; bool valid; };
    constexpr Case cases[] = {
        {0xFFFF800000001008ULL, 48, true}, {0xFFFF800000000008ULL, 48, true},
        {0xFFFFFFFFFFFFFDE8ULL, 48, true}, {0xFF00000000000008ULL, 57, true},
        {0xFFFF800000000FF8ULL, 48, true}, {0xFFFF800000000DF8ULL, 48, true},
        {0, 48, false}, {8, 48, false}, {0x1008, 48, false}, {0x7FFFFFFFFFF8, 48, false},
        {0xFFFF000000001008ULL, 48, false}, {0xFE00000000001008ULL, 57, false},
        {0xFFFF800000001000ULL, 48, false}, {0xFFFF800000001001ULL, 48, false},
        {0xFFFFFFFFFFFFFDF8ULL, 48, false}, {0xFFFFFFFFFFFFFFF8ULL, 57, false},
        {0xFFFF800000001008ULL, 0, false}, {0xFFFF800000001008ULL, 47, false},
        {0xFFFF800000001008ULL, 49, false}, {0xFFFF800000001008ULL, 56, false},
        {0xFFFF800000001008ULL, 58, false}, {0xFFFF800000001008ULL, 64, false}
    };
    for (const auto& item : cases) {
        NativeCallLayout layout{1, 2, 3, 4, 5, 6};
        std::array<u64, 7> actual{};
        actual.fill(~0ULL);
        const bool built = BuildNativeCallLayout(item.rsp, item.bits, layout);
        const bool assembled = HvTestNativeCallLayout(item.rsp, item.bits, actual.data()) != 0;
        const std::array<u64, 7> expected = item.valid ? std::array<u64, 7>{layout.iret_frame, layout.spill,
            layout.caller_return, layout.mapping_end, layout.used_end, layout.spill, layout.return_rsp} : std::array<u64, 7>{};
        Check(test, "the real ASM and C++ call layout agree on canonical ranges alignment overflow and cleared failures",
            built == item.valid && assembled == item.valid && actual == expected && (item.valid || Empty(layout)),
            std::to_string(item.rsp) + ":" + std::to_string(item.bits));
        if (item.valid) Check(test, "the return frame and spill belong to the allocated call frame and precede the read-only caller slot",
            layout.stack_base == item.rsp && layout.iret_frame == item.rsp + 0x40 && layout.spill == layout.iret_frame + 0x28 &&
            layout.used_end == layout.spill + 0x100 && layout.used_end <= layout.caller_return &&
            layout.caller_return == item.rsp + 0x200 && layout.mapping_end == layout.caller_return + sizeof(u64) &&
            layout.return_rsp == item.rsp + 0x10 && layout.return_rsp < layout.iret_frame);
    }
}

void CheckProducer(TestState& test) {
    struct Case { u64 rip, next; u32 length; u64 expected_rip, expected_next; bool valid; };
    constexpr Case cases[] = {
        {0x1000, 0x1003, 3, 0x1000, 0x1003, true},
        {0x1001, 0x1003, 3, 0x1000, 0x1003, false}, {0x1000, 0x1004, 3, 0x1000, 0x1003, false},
        {0x1000, 0x1003, 0, 0x1000, 0x1003, false}, {0x1000, 0x1003, 2, 0x1000, 0x1003, false},
        {0, 3, 3, 0, 3, false}, {0x1000, 0x1003, 3, 0x1000, 0x1004, false},
        {~0ULL - 1, 1, 3, ~0ULL - 1, 1, false}
    };
    for (const auto& item : cases)
        Check(test, "a fixed stack allocation requires the exact VMCALL instruction length and continuation producer",
            IsNativeCallSource(item.rip, item.next, item.length, item.expected_rip, item.expected_next) == item.valid,
            std::to_string(item.rip) + ":" + std::to_string(item.length));
}

void CheckOwnedWrites(TestState& test) {
    constexpr u64 canary = 0xA55A5AA55AA55AA5ULL, fill = 0x123456789ABCDEF0ULL;
    alignas(16) std::array<u64, 192> storage{};
    storage.fill(canary);
    auto* base = reinterpret_cast<u64*>(reinterpret_cast<u8*>(storage.data()) + 0x108);
    const auto guest_rsp = reinterpret_cast<u64>(base);
    auto* caller = reinterpret_cast<u64*>(guest_rsp + kNativeCallStackBytes);
    caller[0] = 0x123456789;
    for (u32 index = 1; index <= 4; ++index) caller[index] = 0xCA110000ULL + index;
    const auto before = storage;
    const std::array<u64, 4> values{0x200003, 0x10, 0x202, 0};
    std::array<u64, 3> output{};
    HvTestNativeCallOwnedWrites(base, values.data(), output.data());
    const auto* frame = reinterpret_cast<const u64*>(guest_rsp + kNativeCallFrameOffset);
    const auto* spill = reinterpret_cast<const u64*>(guest_rsp + kNativeCallSpillOffset);
    bool outside_unchanged = true, spill_complete = true;
    for (u32 index = 0; index < storage.size(); ++index) {
        const auto address = reinterpret_cast<u64>(&storage[index]);
        if (address < reinterpret_cast<u64>(frame) || address >= guest_rsp + kNativeCallUsedEnd)
            outside_unchanged &= storage[index] == before[index];
    }
    for (u32 index = 0; index < kNativeCallSpillBytes / sizeof(u64); ++index) spill_complete &= spill[index] == fill;
    Check(test, "the production frame stores and relocated spill remain inside the owned allocation with caller and home canaries intact",
        outside_unchanged && spill_complete && frame[0] == values[0] && frame[1] == values[1] && frame[2] == values[2] &&
        frame[3] == guest_rsp + 0x10 && frame[4] == values[3] && output[0] == reinterpret_cast<u64>(frame) &&
        output[1] == reinterpret_cast<u64>(spill) && output[2] == guest_rsp + 0x10);
    bool far_frame_preserved = true;
    for (u32 index = 0; index < 5; ++index)
        far_frame_preserved &= base[index] == before[(reinterpret_cast<u64>(base) -
            reinterpret_cast<u64>(storage.data())) / sizeof(u64) + index];
    Check(test, "native packet stores preserve all five real far CALL machine-frame words",
        far_frame_preserved && kNativeCallFrameOffset >= 5 * sizeof(u64));
}

void CheckWiring(const fs::path& root, TestState& test) {
    const auto assembly = ReadText(root / "src/asm/vmx_entry.asm", test);
    Check(test, "native restore derives positive owned offsets before any frame stores and rebuilds the spill from the low frame",
        ContainsInOrder(assembly, {"restoreRing0:", "NATIVE_CALL_DERIVE_AREAS", "NATIVE_CALL_WRITE_IRET"}) &&
        Contains(assembly, "NATIVE_CALL_SPILL_FROM_FRAME r11, rsp") && !Contains(assembly, "[rsp - 100h]"));
    const auto marker = ReadText(root / "src/vmx/native_teardown.cpp", test);
    const auto identity = marker.substr(0, marker.find("bool ExecutionReady"));
    Check(test, "both host-memory configurations enforce the call layout producer and real guest RSP inside common marker identity",
        Contains(identity, "BuildNativeCallLayout") && Contains(identity, "IsNativeCallSource") &&
        Contains(identity, "VmReadChecked(GUEST_RSP") && !Contains(identity, "if constexpr"));
}
}  // namespace
void RunNativeCallLayoutContract(const fs::path& root, TestState& test) {
    CheckLayout(test); CheckProducer(test); CheckOwnedWrites(test); CheckWiring(root, test);
}
}  // namespace knhv_tests
