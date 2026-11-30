#include "test_support.h"
#include "knhv_native_msr_access.h"
#include <array>

namespace knhv_tests {

extern "C" knhv::u64 HvTestRootMsrFixup(knhv::u64* frame,
    const knhv::u64* registers, knhv::u64* output);
extern "C" void HvRootReadMsrInstruction();
extern "C" bool HvRootReadMsrFailure();
extern "C" bool HvTestRootMsrValue(knhv::u32 low, knhv::u32 high, knhv::u64* output);
extern "C" bool HvTestRootMsrFailure(knhv::u64* output);

namespace {

using knhv::u32;
using knhv::u64;
using FaultFrame = std::array<u64, 6>;
using Registers = std::array<u64, 15>;

FaultFrame ProbeFrame() {
    return {0, reinterpret_cast<u64>(&HvRootReadMsrInstruction), 0x10,
        0x10246, 0xFFFF900000018FF8ULL, 0x18};
}

void CheckFixup(TestState& state) {
    Registers input{}, output{};
    for (u32 index = 0; index < input.size(); ++index)
        input[index] = 0xA123000000000000ULL + index * 0x1037U;
    auto frame = ProbeFrame();
    auto expected = frame;
    expected[1] = reinterpret_cast<u64>(&HvRootReadMsrFailure);
    const auto recovered = HvTestRootMsrFixup(frame.data(), input.data(), output.data());
    Check(state, "the actual root MSR fixup accepts only its CPL0 GP0 probe instruction",
        recovered == 1 && frame == expected);
    Check(state, "recoverable root MSR faults preserve every GPR including arbitrary RAX R13 and R15",
        recovered == 1 && output == input);

    bool rejected = true;
    for (const u64 error : {1ULL, 2ULL, 0x100000000ULL, ~0ULL}) {
        frame = ProbeFrame();
        frame[0] = error;
        const auto original = frame;
        output.fill(0);
        rejected &= HvTestRootMsrFixup(frame.data(), input.data(), output.data()) == 0 &&
            frame == original && input == output;
    }
    Check(state, "nonzero root GP errors retain the original fault frame and register evidence", rejected);
    rejected = true;
    for (const u64 cpl : {1ULL, 2ULL, 3ULL}) {
        frame = ProbeFrame();
        frame[2] |= cpl;
        const auto original = frame;
        output.fill(0);
        rejected &= HvTestRootMsrFixup(frame.data(), input.data(), output.data()) == 0 &&
            frame == original && input == output;
    }
    Check(state, "the recovery whitelist never accepts a lower privilege fault", rejected);
    rejected = true;
    for (const u64 rip : {0ULL, reinterpret_cast<u64>(&HvRootReadMsrInstruction) - 1,
        reinterpret_cast<u64>(&HvRootReadMsrInstruction) + 1,
        reinterpret_cast<u64>(&HvRootReadMsrInstruction) + 2,
        reinterpret_cast<u64>(&HvRootReadMsrFailure), 0xFFFFFFFFFFFFFFFFULL}) {
        frame = ProbeFrame();
        frame[1] = rip;
        const auto original = frame;
        output.fill(0);
        rejected &= HvTestRootMsrFixup(frame.data(), input.data(), output.data()) == 0 &&
            frame == original && input == output;
    }
    Check(state, "nearby instructions and the failure continuation cannot swallow another root fault", rejected);
    frame = ProbeFrame();
    frame[2] = 0x48;
    frame[3] = 0x10303;
    frame[4] = 0xFFFFA00001000F08ULL;
    frame[5] = 0;
    expected = frame;
    expected[1] = reinterpret_cast<u64>(&HvRootReadMsrFailure);
    Check(state, "root recovery preserves IF RF TF flags and the hardware saved SS RSP without assuming selectors",
        HvTestRootMsrFixup(frame.data(), input.data(), output.data()) == 1 &&
            frame == expected && output == input);
    Check(state, "null root MSR outputs fail without executing the privileged read",
        !HvRootReadMsr(0xFFFFFFFFU, nullptr) && !HvRootReadMsr(0x38F, nullptr));
    u64 sentinel = 0xABCD0123456789EFULL;
    Check(state, "the root MSR failure continuation returns failure without publishing partial register contents",
        !HvTestRootMsrFailure(&sentinel) && sentinel == 0xABCD0123456789EFULL);
}

void CheckPublication(TestState& state) {
    struct ValueCase { u32 low; u32 high; u64 expected; };
    constexpr ValueCase cases[] = {
        {0, 0, 0}, {0xFFFFFFFFU, 0, 0xFFFFFFFFULL},
        {0, 0xFFFFFFFFU, 0xFFFFFFFF00000000ULL},
        {0x89ABCDEFU, 0x01234567U, 0x0123456789ABCDEFULL},
        {0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFFFFFFFFFULL}
    };
    bool complete = true;
    for (const auto& value : cases) {
        u64 output = 0xBADF00DULL;
        complete &= HvTestRootMsrValue(value.low, value.high, &output) && output == value.expected;
    }
    Check(state, "the production root MSR success tail publishes the complete EDX EAX value including zero", complete);
}

}  // namespace

void RunNativeRootMsrContract(const fs::path& root, TestState& state) {
    CheckFixup(state);
    CheckPublication(state);
    const auto entry = ReadText(root / "src/asm/vmx_entry.asm", state);
    const auto backend = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    Check(state, "root GP probes recover before the fatal path consumes the interrupted registers",
        ContainsInOrder(entry, {"HvHostException13 proc", "NATIVE_RECOVER_ROOT_RDMSR",
            "push 13", "jmp HvHostExceptionCommon", "add rsp, 8", "iretq", "HvHostException13 endp"}));
    Check(state, "live nested PERF reads use the private root exception mechanism instead of Windows SEH",
        Contains(backend, "return HvRootReadMsr(msr, &value);") &&
            !Contains(backend, "__try") && !Contains(backend, "__except"));
    Check(state, "root fatal evidence reads the saved pre-alignment RSP instead of its stack slot address",
        ContainsInOrder(entry, {"mov rax, qword ptr [rsp + 28h]",
            "mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_RSP], rax"}) &&
            !Contains(entry, "lea rax, [rsp + 28h]"));
}

}  // namespace knhv_tests
