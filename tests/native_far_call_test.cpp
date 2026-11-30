#include "test_support.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace knhv_tests {
namespace {
struct Observation {
    std::array<DWORD64, 24> words{};
};
extern "C" DWORD64 HvTestNativeFarRetfq(Observation*, DWORD64, DWORD64, DWORD64);
extern "C" DWORD64 HvTestNativeFarIretq(Observation*, DWORD64, DWORD64, DWORD64);
extern "C" DWORD64 HvTestNativeFarAbi(Observation*, DWORD64);
extern "C" unsigned char HvTestNativeFarRetAlloc, HvTestNativeFarRetFlags;
extern "C" unsigned char HvTestNativeFarRetContinue, HvTestNativeFarRetAdd;
extern "C" unsigned char HvTestNativeFarRetReturn, HvTestNativeFarRetEntry;
extern "C" unsigned char HvTestNativeFarRetBodyReturn, HvTestNativeFarRetBody;
extern "C" unsigned char HvTestNativeFarIretAlloc, HvTestNativeFarIretFlags;
extern "C" unsigned char HvTestNativeFarIretContinue, HvTestNativeFarIretAdd;
extern "C" unsigned char HvTestNativeFarIretReturn, HvTestNativeFarIretEntry;
extern "C" unsigned char HvTestNativeFarIretBodyReturn, HvTestNativeFarIretBody;

using Transfer = DWORD64 (*)(Observation*, DWORD64, DWORD64, DWORD64);
struct Case {
    Transfer transfer;
    std::array<unsigned char*, 8> labels;
};
const std::array<Case, 2> kCases{{
    {HvTestNativeFarRetfq, {&HvTestNativeFarRetAlloc, &HvTestNativeFarRetFlags,
        &HvTestNativeFarRetContinue, &HvTestNativeFarRetAdd, &HvTestNativeFarRetReturn,
        &HvTestNativeFarRetEntry, &HvTestNativeFarRetBodyReturn, &HvTestNativeFarRetBody}},
    {HvTestNativeFarIretq, {&HvTestNativeFarIretAlloc, &HvTestNativeFarIretFlags,
        &HvTestNativeFarIretContinue, &HvTestNativeFarIretAdd, &HvTestNativeFarIretReturn,
        &HvTestNativeFarIretEntry, &HvTestNativeFarIretBodyReturn, &HvTestNativeFarIretBody}}
}};

DWORD Execute(Transfer transfer, Observation* observed, DWORD64* result) {
    __try {
        *result = transfer(observed, 0x22, 0x88, 0x99);
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
}

CONTEXT Context(DWORD64 pc, DWORD64 rsp) {
    CONTEXT context{};
    context.ContextFlags = CONTEXT_FULL;
    context.Rip = pc; context.Rsp = rsp;
    context.Rbx = 0x1111; context.Rbp = 0x2222;
    context.Rsi = 0x3333; context.Rdi = 0x4444;
    context.R12 = 0x5555; context.R13 = 0x6666;
    context.R14 = 0x7777; context.R15 = 0x8888;
    return context;
}

bool NonvolatileIntact(const CONTEXT& context) {
    return context.Rbx == 0x1111 && context.Rbp == 0x2222 &&
        context.Rsi == 0x3333 && context.Rdi == 0x4444 &&
        context.R12 == 0x5555 && context.R13 == 0x6666 &&
        context.R14 == 0x7777 && context.R15 == 0x8888;
}

bool Unwind(CONTEXT& context) {
    DWORD64 image_base = 0, establisher = 0;
    PVOID handler_data = nullptr;
    const auto function = RtlLookupFunctionEntry(context.Rip, &image_base, nullptr);
    if (function == nullptr) return false;
    (void)RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, context.Rip,
        function, &context, &handler_data, &establisher, nullptr);
    return true;
}

void CheckMetadata(TestState& state, const Case& entry) {
    DWORD64 image_base = 0, body_base = 0;
    const auto outer = RtlLookupFunctionEntry(
        reinterpret_cast<DWORD64>(entry.transfer), &image_base, nullptr);
    const auto body = RtlLookupFunctionEntry(
        reinterpret_cast<DWORD64>(entry.labels[5]), &body_base, nullptr);
    const bool found = outer != nullptr && body != nullptr && image_base == body_base;
    Check(state, "the outer and far body have distinct nonoverlapping function ranges",
        found && outer != body && outer->EndAddress <= body->BeginAddress);
    if (!found) return;
    const auto* unwind = reinterpret_cast<const unsigned char*>(body_base + body->UnwindData);
    Check(state, "the actual first far entry is covered by the no-error-code machine frame",
        (unwind[0] & 7U) == 1 && unwind[2] == 1 &&
        (unwind[5] & 15U) == 10 && (unwind[5] >> 4U) == 0 &&
        body_base + body->BeginAddress + unwind[1] <=
            reinterpret_cast<DWORD64>(entry.labels[5]));
    const std::array<unsigned char, 4> endbr{0xF3, 0x0F, 0x1E, 0xFA};
    Check(state, "the true far destination starts with ENDBR64",
        std::memcmp(entry.labels[5], endbr.data(), endbr.size()) == 0);
    const std::array<unsigned char, 5> call{0x48, 0xFF, 0x5C, 0x24, 0x20};
    Check(state, "the executed transfer is a real 64-bit far memory CALL",
        std::memcmp(entry.labels[2] - call.size(), call.data(), call.size()) == 0);
}

void CheckUnwind(TestState& state, const Case& entry) {
    alignas(16) std::array<DWORD64, 192> stack{};
    const auto e = reinterpret_cast<DWORD64>(stack.data()) + 0x408;
    const auto p = e - 0x1F0;
    const auto b = e - 0x200;
    constexpr DWORD64 caller = 0x123456789;
    *reinterpret_cast<DWORD64*>(e) = caller;
    auto* frame = reinterpret_cast<DWORD64*>(b);
    frame[0] = reinterpret_cast<DWORD64>(entry.labels[2]);
    frame[1] = 0x33; frame[2] = 0x202; frame[3] = p; frame[4] = 0x2B;
    const std::array<std::pair<DWORD64, DWORD64>, 7> points{{
        {reinterpret_cast<DWORD64>(entry.transfer), e},
        {reinterpret_cast<DWORD64>(entry.labels[0]), e - 0x1E8},
        {reinterpret_cast<DWORD64>(entry.labels[1]), p},
        {reinterpret_cast<DWORD64>(entry.labels[2]) - 5, p},
        {reinterpret_cast<DWORD64>(entry.labels[2]), p},
        {reinterpret_cast<DWORD64>(entry.labels[3]), p},
        {reinterpret_cast<DWORD64>(entry.labels[4]), e}
    }};
    for (const auto& [pc, rsp] : points) {
        auto context = Context(pc, rsp);
        Check(state, "Windows unwinds each outer stack transition and epilogue to its near caller",
            Unwind(context) && context.Rip == caller && context.Rsp == e + 8 &&
            NonvolatileIntact(context));
    }
    for (const auto pc : {entry.labels[5], entry.labels[5] + 4, entry.labels[6]}) {
        auto context = Context(reinterpret_cast<DWORD64>(pc), b);
        const bool first = Unwind(context);
        Check(state, "the far body first instruction and return unwind to farReturn and pre-far RSP",
            first && context.Rip == frame[0] && context.Rsp == p && NonvolatileIntact(context));
        Check(state, "two real Windows unwind steps cross the far and near return boundaries",
            first && Unwind(context) && context.Rip == caller && context.Rsp == e + 8 &&
            NonvolatileIntact(context));
    }
    Check(state, "virtual unwinding leaves the real five-word frame unchanged",
        frame[0] == reinterpret_cast<DWORD64>(entry.labels[2]) && frame[1] == 0x33 &&
        frame[2] == 0x202 && frame[3] == p && frame[4] == 0x2B);
}
}

void RunNativeFarCallContract(TestState& state) {
    for (std::size_t index = 0; index < kCases.size(); ++index) {
        const auto& entry = kCases[index];
        Observation observed{};
        DWORD64 result = 0;
        const auto exception = Execute(entry.transfer, &observed, &result);
        Check(state, "same-CS far CALL and its requested hardware return execute without an exception",
              exception == 0, std::to_string(exception));
        Check(state, "the real far transfer returns through the requested continuation",
              exception == 0 && result == 1);
        Check(state, "the real far body records its physical stack boundary",
              observed.words[2] != 0);
        Check(state, "the real five-word frame binds E P B and the return continuation",
            observed.words[1] == observed.words[0] - 0x1F0 &&
            observed.words[2] == observed.words[0] - 0x200 &&
            observed.words[3] == observed.words[1] &&
            observed.words[5] == reinterpret_cast<DWORD64>(entry.labels[2]) &&
            observed.words[8] == observed.words[1] && observed.words[6] == 0x33 &&
            observed.words[9] == 0x2B && observed.words[15] == index + 1);
        const auto flags = observed.words[7];
        Check(state, "the shared far operand setup preserves captured source condition flags",
            observed.words[16] == (((flags & 0xD5) | 2) << 8 | ((flags >> 11) & 1)));
        Check(state, "far entry preserves input argument registers and both owned stack guards",
            observed.words[10] == 0x22 && observed.words[11] == 0x88 &&
            observed.words[12] == 0x99 && observed.words[13] == 0xA1B2C3D4E5F60718ULL &&
            observed.words[14] == 0x192837465A6B7C8DULL);
        Observation abi{};
        Check(state, "both hardware return paths preserve all nonvolatile GPRs and XMM6 through XMM15",
            HvTestNativeFarAbi(&abi, index) == 1);
        CheckMetadata(state, entry);
        CheckUnwind(state, entry);
    }
}
}  // namespace knhv_tests
