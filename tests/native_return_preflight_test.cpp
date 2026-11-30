#include "test_support.h"
#include <array>
#include <algorithm>

namespace knhv_tests {
namespace {
struct Model {
    std::array<DWORD64, 48> words{};
};
extern "C" DWORD64 HvTestReturnPreflight(Model*);
extern "C" unsigned char HvTestPreflightTarget;
extern "C" unsigned char HvTestPreflightInstruction, HvTestPreflightContinuation;
extern "C" unsigned char HvTestPreflightRejected, HvTestPreflightPrepared;
extern "C" unsigned char HvTestPreflightFirstStore, HvTestPreflightTimestampDone;
extern "C" unsigned char HvTestPreflightAllocated, HvTestPreflightFlags;
extern "C" unsigned char HvTestPreflightFarReturn;

constexpr DWORD64 kGuard = 0xA55A123456789ABCULL;
struct Guarded {
    DWORD64 before = kGuard;
    Model model{};
    DWORD64 after = kGuard;
};

DWORD Execute(Model* model, DWORD64* result) {
    __try {
        *result = HvTestReturnPreflight(model);
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
}

bool Unwind(CONTEXT& context) {
    DWORD64 base = 0, establisher = 0;
    PVOID handler = nullptr;
    const auto function = RtlLookupFunctionEntry(context.Rip, &base, nullptr);
    if (function == nullptr) return false;
    (void)RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, context.Rip, function,
        &context, &handler, &establisher, nullptr);
    return true;
}

void CheckUnwind(TestState& state) {
    alignas(16) std::array<DWORD64, 160> stack{};
    const auto e = reinterpret_cast<DWORD64>(stack.data()) + 0x308;
    constexpr DWORD64 caller = 0x123456789;
    *reinterpret_cast<DWORD64*>(e) = caller;
    const std::array<std::pair<unsigned char*, DWORD64>, 10> points{{
        {&HvTestPreflightTarget, e}, {&HvTestPreflightInstruction, e},
        {&HvTestPreflightContinuation, e}, {&HvTestPreflightRejected, e},
        {&HvTestPreflightPrepared, e}, {&HvTestPreflightFirstStore, e},
        {&HvTestPreflightTimestampDone, e - 8},
        {&HvTestPreflightAllocated, e - 0x1F0},
        {&HvTestPreflightFlags, e - 0x1F8},
        {&HvTestPreflightFarReturn, e - 0x1F8}
    }};
    for (const auto& [pc, rsp] : points) {
        CONTEXT context{};
        context.ContextFlags = CONTEXT_FULL;
        context.Rip = reinterpret_cast<DWORD64>(pc); context.Rsp = rsp;
        context.Rbx = 0x1111; context.R12 = 0x1212; context.R15 = 0x1515;
        Check(state, "Windows unwinds the untouched rejection stack and each accepted allocation",
            Unwind(context) && context.Rip == caller && context.Rsp == e + 8 &&
            context.Rbx == 0x1111 && context.R12 == 0x1212 && context.R15 == 0x1515);
    }
}

void CheckCase(TestState& state, DWORD64 decision,
               const std::array<DWORD64, 4>& pages) {
    Guarded guarded{};
    auto& model = guarded.model;
    model.words[0] = decision;
    std::copy(pages.begin(), pages.end(), model.words.begin() + 1);
    std::fill(model.words.begin() + 28, model.words.end(), kGuard);
    DWORD64 result = 0;
    const auto exception = Execute(&model, &result);
    const bool prepared = decision == 1;
    Check(state, "the shared preflight executes without privileged user-mode instructions",
        exception == 0, std::to_string(exception));
    Check(state, "only the exact prepared receipt enters the real far-call path",
        result == (prepared ? 1ULL : 0ULL) && model.words[9] == (prepared ? 1ULL : 0ULL) &&
        model.words[10] == (prepared ? 0ULL : 1ULL));
    Check(state, "preflight uses the private command with the original magic and zero arguments",
        model.words[5] == 1 && model.words[13] == 0x13371337 &&
        model.words[14] == 0xDEADBEF0 && model.words[15] == 0 && model.words[16] == 0);
    Check(state, "both near and far returns preserve nonvolatile GPR and vector registers",
        model.words[22] == 1 && model.words[11] == model.words[12]);
    Check(state, "preflight and flush backends remain inside their caller-owned model",
        guarded.before == kGuard && guarded.after == kGuard &&
        std::all_of(model.words.begin() + 28, model.words.end(),
            [](DWORD64 value) { return value == kGuard; }));
    if (!prepared) {
        Check(state, "rejection returns through the original near frame before any flush or stack write",
            model.words[6] == 0 && model.words[7] == 1 && model.words[8] == 0 &&
            model.words[9] == 0 && model.words[21] == 0);
        return;
    }
    std::array<DWORD64, 4> expected{};
    std::size_t count = 0;
    for (const auto page : pages) {
        if (page != 0) expected[count++] = page;
    }
    Check(state, "all nonzero ordinary and shadow pages flush in returned register order",
        model.words[6] == count &&
        std::equal(expected.begin(), expected.end(), model.words.begin() + 24));
    Check(state, "the first actual stack-write timestamp follows preflight and the complete flush set",
        model.words[8] == count + 1 && model.words[7] == count + 1 && model.words[9] == 1);
    Check(state, "the far prologue receives the original unload command and zero argument registers",
        model.words[17] == 0x13371337 && model.words[18] == 0xDEADBEEF &&
        model.words[19] == 0 && model.words[20] == 0 && model.words[21] == 1);
    const auto last = pages[3];
    const DWORD64 expected_flags = (last == 0 ? 0x44ULL :
        0x04ULL | ((last >> 63) != 0 ? 0x80ULL : 0ULL)) << 8;
    Check(state, "substitute invalidation preserves the documented TEST condition flags",
        (model.words[23] & 0xC501ULL) == expected_flags);
}
}
void RunNativeReturnPreflightContract(TestState& state) {
    Model model{};
    model.words[0] = 1;
    Check(state, "a prepared preflight permits the real far-call continuation",
        HvTestReturnPreflight(&model) == 1);
    Check(state, "the shared preflight invokes its backend before accepting",
        model.words[5] == 1);
    const std::array<DWORD64, 4> all{
        0xFFFF800000010000ULL, 0xFFFF800000011000ULL,
        0xFFFF800000020000ULL, 0xFFFF800000021000ULL};
    for (unsigned int selected = 0; selected < 16; ++selected) {
        std::array<DWORD64, 4> pages{};
        for (unsigned int index = 0; index < pages.size(); ++index) {
            if ((selected & (1U << index)) != 0) pages[index] = all[index];
        }
        CheckCase(state, 1, pages);
    }
    for (const auto decision : {0ULL, 2ULL, ~0ULL}) CheckCase(state, decision, all);
    CheckUnwind(state);
}
}  // namespace knhv_tests
