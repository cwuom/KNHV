#include "test_support.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace knhv_tests {
namespace {
using Word = std::uint64_t;

struct alignas(16) Observation {
    Word mode, requested_flags, expected_flags, seen_flags;
    Word caller_rsp, frame_rsp, anchor, temporary_rsp;
    Word original_r13, returned_rsp, expected_mxcsr, seen_mxcsr;
    std::array<Word, 15> gprs;
    std::array<Word, 4> home;
    Word route;
    std::array<M128A, 10> vectors;
    std::array<unsigned char, 0x188> frame;
    alignas(16) std::array<M128A, 10> seed_vectors;
};
static_assert(sizeof(Observation) == 0x3D0);
static_assert(offsetof(Observation, gprs) == 0x60);
static_assert(offsetof(Observation, returned_rsp) == 0x48);
static_assert(offsetof(Observation, home) == 0xD8);
static_assert(offsetof(Observation, vectors) == 0x100);
static_assert(offsetof(Observation, frame) == 0x1A0);
static_assert(offsetof(Observation, seed_vectors) == 0x330);

extern "C" void HvTestNativeLaunchFrame(Observation*);
extern "C" Word HvTestNativeLaunchStatus(unsigned int);
extern "C" unsigned char HvTestLaunchFrameReady, HvTestLaunchTemporaryCall;
extern "C" unsigned char HvTestLaunchRestore, HvTestLaunchEpilog, HvTestLaunchReturn;
extern "C" unsigned char HvTestLaunchGuestEntry, HvTestLaunchGuestRestore;
extern "C" unsigned char HvTestLaunchGuestEpilog, HvTestLaunchGuestReturn;

constexpr std::array<Word, 4> kHome{
    0x1111222233334444ULL, 0x5555666677778888ULL,
    0x9999AAAABBBBCCCCULL, 0xDDDDEEEEFFFF0000ULL};
constexpr std::array<std::size_t, 15> kSlots{
    0x170, 0x168, 0x160, 0x158, 0x150, 0x148, 0x140,
    0x138, 0x130, 0x128, 0x120, 0x118, 0x110, 0x108, 0x100};

std::array<Word, 15> ExpectedGprs(const Observation& observed) {
    return {0xA1A2A3A4A5A6A7A8ULL, reinterpret_cast<Word>(&observed),
        0xD1D2D3D4D5D6D7D8ULL, 0xB1B2B3B4B5B6B7B8ULL,
        0xB5B5B5B5B5B5B5B5ULL, 0x5152535455565758ULL,
        0x6162636465666768ULL, 0x8182838485868788ULL,
        0x9192939495969798ULL, 0xA0A1A2A3A4A5A6A7ULL,
        0xB0B1B2B3B4B5B6B7ULL, 0xC0C1C2C3C4C5C6C7ULL,
        observed.original_r13, 0xE0E1E2E3E4E5E6E7ULL,
        0xF0F1F2F3F4F5F6F7ULL};
}

Word SavedWord(const Observation& observed, std::size_t offset) {
    Word value = 0;
    std::memcpy(&value, observed.frame.data() + offset, sizeof(value));
    return value;
}

DWORD Execute(Observation* observed) {
    __try {
        HvTestNativeLaunchFrame(observed);
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
}

void Seed(Observation& observed) {
    for (std::size_t index = 0; index < observed.seed_vectors.size(); ++index) {
        observed.seed_vectors[index].Low = 0xA100000000000000ULL + index;
        observed.seed_vectors[index].High =
            static_cast<LONGLONG>(0x5A00000000000000ULL + index * 17);
    }
}

void CheckBehavior(TestState& state) {
    struct alignas(16) Guarded {
        std::array<Word, 4> before;
        Observation observed;
        std::array<Word, 4> after;
    };
    constexpr Word before = 0xA5A55A5AC3C33C3CULL;
    constexpr Word after = 0x1919282837374646ULL;
    for (Word mode = 0; mode < 4; ++mode) {
        for (const Word flags : {0ULL, 1ULL, 0x40ULL, 0x41ULL,
                                0xD5ULL, 0x800ULL, 0x400ULL, 0xCD5ULL}) {
            for (const Word mxcsr : {0x3F80ULL, 0x5F80ULL}) {
                Guarded guarded{};
                guarded.before.fill(before); guarded.after.fill(after);
                auto& observed = guarded.observed;
                observed.mode = mode; observed.requested_flags = flags;
                observed.expected_mxcsr = mxcsr;
                Seed(observed);
                const auto exception = Execute(&observed);
                Check(state, "shared launch frame returns without an exception",
                    exception == 0, std::to_string(exception));
                if (exception != 0) continue;
                const auto expected = ExpectedGprs(observed);
                Check(state, "native and guest-style returns restore every original GPR",
                    observed.gprs == expected);
                Check(state, "both routes return with the exact caller stack pointer",
                    observed.returned_rsp == observed.caller_rsp &&
                    observed.frame_rsp == observed.caller_rsp - 0x190 &&
                    observed.anchor == observed.frame_rsp + 0x80 &&
                    observed.temporary_rsp == observed.frame_rsp - 0x20);
                Check(state, "the selected restore path executes with or without a temporary call area",
                    observed.route == ((mode & 1) != 0 ? 2ULL : 1ULL));
                Check(state, "the original flags survive restore including CF ZF OF and DF",
                    observed.seen_flags == observed.expected_flags &&
                    (observed.seen_flags & 0xCD5) == flags);
                Check(state, "all nonvolatile vectors and MXCSR survive deliberate clobbering",
                    observed.seen_mxcsr == mxcsr &&
                    std::memcmp(observed.vectors.data(), observed.seed_vectors.data(),
                        sizeof(observed.vectors)) == 0);
                bool slots = true;
                for (std::size_t index = 0; index < kSlots.size(); ++index)
                    slots = slots && SavedWord(observed, kSlots[index]) == expected[index];
                Check(state, "the real frame retains every original fixed register slot",
                    slots && SavedWord(observed, 0x180) == expected[4] &&
                    SavedWord(observed, 0x178) == observed.expected_flags);
                unsigned int saved_mxcsr = 0;
                std::memcpy(&saved_mxcsr, observed.frame.data() + 0xC0, sizeof(saved_mxcsr));
                Check(state, "the actual saved vectors and MXCSR use the production frame offsets",
                    saved_mxcsr == mxcsr &&
                    std::memcmp(observed.frame.data() + 0x20,
                        observed.seed_vectors.data(), sizeof(observed.seed_vectors)) == 0);
                Check(state, "return and restore preserve caller home slots and output guards",
                    observed.home == kHome &&
                    guarded.before == std::array<Word, 4>{before, before, before, before} &&
                    guarded.after == std::array<Word, 4>{after, after, after, after});
            }
        }
    }
}

bool Unwind(CONTEXT& context) {
    DWORD64 image = 0, establisher = 0;
    PVOID handler = nullptr;
    const auto function = RtlLookupFunctionEntry(context.Rip, &image, nullptr);
    if (function == nullptr) return false;
    (void)RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, context.Rip,
        function, &context, &handler, &establisher, nullptr);
    return true;
}

void SetNonvolatile(CONTEXT& context, const std::array<Word, 15>& values,
                    const Observation& observed) {
    context.Rbx = values[3]; context.Rbp = values[4];
    context.Rsi = values[5]; context.Rdi = values[6];
    context.R12 = values[11]; context.R13 = values[12];
    context.R14 = values[13]; context.R15 = values[14];
    std::memcpy(&context.Xmm6, observed.seed_vectors.data(), sizeof(observed.seed_vectors));
}

bool NonvolatileEqual(const CONTEXT& context, const std::array<Word, 15>& values,
                      const Observation& observed) {
    return context.Rbx == values[3] && context.Rbp == values[4] &&
        context.Rsi == values[5] && context.Rdi == values[6] &&
        context.R12 == values[11] && context.R13 == values[12] &&
        context.R14 == values[13] && context.R15 == values[14] &&
        std::memcmp(&context.Xmm6, observed.seed_vectors.data(),
            sizeof(observed.seed_vectors)) == 0;
}

void CheckUnwind(TestState& state) {
    Observation observed{};
    observed.expected_mxcsr = 0x3F80;
    Seed(observed);
    const auto exception = Execute(&observed);
    Check(state, "the unwind case captures a real saved frame", exception == 0);
    if (exception != 0) return;
    const auto expected = ExpectedGprs(observed);
    alignas(16) std::array<Word, 192> stack{};
    const auto e = reinterpret_cast<Word>(stack.data()) + 0x408;
    const auto l = e - 0x188;
    constexpr Word caller = 0x123456789ULL;
    std::memcpy(reinterpret_cast<void*>(l), observed.frame.data(), observed.frame.size());
    *reinterpret_cast<Word*>(e) = caller;
    struct Point { unsigned char* pc; Word rsp; bool restored; bool popped; };
    const std::array<Point, 11> points{{
        {&HvTestLaunchFrameReady, l, false, false},
        {&HvTestLaunchTemporaryCall, l - 0x20, false, false},
        {&HvTestLaunchRestore, l, false, false},
        {&HvTestLaunchRestore, l - 0x20, false, false},
        {&HvTestLaunchEpilog, l - 0x20, true, false},
        {&HvTestLaunchReturn, e, true, true},
        {&HvTestLaunchGuestEntry, l, false, false},
        {&HvTestLaunchGuestRestore, l, false, false},
        {&HvTestLaunchGuestRestore, l - 0x20, false, false},
        {&HvTestLaunchGuestEpilog, l - 0x20, true, false},
        {&HvTestLaunchGuestReturn, e, true, true}
    }};
    for (const auto& point : points) {
        CONTEXT context{}; context.ContextFlags = CONTEXT_FULL;
        if (point.restored) SetNonvolatile(context, expected, observed);
        context.Rip = reinterpret_cast<Word>(point.pc);
        context.Rsp = point.rsp;
        if (!point.popped) context.Rbp = l + 0x80;
        Check(state, "Windows unwinds the real shared frame and both return epilogues",
            Unwind(context) && context.Rip == caller && context.Rsp == e + 8 &&
            NonvolatileEqual(context, expected, observed));
    }
    DWORD64 image = 0;
    const auto function = RtlLookupFunctionEntry(
        reinterpret_cast<DWORD64>(&HvTestLaunchGuestEntry), &image, nullptr);
    const auto* metadata = function == nullptr ? nullptr :
        reinterpret_cast<const unsigned char*>(image + function->UnwindData);
    Check(state, "guest entry inherits a complete RBP frame after its synthetic prologue",
        metadata != nullptr && (metadata[0] & 7U) == 1 && metadata[3] == 0x85 &&
        image + function->BeginAddress + metadata[1] <=
            reinterpret_cast<DWORD64>(&HvTestLaunchGuestEntry));
    constexpr std::array<unsigned char, 4> endbr{0xF3, 0x0F, 0x1E, 0xFA};
    Check(state, "the real guest-style destination begins with ENDBR64",
        std::memcmp(&HvTestLaunchGuestEntry, endbr.data(), endbr.size()) == 0);
}
}  // namespace

void RunNativeLaunchFrameContract(TestState& state) {
    CheckBehavior(state);
    CheckUnwind(state);
    for (const unsigned int status : {0U, 1U, 0x40U, 0x41U})
        Check(state, "stack-free status capture returns only the original CF and ZF bits",
            HvTestNativeLaunchStatus(status) == status);
}
}  // namespace knhv_tests
