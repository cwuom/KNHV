#include "test_support.h"
#include "knhv_native_return_proof.h"
#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kPreflight = 0xFFFF800000004000ULL, kUnload = 0xFFFF800000005000ULL;
struct Fixture {
    NativeReturnProof proof{};
    NativeReturnProofBinding binding{0xFFFF800000001000ULL, 0xFFFF800000002000ULL,
        0x3000, 5, 9, 17, 2};
    NativeReturnProofSnapshot before{}, after{};
    explicit Fixture(bool shadow = true) {
        before.rip = kPreflight; before.rsp = 0xFFFF800000008008ULL;
        before.ssp = shadow ? 0xFFFF800000009008ULL : 0;
        before.cr0 = 0x80010033; before.cr3 = 0x1001; before.cr4 = 0x820020;
        before.efer = 0xD01; before.pat = 0x0007040600070406ULL;
        before.s_cet = shadow ? 1 : 0; before.cs = 0x10; before.ss = 0x18;
        before.rflags = 2; before.exit_count = 40; before.shadow_stack = shadow;
        after = before; after.rip = kUnload; after.rsp -= kNativeCallStackBytes;
        if (shadow) after.ssp -= 24;
        after.exit_count = 41;
    }
    bool Prepare() { return PrepareNativeReturnProof(proof, binding, before, kPreflight); }
    bool Ready() const { return IsNativeReturnProofReady(proof, binding, after, kUnload); }
};

template <typename T> auto Bytes(const T& value) {
    std::array<unsigned char, sizeof(T)> result{};
    std::memcpy(result.data(), &value, sizeof(value));
    return result;
}

void CheckLifecycle(TestState& test) {
    for (const bool shadow : {false, true}) {
        Fixture f(shadow);
        Check(test, "only a prepared ordinary or shadow source authorizes its real far body", f.Prepare() && f.Ready());
        const auto prepared = Bytes(f.proof);
        Check(test, "an unconsumed preflight cannot be silently overwritten", !f.Prepare() && Bytes(f.proof) == prepared);
        Check(test, "an unconsumed preflight reports the occupied phase",
            NativeReturnProofRejections(f.proof, f.binding, f.before, kPreflight) == NativeReturnProofRejectPhase);
        ObserveNativeReturnProof(f.proof, f.after.exit_count, 18, kUnload, kUnload);
        Check(test, "the immediate real unload exit retains its prepared receipt", f.Ready());
        Check(test, "a matching source consumes its preflight exactly once",
            ConsumeNativeReturnProof(f.proof, f.binding, f.after, kUnload) &&
            f.proof.phase == NativeReturnProofPhase::Consumed && !f.Ready() &&
            !ConsumeNativeReturnProof(f.proof, f.binding, f.after, kUnload));
        const auto consumed = Bytes(f.proof);
        ObserveNativeReturnProof(f.proof, 99, 18, kUnload, kUnload);
        Check(test, "later SSP bridge exits cannot republish a consumed receipt", Bytes(f.proof) == consumed);
    }
    Fixture f;
    const bool started = f.Prepare();
    ObserveNativeReturnProof(f.proof, 41, 0, 0xFFFF800000006000ULL, kUnload);
    f.after.exit_count = 42;
    Check(test, "an intervening exit cancels native use while retaining the safe deferred source",
        started && f.proof.phase == NativeReturnProofPhase::Cancelled && !f.Ready() &&
        CanDeferNativeReturnProof(f.proof, f.binding, f.after, kUnload));
    ++f.binding.epoch;
    Check(test, "a cancelled receipt cannot defer under a different freeze epoch",
        !CanDeferNativeReturnProof(f.proof, f.binding, f.after, kUnload));
}

void CheckBinding(TestState& test) {
    constexpr u64 NativeReturnProofBinding::* fields[] = {&NativeReturnProofBinding::owner,
        &NativeReturnProofBinding::frame, &NativeReturnProofBinding::vmcs01, &NativeReturnProofBinding::epoch,
        &NativeReturnProofBinding::attempt, &NativeReturnProofBinding::sequence};
    for (const auto field : fields) {
        Fixture f; const bool started = f.Prepare(); const auto before = Bytes(f.proof);
        ++(f.binding.*field);
        Check(test, "a different owner frame VMCS epoch attempt or sequence cannot consume the proof",
            started && !f.Ready() && !ConsumeNativeReturnProof(f.proof, f.binding, f.after, kUnload) && Bytes(f.proof) == before);
    }
    Fixture cpu; const bool started = cpu.Prepare(); ++cpu.binding.cpu;
    Check(test, "a different CPU cannot use the frozen return proof", started && !cpu.Ready());
    for (u32 variant = 0; variant < 5; ++variant) {
        Fixture f;
        if (variant == 0) f.binding.owner = 0;
        if (variant == 1) ++f.binding.frame;
        if (variant == 2) ++f.binding.vmcs01;
        if (variant == 3) f.binding.epoch = 0;
        if (variant == 4) f.binding.cpu = 64;
        const auto before = Bytes(f.proof);
        Check(test, "invalid preflight bindings cannot partially publish a receipt", !f.Prepare() && Bytes(f.proof) == before);
        Check(test, "invalid owner bindings have a distinct rejection",
            NativeReturnProofRejections(f.proof, f.binding, f.before, kPreflight) == NativeReturnProofRejectBinding);
    }
}

void CheckArchitecturalSource(TestState& test) {
    constexpr u64 NativeReturnProofSnapshot::* fields[] = {&NativeReturnProofSnapshot::rip,
        &NativeReturnProofSnapshot::rsp, &NativeReturnProofSnapshot::ssp, &NativeReturnProofSnapshot::cr0,
        &NativeReturnProofSnapshot::cr3, &NativeReturnProofSnapshot::cr4, &NativeReturnProofSnapshot::efer,
        &NativeReturnProofSnapshot::pat, &NativeReturnProofSnapshot::s_cet, &NativeReturnProofSnapshot::cs,
        &NativeReturnProofSnapshot::ss};
    for (const auto field : fields) {
        Fixture f; const bool started = f.Prepare(); ++(f.after.*field);
        Check(test, "the formal source must retain its proven address space and exact far boundary", started && !f.Ready());
    }
    constexpr u32 rejection[] = {NativeReturnProofRejectRip, NativeReturnProofRejectStack,
        NativeReturnProofRejectShadowStack, NativeReturnProofRejectExitCount,
        NativeReturnProofRejectInstructionLength, NativeReturnProofRejectEntryFailure,
        NativeReturnProofRejectInterruptFlag, NativeReturnProofRejectRflags, NativeReturnProofRejectCs,
        NativeReturnProofRejectShadowMode,
        NativeReturnProofRejectRip | NativeReturnProofRejectStack | NativeReturnProofRejectShadowStack};
    for (u32 variant = 0; variant < 11; ++variant) {
        Fixture f;
        if (variant == 0) f.before.rip = kPreflight + 1;
        if (variant == 1) f.before.rsp = 8;
        if (variant == 2) ++f.before.ssp;
        if (variant == 3) f.before.exit_count = 0xFFFFFFFFU;
        if (variant == 4) f.before.instruction_length = 2;
        if (variant == 5) f.before.entry_failure = true;
        if (variant == 6) f.before.rflags |= 1ULL << 9;
        if (variant == 7) f.before.rflags |= 1ULL << 8;
        if (variant == 8) f.before.cs |= 3;
        if (variant == 9) f.before.shadow_stack = false;
        if (variant == 10) f.before.linear_bits = 0;
        const auto before = Bytes(f.proof);
        Check(test, "unproven preflight sites stacks exits CET modes and interrupted flags fail before publication",
            !f.Prepare() && Bytes(f.proof) == before, std::to_string(variant));
        Check(test, "each rejected preflight preserves its exact predicate evidence",
            NativeReturnProofRejections(f.proof, f.binding, f.before, kPreflight) == rejection[variant],
            std::to_string(variant));
    }
    Fixture multiple;
    multiple.before.reason = 17; multiple.before.ss = 3; multiple.before.rflags = 0;
    Check(test, "independent source failures remain visible together",
        !multiple.Prepare() && NativeReturnProofRejections(multiple.proof, multiple.binding,
            multiple.before, kPreflight) ==
            (NativeReturnProofRejectReason | NativeReturnProofRejectSs | NativeReturnProofRejectRflags));
    Fixture inactive_shadow(false);
    inactive_shadow.before.ssp = inactive_shadow.after.ssp = 0x294747EF70ULL;
    Check(test, "an inactive lower SSP is preserved without requiring a kernel shadow stack",
        inactive_shadow.Prepare() && inactive_shadow.Ready());
    Fixture tracker; tracker.before.s_cet |= 4 | 0x400; tracker.after.s_cet |= 4 | 0x800;
    Check(test, "the real far ENDBR may change IBT tracker bits without changing the proved CET controls",
        tracker.Prepare() && tracker.Ready());
    Fixture flags; flags.after.rflags = 0x46;
    Check(test, "ordinary prefix condition flags do not masquerade as an address-space mutation", flags.Prepare() && flags.Ready());
    Fixture late; const bool started = late.Prepare(); ++late.after.exit_count;
    ObserveNativeReturnProof(late.proof, late.after.exit_count, 18, kUnload, kUnload);
    Check(test, "a source with a skipped exit count must defer instead of reusing a stale native receipt",
        started && !late.Ready() && CanDeferNativeReturnProof(late.proof, late.binding, late.after, kUnload));
}
}  // namespace
void RunNativeReturnProofContract(TestState& test) {
    CheckLifecycle(test); CheckBinding(test); CheckArchitecturalSource(test);
}
}  // namespace knhv_tests
