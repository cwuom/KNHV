#include "test_support.h"
#include "knhv_native_msr_live.h"
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture {
    std::map<u32, u64> fields;
    NativeMsrLiveSnapshot snapshot{};
    NativeMsrLiveInput input{};
    u32 reads = 0;

    Fixture() {
        input.identity = {19, 7, 11, 1, 0x2000, 3, 9, NativeMsrLiveOrigin::Normal02};
        input.context = this;
        input.read_field = Read;
        input.exit_controls = (1U << 2) | (1U << 18) | (1U << 20);
        input.kernel_gs = 0xFFFF800055550000ULL;
        input.xss = 0x900;
        input.kernel_gs_known = input.xss_known = true;
        fields[kVmcsFieldGuestFsBase] = 0x1000;
        fields[kVmcsFieldGuestGsBase] = 0x2000;
        fields[kVmcsFieldGuestSysenterCs] = 0x10;
        fields[kVmcsFieldGuestSysenterEsp] = 0x3000;
        fields[kVmcsFieldGuestSysenterEip] = 0x4000;
        fields[kVmcsFieldGuestDebugctl] = 2;
        fields[kVmcsFieldGuestPat] = 0x0007040600070406ULL;
        fields[kVmcsFieldGuestEfer] = 0xD01;
    }
    static bool Read(void* context, u32 field, u64& value) {
        auto& f = *static_cast<Fixture*>(context);
        ++f.reads;
        const auto found = f.fields.find(field);
        if (found == f.fields.end()) return false;
        value = found->second;
        return true;
    }
    bool Capture() { return CaptureNativeMsrLive(input, snapshot) == NativeMsrLiveStatus::Success; }
    NativeMsrValueResult Get(u32 msr) const { return ReadNativeMsrLive(snapshot, input.identity, msr); }
};

void CheckValues(TestState& state) {
    Fixture f;
    Check(state, "normal MSR observations combine VMCS saved fields with pre-host-restore assembly values",
        f.Capture() && f.snapshot.ready && f.reads == 8 && f.snapshot.known == 0x3FF &&
            f.Get(0xC0000100).value == 0x1000 && f.Get(0xC0000101).value == 0x2000 &&
            f.Get(0xC0000102).value == 0xFFFF800055550000ULL && f.Get(0xDA0).value == 0x900 &&
            f.Get(0x277).value == 0x0007040600070406ULL && f.Get(0xC0000080).value == 0xD01);
    Fixture absent;
    absent.input.exit_controls = 0;
    absent.fields.erase(kVmcsFieldGuestPat);
    absent.fields.erase(kVmcsFieldGuestEfer);
    absent.fields.erase(kVmcsFieldGuestDebugctl);
    absent.input.xss_known = false;
    Check(state, "unsaved VMCS MSRs and uncaptured XSS remain unknown instead of returning stale fields or invented GP",
        absent.Capture() && absent.reads == 5 && absent.Get(0x277).status == NativeMsrValueStatus::Unsupported &&
            absent.Get(0xC0000080).status == NativeMsrValueStatus::Unsupported &&
            absent.Get(0xDA0).status == NativeMsrValueStatus::Unsupported);
    Fixture overwritten;
    overwritten.input.exit_msr_load_count = 1;
    Check(state, "a physical exit load list cannot silently certify the later assembly KGS and XSS as guest state",
        overwritten.Capture() && overwritten.Get(0xC0000102).status == NativeMsrValueStatus::Unsupported &&
            overwritten.Get(0xDA0).status == NativeMsrValueStatus::Unsupported &&
            overwritten.Get(0x277).status == NativeMsrValueStatus::Success);
    Check(state, "untracked PERF CET and TSC AUX remain unavailable to the partial observation model",
        f.Get(0x38F).status == NativeMsrValueStatus::Unsupported &&
            f.Get(0x6A2).status == NativeMsrValueStatus::Unsupported && f.Get(0xC0000103).status == NativeMsrValueStatus::Unsupported);
}

void CheckIdentity(TestState& state) {
    Fixture f;
    const bool captured = f.Capture();
    const auto first = f.input.identity;
    ++f.input.identity.serial;
    f.input.kernel_gs += 0x1000;
    const bool second = f.Capture();
    Check(state, "multiple continuations with one ticket require a new observation serial and retain only the latest KGS",
        captured && second && ReadNativeMsrLive(f.snapshot, first, 0xC0000102).status == NativeMsrValueStatus::BackendFailure &&
            f.Get(0xC0000102).value == 0xFFFF800055551000ULL);
    bool isolated = true;
    for (u32 change = 0; change < 8; ++change) {
        auto expected = f.input.identity;
        switch (change) {
            case 0: ++expected.cpu; break;
            case 1: ++expected.capability_generation; break;
            case 2: ++expected.epoch; break;
            case 3: ++expected.sequence; break;
            case 4: ++expected.model_generation; break;
            case 5: expected.vmcs += 0x1000; break;
            case 6: ++expected.serial; break;
            default: expected.origin = NativeMsrLiveOrigin::Normal01; break;
        }
        isolated &= ReadNativeMsrLive(f.snapshot, expected, 0xC0000102).status == NativeMsrValueStatus::BackendFailure;
    }
    Check(state, "MSR observation identity separates CPUs epochs capability generations phases and VMCS owners", captured && isolated);
    f.input.normal_exit = false;
    const auto invalidated = CaptureNativeMsrLive(f.input, f.snapshot);
    Check(state, "bit31 entry failure invalidates the previous normal L2 observation without reading stale guest fields",
        invalidated == NativeMsrLiveStatus::NoNormalExit && !f.snapshot.ready && f.snapshot.known == 0 &&
            f.Get(0xC0000102).status == NativeMsrValueStatus::BackendFailure && f.reads == 16);
}

void CheckFailures(TestState& state) {
    Fixture partial;
    const bool first = partial.Capture();
    partial.fields.erase(kVmcsFieldGuestEfer);
    Check(state, "a late MSR observation read failure clears every earlier value from the previous successful snapshot",
        first && !partial.Capture() && !partial.snapshot.ready && partial.snapshot.known == 0 &&
            partial.snapshot.failure_field == kVmcsFieldGuestEfer);
    bool invalid = true;
    for (u32 change = 0; change < 6; ++change) {
        Fixture f;
        switch (change) {
            case 0: f.input.identity.serial = 0; break;
            case 1: f.input.identity.epoch = 0; break;
            case 2: f.input.identity.capability_generation = 0; break;
            case 3: f.input.identity.vmcs = 0x2001; break;
            case 4: f.input.identity.cpu = ~u32{0}; break;
            default: f.input.identity.origin = static_cast<NativeMsrLiveOrigin>(99); break;
        }
        invalid &= !f.Capture() && !f.snapshot.ready && f.reads == 0;
    }
    Check(state, "MSR observation capture refuses incomplete identity before querying any state source", invalid);
    Fixture corrupt;
    const bool valid = corrupt.Capture();
    corrupt.snapshot.known |= 1U << 12;
    Check(state, "corrupt observation metadata cannot bypass source identity even for an untracked MSR",
        valid && corrupt.Get(0x123).status == NativeMsrValueStatus::BackendFailure);
    corrupt.snapshot.known = 0x3FE;
    Check(state, "a missing mandatory observation bit remains backend corruption rather than an unsupported MSR",
        corrupt.Get(0x123).status == NativeMsrValueStatus::BackendFailure);
    Fixture wide;
    wide.fields[kVmcsFieldGuestSysenterCs] = 0x100000000ULL;
    Check(state, "MSR observation sources cannot smuggle high bits into the 32 bit SYSENTER CS field",
        !wide.Capture() && wide.snapshot.failure_field == kVmcsFieldGuestSysenterCs && wide.snapshot.known == 0);
    Fixture no_ticket;
    no_ticket.input.identity.sequence = 0;
    Check(state, "normal02 observations require an issued entry sequence while normal01 can precede the first ticket",
        !no_ticket.Capture() && no_ticket.reads == 0);
    no_ticket.input.identity.origin = NativeMsrLiveOrigin::Normal01;
    Check(state, "normal01 observations can seal the initial L1 state with sequence zero", no_ticket.Capture());
}

void CheckSaveSources(TestState& state) {
    struct Case { u32 control; u32 msr; u32 other; };
    constexpr Case cases[] = {{1U << 2, 0x1D9, 0x277}, {1U << 18, 0x277, 0xC0000080U},
                              {1U << 20, 0xC0000080U, 0x1D9}};
    bool independent = true;
    for (const auto& test : cases) {
        Fixture f;
        f.input.exit_controls = test.control;
        independent &= f.Capture() && f.Get(test.msr).status == NativeMsrValueStatus::Success &&
            f.Get(test.other).status == NativeMsrValueStatus::Unsupported && f.reads == 6;
    }
    Check(state, "DEBUGCTL PAT and EFER observations each depend on their own physical save control", independent);
    Fixture zero;
    zero.input.kernel_gs = 0;
    const bool captured = zero.Capture();
    Check(state, "a captured zero KGS remains distinct from a value with no assembly source proof",
        captured && zero.Get(0xC0000102).status == NativeMsrValueStatus::Success && zero.Get(0xC0000102).value == 0);
    zero.input.kernel_gs_known = false;
    Check(state, "an unknown KGS source does not hide an independently known XSS observation",
        zero.Capture() && zero.Get(0xC0000102).status == NativeMsrValueStatus::Unsupported && zero.Get(0xDA0).value == 0x900);
}

void CheckCommit(TestState& state) {
    Fixture f;
    struct Context { u64 GuestKernelGsBase = 0x123; u64 GuestXss = 0xBEEF; u64 Rax = 0x5678; } context;
    const bool captured = f.Capture();
    Check(state, "normal exit KGS commit uses the observed guest value without overwriting XSS instruction results or GPRs",
        captured && ApplyNativeMsrLiveKernelGs(f.snapshot, f.input.identity, context) &&
            context.GuestKernelGsBase == 0xFFFF800055550000ULL && context.GuestXss == 0xBEEF && context.Rax == 0x5678);
    auto stale = f.input.identity;
    ++stale.serial;
    context.GuestKernelGsBase = 0xABC;
    Check(state, "failed MSR source validation cannot publish a guessed KGS or change unrelated context state",
        !ApplyNativeMsrLiveKernelGs(f.snapshot, stale, context) && context.GuestKernelGsBase == 0xABC && context.GuestXss == 0xBEEF);
}

void CheckPrefixFence(TestState& state) {
    Fixture f;
    struct Context { u64 GuestKernelGsBase = 0xFFFF800000001000ULL; u64 GuestXss = 0x100;
                     u64 HaltVm = 1; u64 AbortVm = 0; } context;
    f.input.kernel_gs_known = f.input.xss_known = false;
    SetNativeMsrLiveAssembly(f.input, context, true, true);
    Check(state, "the normal02 transaction halt fence cannot erase an independently proved valid assembly prefix",
        f.Capture() && ApplyNativeMsrLiveKernelGs(f.snapshot, f.input.identity, context) &&
            f.Get(0xC0000102).value == 0xFFFF800000001000ULL && f.Get(0xDA0).value == 0x100 && context.HaltVm == 1);
    context.HaltVm = 0;
    SetNativeMsrLiveAssembly(f.input, context, false, true);
    Check(state, "cleared transaction flags cannot certify an invalid assembly prefix",
        f.Capture() && f.Get(0xC0000102).status == NativeMsrValueStatus::Unsupported &&
            f.Get(0xDA0).status == NativeMsrValueStatus::Unsupported);
}

}  // namespace

void RunNativeMsrLiveContract(const fs::path& root, TestState& state) {
    CheckValues(state); CheckIdentity(state); CheckFailures(state); CheckSaveSources(state); CheckCommit(state); CheckPrefixFence(state);
    const auto nested = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    const auto normal = ReadText(root / "src/vmx/vmx_exit.cpp", state);
    Check(state, "actual02 capture seals the current MSR observation after capture and before exit dispatch",
        ContainsInOrder(nested, {"CaptureNativeVmexit(source, entry.exit_capture)",
            "CaptureNativeMsrLive02(vcpu, context, true)"}));
    Check(state, "reflection consumes the post HOST runtime while continuation retains the captured KGS source",
        ContainsInOrder(nested, {"struct ReflectionOps", "ApplyCapturedNativeHostMsrs01(vcpu, *context)",
            "struct ContinueOps", "ApplyCapturedNativeKgs02(vcpu, *context)"}));
    Check(state, "normal01 observation occurs only after the complete VMCS and assembly context synchronization",
        ContainsInOrder(normal, {"vcpu->GuestKernelGsBase = Ctx->GuestKernelGsBase",
            "RefreshNativeMsrLive01(*vcpu, *Ctx, basicExitReason)", "ShouldInjectFault(cpuId"}));
    const auto capture = ReadText(root / "src/vmx/native_msr_live_capture.cpp", state);
    Check(state, "direct captured KGS consumption is confined to the active continuation context step",
        ContainsInOrder(capture, {"bool ApplyCapturedNativeKgs02", "entry.continuation_commit.step ==",
            "ApplyNativeMsrLiveKernelGs"}) && !Contains(capture, "const bool reflection ="));
}

}  // namespace knhv_tests
