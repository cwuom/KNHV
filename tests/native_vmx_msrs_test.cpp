#include "test_support.h"
#include "knhv_native_vmx_msrs.h"

#include <map>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u64 kGeneration = 19;
constexpr u32 kCpu = 3;

struct Fixture {
    VmxCapabilitySample sample{};
    std::map<u32, u64> physical;
    std::vector<u32> reads;
    NativeVmxMsrBank bank{};
    NativeVmxMsrCaptureInput input{&sample, this, Read, 0x40000000, kGeneration, kCpu, true};

    explicit Fixture(bool true_controls = true, bool optional = true) {
        sample.size = sizeof(sample);
        sample.version = kVmxCapabilityContractVersion;
        sample.logical_index = sample.processor_number = kCpu;
        sample.status = kVmxCapabilitySampleCollected;
        sample.generation = kGeneration;
        sample.vmx_basic = 0x123 | (4096ULL << 32) | (6ULL << 50) |
            (true_controls ? kVmxBasicTrueControls : 0);
        sample.feature_control = 0x40005;
        const auto pair = [](u32 allowed, u32 mandatory = 0) {
            return VmxControlCapability{sizeof(VmxControlCapability), kVmxCapabilityContractVersion,
                static_cast<u32>(VmxControlEncoding::Pair32), 0, mandatory, allowed};
        };
        sample.pin_controls = pair(0x16, true_controls ? 0 : 0x16);
        sample.primary_controls = pair(0x0401E172 | (optional ? (1U << 31) | (1U << 17) : 0),
            true_controls ? 0 : 0x0401E172);
        sample.secondary_controls = pair(optional ? (1U << 1) | (1U << 5) | (1U << 13) : 0);
        sample.entry_controls = pair(0xFFFF, true_controls ? 0 : 0x11FF);
        sample.exit_controls = pair(0x36DFF | (optional ? 1U << 31 : 0), true_controls ? 0 : 0x36DFF);
        sample.tertiary_controls = {sizeof(VmxControlCapability), kVmxCapabilityContractVersion,
            static_cast<u32>(VmxControlEncoding::AllowedOne64), 0, 0, optional ? 1ULL << 40 : 0};
        sample.cr0_fixed1 = sample.cr4_fixed1 = ~u64{0};
        sample.ept_vpid_cap = optional ? kVmxEptVpidCapBasicEpt : 0;
        physical[0x480] = sample.vmx_basic;
        physical[0x486] = sample.cr0_fixed0;
        physical[0x487] = sample.cr0_fixed1;
        physical[0x488] = sample.cr4_fixed0;
        physical[0x489] = sample.cr4_fixed1;
        physical[0x48A] = 0x48;
        physical[0x3A] = sample.feature_control;
        const VmxControlCapability* controls[] = {&sample.pin_controls, &sample.primary_controls,
            &sample.exit_controls, &sample.entry_controls};
        constexpr u32 defaults[] = {0x16, 0x0401E172, 0x36DFF, 0x11FF};
        for (u32 index = 0; index < 4; ++index) {
            const u64 raw = controls[index]->mandatory_one | (controls[index]->allowed_one << 32);
            physical[0x481 + index] = raw | defaults[index];
            if (true_controls) physical[0x48D + index] = raw;
        }
        if (optional) {
            physical[0x48B] = sample.secondary_controls.allowed_one << 32;
            physical[0x48C] = sample.ept_vpid_cap;
            physical[0x491] = 0;
            physical[0x492] = sample.tertiary_controls.allowed_one;
            physical[0x493] = 1ULL << 42;
        }
    }
    static bool Read(void* context, u32 msr, u64& value) {
        auto& fixture = *static_cast<Fixture*>(context);
        fixture.reads.push_back(msr);
        const auto found = fixture.physical.find(msr);
        if (found == fixture.physical.end()) return false;
        value = found->second;
        return true;
    }
    bool Capture() { return CollectNativeVmxMsrBank(input, bank) == NativeVmxMsrCaptureStatus::Success; }
    NativeVmxMsrResult Query(u32 msr, bool writing = false, u32 cpl = 0) const {
        return QueryNativeVmxMsr(&bank, kGeneration, kCpu, msr, writing, cpl);
    }
};

void CheckValues(TestState& state) {
    Fixture fixture;
    const bool captured = fixture.Capture();
    Check(state, "native VMX MSR data captures complete capability values with the physical CPU and sampling generation",
        captured && fixture.bank.data_ready && IsNativeVmxMsrBankUsable(&fixture.bank, kGeneration, kCpu));
    Check(state, "native VMX MSR legacy and TRUE queries retain their distinct sampled mandatory bits",
        captured && fixture.Query(0x481).value == fixture.physical[0x481] &&
        fixture.Query(0x48D).value == fixture.physical[0x48D] && fixture.Query(0x481).value != fixture.Query(0x48D).value);
    bool identical = captured;
    for (const auto& value : fixture.physical) {
        const auto read = fixture.Query(value.first);
        identical &= read.disposition == NativeVmxMsrDisposition::Value && read.value == value.second;
    }
    Check(state, "native VMX capability queries use the same exact values as the captured source rather than a reduced profile", identical);
    Check(state, "native VMX VMFUNC present with value zero is distinct from an absent optional MSR",
        captured && fixture.Query(0x491).disposition == NativeVmxMsrDisposition::Value && fixture.Query(0x491).value == 0);
    Check(state, "native VMX MSR MISC uses the sealed cache and ENUM remains a highest index encoding",
        captured && fixture.Query(0x485).value == fixture.input.vmx_misc && fixture.Query(0x48A).value == 0x48);
    Check(state, "native VMX tertiary and secondary exit capability queries preserve upper allowed one bits",
        captured && fixture.Query(0x492).value == (1ULL << 40) && fixture.Query(0x493).value == (1ULL << 42));
    const auto reads = fixture.reads;
    fixture.physical.clear();
    Check(state, "native runtime capability reads require no new physical MSR access",
        fixture.Query(0x480).disposition == NativeVmxMsrDisposition::Value && fixture.reads == reads);
    Check(state, "native VMX bank recognizes only its capability range and FEATURE_CONTROL",
        IsNativeVmxMsr(0x3A) && IsNativeVmxMsr(0x480) && IsNativeVmxMsr(0x493) &&
        !IsNativeVmxMsr(0x47F) && !IsNativeVmxMsr(0x494) &&
        fixture.Query(0xDA0).disposition == NativeVmxMsrDisposition::NotManaged);
}

void CheckOptional(TestState& state) {
    Fixture legacy(false, false);
    const bool captured = legacy.Capture();
    bool absent = captured;
    for (u32 msr = 0x48B; msr <= 0x493; ++msr) {
        absent &= legacy.Query(msr).disposition == NativeVmxMsrDisposition::GuestGp;
        for (const u32 read : legacy.reads) absent &= read != msr;
    }
    Check(state, "native absent TRUE secondary EPT VMFUNC tertiary and exit2 registers are neither sampled nor invented", absent);
    Fixture no_ept;
    no_ept.sample.secondary_controls.allowed_one = 1U << 13;
    no_ept.sample.ept_vpid_cap = 0;
    no_ept.physical[0x48B] = no_ept.sample.secondary_controls.allowed_one << 32;
    no_ept.physical.erase(0x48C);
    Check(state, "native EPT VPID capability existence follows secondary EPT or VPID support",
        no_ept.Capture() && no_ept.Query(0x48C).disposition == NativeVmxMsrDisposition::GuestGp);
    Fixture no_func;
    no_func.sample.secondary_controls.allowed_one &= ~(1U << 13);
    no_func.physical[0x48B] = no_func.sample.secondary_controls.allowed_one << 32;
    no_func.physical.erase(0x491);
    Check(state, "native VMFUNC capability existence follows its secondary allowed one prerequisite",
        no_func.Capture() && no_func.Query(0x491).disposition == NativeVmxMsrDisposition::GuestGp);
}

void CheckFailures(TestState& state) {
    Fixture fixture;
    const bool captured = fixture.Capture();
    bool protected_writes = captured;
    for (const u32 msr : {0x3AU, 0x480U, 0x48BU, 0x491U, 0x493U})
        protected_writes &= fixture.Query(msr, true).disposition == NativeVmxMsrDisposition::GuestGp;
    Check(state, "native readonly capability and locked FEATURE_CONTROL writes always fault including write back of the same value", protected_writes);
    Check(state, "native MSR ring three privilege fails before consulting an unavailable bank",
        QueryNativeVmxMsr(nullptr, kGeneration, kCpu, 0x480, false, 3).disposition == NativeVmxMsrDisposition::GuestGp);
    Check(state, "native missing bank CPU or generation proof is a backend failure",
        QueryNativeVmxMsr(nullptr, kGeneration, kCpu, 0x480, false, 0).disposition == NativeVmxMsrDisposition::BackendFailure &&
        QueryNativeVmxMsr(&fixture.bank, kGeneration + 1, kCpu, 0x480, false, 0).disposition == NativeVmxMsrDisposition::BackendFailure &&
        QueryNativeVmxMsr(&fixture.bank, kGeneration, kCpu + 1, 0x480, false, 0).disposition == NativeVmxMsrDisposition::BackendFailure);
    auto damaged = fixture.bank;
    damaged.present ^= 1U << (0x491 - kNativeVmxMsrFirst);
    Check(state, "native damaged availability metadata is a backend failure rather than an invented optional MSR fault",
        QueryNativeVmxMsr(&damaged, kGeneration, kCpu, 0x491, false, 0).disposition == NativeVmxMsrDisposition::BackendFailure);
    Fixture missing;
    missing.physical.erase(0x48D);
    Check(state, "native a required but unreadable capability prevents publishing any data bank",
        !missing.Capture() && missing.bank.capture_status == NativeVmxMsrCaptureStatus::ReadFailed &&
        missing.bank.failure_msr == 0x48D && !missing.bank.data_ready && missing.bank.present == 0);
    Fixture changed;
    changed.physical[0x480] ^= 1;
    Check(state, "native a capability source that disagrees with the sealed sample is rejected",
        !changed.Capture() && changed.bank.capture_status == NativeVmxMsrCaptureStatus::Inconsistent &&
        changed.bank.failure_msr == 0x480 && !changed.bank.data_ready);
    fixture.input.generation = kGeneration + 1;
    Check(state, "native recapture from a foreign sample clears a previously published capability bank",
        !fixture.Capture() && !fixture.bank.data_ready && fixture.bank.present == 0);
    Fixture unlocked;
    unlocked.sample.feature_control &= ~kVmxFeatureControlLock;
    unlocked.physical[0x3A] = unlocked.sample.feature_control;
    Check(state, "native capability capture cannot manufacture a locked firmware policy",
        !unlocked.Capture() && !unlocked.bank.data_ready && unlocked.reads.empty());
}

void CheckArchitecturalSource(TestState& state) {
    bool checked = true;
    constexpr u32 defaults[] = {0x16, 0x0401E172, 0x36DFF, 0x11FF};
    for (u32 index = 0; index < 4; ++index) {
        Fixture fixture;
        const u32 bit = defaults[index] & (~defaults[index] + 1U);
        fixture.physical[0x481 + index] &= ~static_cast<u64>(bit);
        checked &= !fixture.Capture() && fixture.bank.capture_status == NativeVmxMsrCaptureStatus::Inconsistent;
    }
    Check(state, "native legacy capability sources cannot lose architectural default one bits", checked);
    Fixture additional;
    additional.physical[0x482] |= 1ULL << 31;
    Check(state, "native legacy and TRUE mandatory bits may differ only by architectural default one bits",
        !additional.Capture() && additional.bank.capture_status == NativeVmxMsrCaptureStatus::Inconsistent);
    Fixture legacy(false, false);
    legacy.sample.pin_controls.mandatory_one &= ~2ULL;
    legacy.physical[0x481] &= ~2ULL;
    Check(state, "native legacy only sampling still validates mandatory default one bits",
        !legacy.Capture() && legacy.bank.capture_status == NativeVmxMsrCaptureStatus::Inconsistent);
    Fixture secondary;
    secondary.sample.secondary_controls.allowed_one |= 1;
    secondary.sample.secondary_controls.mandatory_one = 1;
    secondary.physical[0x48B] = 1 | (secondary.sample.secondary_controls.allowed_one << 32);
    Check(state, "native secondary capability source cannot invent nonzero mandatory low bits",
        !secondary.Capture() && secondary.bank.capture_status == NativeVmxMsrCaptureStatus::Inconsistent);
}

void CheckBindings(const fs::path& root, TestState& state) {
    const auto handler = ReadText(root / "src/vmx/native_vmx_msr_handler.cpp", state);
    const auto capture = ReadText(root / "src/vmx/native_host_capability_capture.cpp", state);
    const auto bridge = ReadText(root / "src/vmx/nested_vmx_bridge.cpp", state);
    const auto launch = ReadText(root / "src/vmx/vmx_launch.cpp", state);
    const auto exit = ReadText(root / "src/vmx/vmx_exit.cpp", state);
    const auto nested = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    const auto completion = ReadText(root / "src/vmx/native_vmx_completion.cpp", state);
    Check(state, "native VMX MSR interception is installed only after the startup bank was captured and validated",
        Contains(capture, "knhv::CollectNativeVmxMsrBank(input, vcpu.NativeEntry->vmx_msrs)") &&
        Contains(capture, "cpu == vcpu.NestedCapabilitySample.logical_index") &&
        ContainsInOrder(launch, {"CaptureNestedCapabilitySample(vcpu)", "ResetNativeNestedVcpu(vcpu)",
            "if (!HasNativeVmxMsrData(*vcpu))", "InitializeNativeNestedVcpu(vcpu)"}) &&
        Contains(exit, "ConfigureNativeVmxMsrBitmap(*vcpu)"));
    Check(state, "native readonly capability queries and model controls share the projected sampled bank with no runtime physical fallback",
        Contains(bridge, "knhv_native::NativeVirtualVmxMsrData(*vcpu)") &&
        Contains(bridge, "BuildCapabilities(virtual_msrs->capabilities") &&
        Contains(handler, "knhv::QueryNativeVmxMsr(knhv_native::NativeVirtualVmxMsrData(*vcpu)") &&
        Contains(handler, "vcpu.NativeEntry->virtual_vmx_msrs") &&
        Contains(handler, "vcpu.NestedCapabilitySample.generation") && !Contains(handler, "__readmsr(") &&
        !Contains(handler, "__writemsr(") && !Contains(handler, "HostWindow"));
    Check(state, "native successful capability results publish after verified instruction completion and bypass generic RIP advance",
        ContainsInOrder(handler, {"!knhv_native::CompleteNativeMsrInstruction(", "context->Rax = static_cast<u32>(query.value)",
            "context->Rdx = static_cast<u32>(query.value >> 32)"}) &&
        ContainsInOrder(exit, {"HandleNativeVmxMsr(vcpu, Ctx, static_cast<u32>(ExitLen), false)", "AdvanceRip = false;"}) &&
        ContainsInOrder(exit, {"HandleNativeVmxMsr(vcpu, Ctx, static_cast<u32>(ExitLen), true)", "AdvanceRip = false;"}) &&
        Contains(completion, "input.update_vmx_status = update_vmx_status"));
    Check(state, "native L0-only capability queries retain their original ticket and recheck bank ownership at continuation boundaries",
        Contains(nested, "knhv_native::NativeVirtualVmxMsrData(vcpu), vcpu.NestedCapabilitySample.generation") &&
        Contains(nested, "HasNativeVmxMsrData(vcpu) && ReflectionOps::ReadCurrent(frame)") &&
        Contains(handler, "HasNativeVmxMsrData(vcpu) && knhv_native::ReadNativeRoot01Current(vcpu, frame)"));
}

}  // namespace

knhv::NativeVmxMsrBank BuildTestNativeVmxMsrBank(bool true_controls, bool optional) {
    Fixture fixture(true_controls, optional);
    fixture.Capture();
    return fixture.bank;
}

void RunNativeVmxMsrsContract(const fs::path& root, TestState& state) {
    CheckValues(state);
    CheckOptional(state);
    CheckFailures(state);
    CheckArchitecturalSource(state);
    CheckBindings(root, state);
}

}  // namespace knhv_tests
