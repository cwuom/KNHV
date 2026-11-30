#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_native_nested_release.h"
#include "knhv_native_retirement.h"
#include "knhv_native_restore.h"
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;
using Disposition = NativeNestedReleaseDisposition;
struct Fixture {
    NestedFixture guest;
    NestedEntryCoordinator owner{};
    bool ready = BindNestedEntryCoordinator(owner, guest.cpu, 7, 3);
    NativeNestedReleaseInput Input() const { return {&guest.cpu, &owner, 3}; }
};

void CheckActiveOwner(TestState& test) {
    Fixture t;
    const bool active = t.ready && t.guest.Start();
    const auto generation = t.guest.cpu.generation;
    Check(test, "a VMXON L1 with no running L2 remains valid generic quiescent root execution",
        active && IsNestedEntryQuiescent(t.owner) && t.guest.cpu.vmxon_active == 1);
    Check(test, "native release refuses to remove the backend of a still active virtual VMX owner",
        active && ClassifyNativeNestedRelease(t.Input()) == Disposition::Active);
    Check(test, "checking native release never retires VMXOFF or rewrites a live owner to force quiescence",
        t.guest.cpu.vmxon_active == 1 && t.guest.cpu.current_vmcs_gpa == NestedFixture::kVmcsA &&
        t.guest.cpu.generation == generation);
}

void CheckVmxoffAndReset(TestState& test) {
    Fixture no_current;
    const bool on = no_current.ready && no_current.guest.Point(VmxOpcode::Vmxon, NestedFixture::kVmxonOperand).status == HvStatus::Success;
    Check(test, "VMXON without a current VMCS is a real active L1 owner",
        on && no_current.guest.cpu.current_vmcs_gpa == ~0ULL && ClassifyNativeNestedRelease(no_current.Input()) == Disposition::Active);
    Fixture t;
    const bool active = t.ready && t.guest.Start();
    const auto epoch = t.owner.epoch;
    const auto generation = t.guest.cpu.generation;
    Check(test, "a refused reset preserves the active model and lets the unmodified L1 keep reading its VMCS",
        active && !ResetReleasedNativeNestedModel(t.guest.cpu, t.Input()) && t.guest.cpu.vmxon_active == 1 &&
        t.guest.cpu.generation == generation && t.guest.ReadField(kVmcsFieldGuestRip).status == HvStatus::Success);
    auto off = NestedFixture::Instruction(VmxOpcode::Vmxoff);
    NestedEntryTicket ticket;
    const auto result = DispatchNestedInstructionPrepared(t.owner, &off, ticket);
    Check(test, "only the L1 VMXOFF releases ownership despite retained VMCS records VMXE and the old VMXON address",
        result.status == HvStatus::Success && t.guest.cpu.vmxon_active == 0 && t.guest.cpu.vmxe_enabled == 1 &&
        t.guest.cpu.vmxon_gpa == 0x2000 && t.guest.cpu.vmcs_count == 1 && t.guest.cpu.vmcs[0].active == 1 &&
        ClassifyNativeNestedRelease(t.Input()) == Disposition::Released);
    Check(test, "native reset produces a valid inactive model while keeping its coordinator binding and epoch",
        ResetReleasedNativeNestedModel(t.guest.cpu, t.Input()) && t.guest.cpu.version == kNestedModelVersion &&
        t.guest.cpu.current_vmcs_gpa == ~0ULL && t.owner.vcpu == &t.guest.cpu && t.owner.epoch == epoch &&
        ClassifyNativeNestedRelease(t.Input()) == Disposition::Released);
    Check(test, "reset followed by initialization can advance the retained epoch without accepting an old binding",
        BindNestedEntryCoordinator(t.owner, t.guest.cpu, epoch + 1, 3) && t.owner.epoch == epoch + 1);
    Fixture historical;
    historical.owner.generation = 0xABC;
    historical.owner.vmxon_gpa = 0xDEAD000;
    historical.owner.slot = 5;
    historical.owner.frozen.region_gpa = 0xBA000;
    Check(test, "old prepared-entry snapshots do not turn an inactive model into a live VMX owner",
        ClassifyNativeNestedRelease(historical.Input()) == Disposition::Released);
}

void CheckVirginAndInvalid(TestState& test) {
    auto virgin = std::make_unique<NestedVcpu>();
    std::memset(virgin.get(), 0, sizeof(*virgin));
    NestedEntryCoordinator unbound;
    const NativeNestedReleaseInput missing{};
    NativeNestedReleaseInput uninitialized{virgin.get(), &unbound, 3};
    Check(test, "strict virgin and absent allocation states remain reclaimable before a native model is bound",
        ClassifyNativeNestedRelease(missing) == Disposition::Released && ClassifyNativeNestedRelease(uninitialized) == Disposition::Released);
    virgin->memory.context = virgin.get();
    Check(test, "an unversioned partial model is not treated as a virgin allocation",
        ClassifyNativeNestedRelease(uninitialized) == Disposition::Invalid);
    for (u32 variant = 0; variant < 28; ++variant) {
        Fixture t;
        auto input = t.Input();
        if (variant == 0) ++t.guest.cpu.version;
        if (variant == 1) --t.guest.cpu.size;
        if (variant == 2) ++t.guest.cpu.size;
        if (variant == 3) t.guest.cpu.vmxon_active = 2;
        if (variant == 4) t.guest.cpu.vmxe_enabled = 2;
        if (variant == 5) t.guest.cpu.l2_running = 1;
        if (variant == 6) t.guest.cpu.reserved = 1;
        if (variant == 7) t.guest.cpu.vmcs_count = kNestedVmcsSlots + 1;
        if (variant == 8) t.guest.cpu.current_vmcs_gpa = 0x3000;
        if (variant == 9) ++input.logical_index;
        if (variant == 10) t.owner.epoch = 0;
        if (variant == 11) t.owner.pending = true;
        if (variant == 12) t.owner.quarantined = true;
        if (variant == 13) t.owner.vcpu = reinterpret_cast<NestedVcpu*>(0x1000);
        if (variant == 14) input.model = nullptr;
        if (variant == 15) input.continuation = true;
        if (variant == 16) input.memory_active = true;
        if (variant == 17) input.vmcs02_active = true;
        if (variant == 18) input.physical_launched = true;
        if (variant == 19) input.abort_released = false;
        if (variant == 20) input.msr_binding_released = false;
        if (variant == 21) t.guest.cpu.generation = 0;
        if (variant == 22) t.guest.cpu.capabilities.version = 0;
        if (variant == 23) t.guest.cpu.capabilities.max_physical_address_bits = 0;
        if (variant == 24) t.guest.cpu.vmcs[0].active = 1;
        if (variant == 25) t.guest.cpu.vmcs[0].reserved[0] = 1;
        if (variant == 26) t.guest.cpu.version = t.guest.cpu.size = 0;
        if (variant == 27) { input.coordinator = &unbound; unbound.epoch = 1; }
        Check(test, "invalid identity model metadata or a retained backend reference is never disguised as a healthy busy owner",
            ClassifyNativeNestedRelease(input) == Disposition::Invalid, std::to_string(variant));
    }
    for (u32 variant = 0; variant < 4; ++variant) {
        Fixture t;
        const bool ready = t.ready && t.guest.Start();
        auto input = t.Input();
        if (variant == 0) t.guest.cpu.vmxe_enabled = 0;
        if (variant == 1) t.guest.cpu.vmxon_gpa |= 1;
        if (variant == 2) input.coordinator = nullptr;
        if (variant == 3) t.guest.cpu.current_vmcs_gpa = 0xF000;
        Check(test, "active ownership requires a complete bound VMX context rather than just the active byte",
            ready && ClassifyNativeNestedRelease(input) == Disposition::Invalid, std::to_string(variant));
    }
    NativeVmEntryControl control;
    const bool empty = IsVirginNativeVmEntryControl(control);
    control.owner = 8;
    Check(test, "a missing signature cannot turn a partially populated entry control into a virgin release permit",
        empty && !IsVirginNativeVmEntryControl(control));
}

struct RetirementOps {
    std::map<u32, u64> fields;
    NativeVmxCompletionPlan context{};
    bool ReadCurrent(u64& current) const { current = 0x1000; return true; }
    bool WriteField(u32 field, u64 value) { fields[field] = value; return true; }
    bool ReadField(u32 field, u64& value) const {
        const auto found = fields.find(field);
        if (found == fields.end()) return false;
        value = found->second; return true;
    }
    bool CommitContext(const NativeVmxCompletionPlan& plan) { context = plan; return true; }
};

void CheckBusyRetirement(TestState& test) {
    Fixture t;
    const bool active = t.ready && t.guest.Start() && ClassifyNativeNestedRelease(t.Input()) == Disposition::Active;
    const NativeRetirementRequest request{true, false, false, false, 18, NativeVmEntryPhase::Root01};
    NativeVmxCompletionInput input{};
    input.rip = 0x1000; input.rsp = 0x4000; input.rflags = 0x10202;
    input.instruction_length = 3; input.update_vmx_status = false; input.efer = 0xD01; input.cs_access = 0xA09B;
    NativeVmxCompletionPlan plan{};
    RetirementOps ops;
    Check(test, "a deferred active L1 follows ordinary complete VMCALL retirement once without consuming its VMX owner",
        active && SelectNativeRetirement(request) == NativeRetirementAction::Vmcs01 && BuildNativeVmxCompletion(input, plan) &&
        CommitNativeVmxCompletion(ops, 0x1000, plan) && ops.context.rip == 0x1003 && ops.context.rflags == 0x202 &&
        ops.fields[kVmcsFieldGuestRip] == 0x1003 && t.guest.cpu.vmxon_active == 1 &&
        ClassifyNativeStopReturn({1, true, false, false, true}) == NativeStopReturnDisposition::Deferred);
}

void CheckWiring(const fs::path& root, TestState& test) {
    const auto source = ReadText(root / "src/vmx/nested_vmx_bridge.cpp", test);
    Check(test, "native release and initialization use the shared owner disposition without changing generic quiescence",
        Contains(source, "ClassifyNativeNestedRelease") && Contains(source, "NativeNestedReleaseDisposition::Released") &&
        Contains(source, "!CanReleaseNativeNestedEntry(*vcpu)"));
    const auto unload = ReadText(root / "src/vmx/vmx_diagnostics.cpp", test);
    Check(test, "authenticated unload distinguishes a healthy active L1 from damaged nested ownership before publishing native Abort",
        Contains(unload, "ClassifyNativeNestedExecution") && Contains(unload, "HvNativeTeardownRejectNestedOwner"));
    const auto reset = source.substr(source.find("void ResetNativeNestedVcpu"));
    Check(test, "a refused active-owner reset does not invalidate the bridge before testing the release permit",
        ContainsInOrder(reset, {"!CanReleaseNativeNestedEntry(*vcpu)", "&vcpu->NestedStateReady, 0", "ResetReleasedNativeNestedModel"}) &&
        !Contains(reset, "RtlZeroMemory(vcpu->NestedState"));
    const auto init_begin = source.find("bool InitializeNativeNestedVcpu");
    const auto init = source.substr(init_begin, source.find("void ResetNativeNestedVcpu") - init_begin);
    Check(test, "a refused reinitialization preserves the running L1 bridge instead of clearing readiness",
        ContainsInOrder(init, {"!CanReleaseNativeNestedEntry(*vcpu)", "&vcpu->NestedStateReady, 0"}));
}
}  // namespace
void RunNativeNestedReleaseContract(const fs::path& root, TestState& test) {
    CheckActiveOwner(test); CheckVmxoffAndReset(test); CheckVirginAndInvalid(test); CheckBusyRetirement(test); CheckWiring(root, test);
}
}  // namespace knhv_tests
