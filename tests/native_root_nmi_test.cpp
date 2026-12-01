#include "test_support.h"
#include "knhv_native_root_nmi.h"
#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;
extern "C" bool HvTestRootNmiLatch(NativeRootNmiControl*, u64*);

struct Fixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NativeRootNmiControl& record;
    const u64 base;
    static constexpr u64 owner = 0x8000;
    static constexpr u32 cpu = 3;

    Fixture() : record(*new (idt.data() + kNativeRootNmiOffset) NativeRootNmiControl{}),
        base(reinterpret_cast<u64>(idt.data())) {}
    void Ready() {
        record.signature = kNativeRootNmiSignature;
        record.size = sizeof(record);
        record.version = 1;
        record.owner = owner;
        record.idt_base = base;
        record.cpu = cpu;
    }
    bool Release() const { return CanReleaseNativeRootNmiControl(record, owner, base, cpu); }
};

void CheckInitialization(TestState& state) {
    Fixture f;
    Check(state, "an untouched NMI record can be released during allocation rollback", f.Release());
    Check(state, "root NMI capture binds the actual per-CPU IDT allocation before publication",
        InitializeNativeRootNmiControl(f.record, f.owner, f.base, f.cpu) &&
        IsNativeRootNmiControlValid(f.record, f.owner, f.base, f.cpu) && f.Release());
    f.record.pending = 1;
    Check(state, "initialization cannot erase an already captured NMI",
        !InitializeNativeRootNmiControl(f.record, f.owner, f.base, f.cpu) && f.record.pending == 1 && !f.Release());
    for (u32 change = 0; change < 5; ++change) {
        Fixture invalid;
        const u64 owner = change == 0 ? 0 : change == 1 ? 0x8001 : invalid.owner;
        const u64 base = change == 2 ? invalid.base + 8 : invalid.base;
        const u32 cpu = change == 3 ? kVmxCapabilityMaxProcessors : invalid.cpu;
        if (change == 4) invalid.record.received = 1;
        Check(state, "invalid allocation identity or dirty initialization preserves the original record",
            !InitializeNativeRootNmiControl(invalid.record, owner, base, cpu) && invalid.record.signature == 0 &&
            invalid.record.received == (change == 4 ? 1U : 0U));
    }
}

void CheckLatch(TestState& state) {
    Fixture f, other;
    f.Ready();
    other.Ready();
    std::array<u64, 4> output{};
    for (u32 index = 0; index < 3; ++index) {
        Check(state, "actual root NMI latch retains a coalesced event on its owning LP",
            HvTestRootNmiLatch(&f.record, output.data()) && f.record.pending == 1 &&
            f.record.received == index + 1 && other.record.pending == 0 && other.record.received == 0 && !f.Release());
        Check(state, "root NMI latch preserves its scratch registers and exact stack pointer",
            output[0] == reinterpret_cast<u64>(&f.record) && output[1] == 0x123456789ABCDEFULL && output[2] == output[3]);
    }
    f.record.received = ~u64{0};
    Check(state, "diagnostic counter wrap cannot clear a pending NMI or permit release",
        HvTestRootNmiLatch(&f.record, output.data()) && f.record.received == 0 && f.record.pending == 1 && !f.Release());
    Check(state, "NMI release requires the same owner IDT and CPU",
        !CanReleaseNativeRootNmiControl(other.record, other.owner + 8, other.base, other.cpu) &&
        !CanReleaseNativeRootNmiControl(other.record, other.owner, other.base + 8, other.cpu) &&
        !CanReleaseNativeRootNmiControl(other.record, other.owner, other.base, other.cpu + 1));
}

void CheckCorruption(TestState& state) {
    for (u32 change = 0; change < 9; ++change) {
        Fixture f;
        f.Ready();
        if (change == 0) ++f.record.signature;
        if (change == 1) --f.record.size;
        if (change == 2) ++f.record.version;
        if (change == 3) f.record.owner = 0;
        if (change == 4) ++f.record.idt_base;
        if (change == 5) f.record.cpu = kVmxCapabilityMaxProcessors;
        if (change == 6) f.record.reserved = 1;
        if (change == 7) f.record.pending = 2;
        if (change == 8) f.record.reserved_tail = 1;
        const auto before = f.record;
        std::array<u64, 4> output{};
        Check(state, "malformed per-CPU capture state is rejected without overwriting its evidence",
            !HvTestRootNmiLatch(&f.record, output.data()) && f.record.pending == before.pending &&
            f.record.received == before.received && f.record.signature == before.signature && !f.Release() &&
            output[0] == reinterpret_cast<u64>(&f.record) && output[1] == 0x123456789ABCDEFULL && output[2] == output[3]);
    }
    std::array<u64, 4> output{};
    Check(state, "root NMI latch rejects an absent record before dereferencing it",
        !HvTestRootNmiLatch(nullptr, output.data()) && output[0] == 0 && output[2] == output[3]);
}
}  // namespace

void RunNativeRootNmiContract(const fs::path& root, TestState& state) {
    CheckInitialization(state);
    CheckLatch(state);
    CheckCorruption(state);
    const auto entry = ReadText(root / "src/asm/vmx_entry.asm", state);
    const auto allocation = ReadText(root / "src/core/vmm.cpp", state);
    const auto release = ReadText(root / "src/vmx/nested_vmx_bridge.cpp", state);
    Check(state, "production NMI handler captures the current private IDT record without a C++ call",
        ContainsInOrder(entry, {"HvHostNmi2 proc", "sidt fword ptr [rsp]", "NATIVE_ROOT_NMI_OFFSET",
            "NATIVE_LATCH_ROOT_NMI", "iretq"}));
    Check(state, "NMI capture is initialized before private IDT use and participates in entry resource release",
        Contains(allocation, "InitializeNativeRootNmiControl") &&
        ContainsInOrder(release, {"bool CanReleaseNativeNestedEntry(const", "return NativeNestedReleaseFailure(vcpu) == nullptr;",
            "const char* NativeNestedReleaseFailure(const", "NativeRootNmiReleaseFailure(vcpu)",
            "if (root != nullptr) return root;", "ClassifyNativeNestedExecution(vcpu)"}));
    const auto dispatch = ReadText(root / "src/vmx/vmx_exit.cpp", state);
    const auto internal = ReadText(root / "src/include/vmm_internal.h", state);
    Check(state, "root NMI confirmation precedes nested routing and ordinary01 VMCS changes",
        ContainsInOrder(dispatch, {"ObserveNativeRootNmiExit(*vcpu, *Ctx)",
            "CapturePendingNativeNestedExit(vcpu, Ctx)", "InvalidateNativeMsrLive01"}));
    Check(state, "root NMI preparation runs in the common tail while the root state contract is active",
        ContainsInOrder(entry, {"call VmExitHandler", "vmxPreVmresumeTraceDone:",
            "call PrepareNativeRootNmiEntry", "vmxGuestStateCommit:", "NATIVE_RESTORE_XSTATE rsp"}));
    Check(state, "delivery initializes before IDT use and both pending and inflight prevent resource release",
        Contains(allocation, "InitializeNativeNmiDelivery") &&
        ContainsInOrder(internal, {"NativeRootNmiReleaseFailure(const", "CanReleaseNativeRootNmiControl", "return \"nmi-capture-state\";",
            "CanReleaseNativeNmiDelivery", "return \"nmi-delivery\";", "CanReleaseNativeRootNmi(const",
            "return NativeRootNmiReleaseFailure(vcpu) == nullptr;"}));
    Check(state, "late NMI common arm covers dispatch and the VMRESUME instruction",
        ContainsInOrder(entry, {"rootNmiLateDispatchBegin:", "NATIVE_ARM_NMI_ENTRY", "NATIVE_DISPATCH_ENTRY",
            "rootNmiLateDispatchEnd:", "vmxResumeGuest:", "rootNmiLateResumeBegin:",
            "vmresume", "rootNmiLateResumeEnd:"}));
    Check(state, "late02 protection includes VMLAUNCH and excludes its failure branches",
        ContainsInOrder(entry, {"vmxLaunchNestedGuest:", "rootNmiLateLaunchBegin:", "NATIVE_RESTORE_GPRS",
            "vmlaunch", "rootNmiLateLaunchEnd:", "jc vmxLaunchFailure"}));
    Check(state, "physical NMI is retained before vectoring rejection and async exits do not retire",
        ContainsInOrder(dispatch, {"LastEventSnapshotValid, 1", "QueueNativeRootNmiExit",
            "if ((idtVectoringInfo & VM_ENTRY_INTR_INFO_VALID)"}) &&
        Contains(dispatch, "case VM_EXIT_REASON_NMI_WINDOW") &&
        Contains(dispatch, "IsNativeRootAsyncExit(rawExitReason)"));
    const auto nested = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    const auto prepare = ReadText(root / "src/vmx/native_nmi_delivery.cpp", state);
    Check(state, "owned nested NMI kick is observed only after complete physical capture",
        ContainsInOrder(nested, {"CaptureOwnedExit(*vcpu", "ObserveNativeNmiKick02", "DispatchOwnedExit(*vcpu"}));
    Check(state, "nested pending NMI has its own entry preparation and host-entry confirmation",
        Contains(prepare, "PrepareNativeNmiKick02") && Contains(dispatch, "ObserveNativeNmiKickHost01"));
    const auto kick = ReadText(root / "src/vmx/native_nmi_kick.cpp", state);
    const auto continuation = ReadText(root / "src/nested/native_l2_continue.cpp", state);
    Check(state, "nested NMI stepping seals physical primary capabilities before entry",
        Contains(kick, "ConfigureNativeNmiStep") && Contains(kick, "caps.primary_controls"));
    Check(state, "owned NMI monitor traps route to a continuation without retiring a guest instruction",
        Contains(nested, "IsNativeNmiWakeSource") && Contains(continuation, "IsNativeNmiStepSource"));
    Check(state, "the ordinary-exit confirmation prefix permits an owned02 step to reach physical capture",
        Contains(kick, "CanDeferNativeNmiHostConfirmation"));
    Check(state, "nested direct NMI delivery owns an independently initialized record and release gate",
        Contains(allocation, "InitializeNativeNmiInjection") && Contains(internal, "CanReleaseNativeNmiInjection"));
    Check(state, "nested injection confirmation precedes kick classification on the complete physical capture",
        ContainsInOrder(nested, {"captured &&", "ObserveNativeNmiInjection02", "ObserveNativeNmiKick02", "DispatchOwnedExit"}));
    Check(state, "nested N0 delivery uses an owned injection source in the real continuation builder",
        Contains(continuation, "IsNativeNmiInjectionSource") && Contains(kick, "PrepareNativeNmiAckFence"));
    Check(state, "interrupted injection is transferred only after the real reflection transaction completes",
        ContainsInOrder(nested, {"CommitNativeReflection", "MarkNativeNmiInjectionTransferred02"}));
    Check(state, "transferred NMI confirmation reads the first new host exit before ordinary processing",
        ContainsInOrder(dispatch, {"ObserveNativeNmiTransferHost01", "ObserveNativeNmiKickHost01", "CapturePendingNativeNestedExit"}));
    Check(state, "a healthy late NMI at the teardown marker defers through the real root entry preparation",
        ContainsInOrder(entry, {"call PrepareCurrentVcpuTeardown", "NATIVE_DISPATCH_TEARDOWN_MARKER"}) &&
        ContainsInOrder(entry, {"teardownMarkerDeferred:", "NATIVE_RESTORE_DEFERRED_STACK", "jmp HvResumeDeferredTeardown"}) &&
        ContainsInOrder(entry, {"HvResumeDeferredTeardown::", "call PrepareNativeRootNmiEntry", "vmxGuestStateCommit:"}));
    const auto stop = ReadText(root / "src/vmx/vmx_stop.cpp", state);
    Check(state, "a captured private L2 stop is authorized before ordinary VMCALL reflection",
        ContainsInOrder(nested, {"bool DispatchOwnedExit", "ClassifyNativePrivateStop", "ContinueOwnedExit", "ExitOwner"}));
    const auto busy = ReadText(root / "src/nested/native_l2_continue.cpp", state);
    Check(state, "L2 stop retirement requires the current private authorization rather than reason18 alone",
        ContainsInOrder(busy, {"if (reason == 18)", "IsNativePrivateStopSource", "Retire()"}));
    Check(state, "published private IDTs initialize the independent guard and gate its resources",
        Contains(allocation, "InitializeNativeNmiGuard") && Contains(internal, "CanReleaseNativeNmiGuard"));
    Check(state, "a physical NMI cancels an active guard before ordinary NMI entry handling",
        ContainsInOrder(entry, {"rootNmiCaptured:", "NATIVE_OBSERVE_GUARD_NMI", "NATIVE_CHECK_LATE_NMI"}));
    Check(state, "recoverable root GP poisons a guard before any recovery IRET",
        ContainsInOrder(entry, {"hvHostMsrRecovered:", "NATIVE_POISON_GUARD_GP", "add rsp, 8", "iretq"}));
    Check(state, "guest stop refuses nested execution before authorizing a VMCALL that L1 could own",
        ContainsInOrder(stop, {"if (state != VcpuLaunched", "CanReleaseNativeNestedExecution(*vcpu)",
            "&vcpu->LaunchStage,", "LaunchStageTeardown", "BeginNativeHandoff", "HvCall(HYPERVISOR_MAGIC"}));
    Check(state, "stop callback distinguishes a deferred request from native return despite a clear virtual VMXE view",
        ContainsInOrder(stop, {"HvCall(HYPERVISOR_MAGIC", "ClassifyNativeStopReturn",
            "NativeStopReturnDisposition::Deferred", "NativeStopReturnDisposition::Native", "TeardownQuiesced, 1"}));
}
}  // namespace knhv_tests
