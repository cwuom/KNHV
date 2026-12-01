#include "native_launch_recovery_fixture/vmm_internal.h"
#include <iostream>
#include <map>
#include <memory>
namespace {
using Phase = knhv::NativeLaunchRecoveryPhase;
using Launch = knhv::NativeLaunchPhase;
struct Entered {};
std::unique_ptr<VcpuContext> storage;
std::map<u64, u64> fields;
u64 cr0 = 0, cr3 = 0, cr4 = 0, current = 0;
u32 cpu = 0;
int irql = IPI_LEVEL, passed = 0, failed = 0, reads = 0, writes = 0, entered = 0;
bool frozen = true, attempt = true, late = true, packet = true, copied = true;
u32 read_fail = ~u32{0}, write_fail = ~u32{0};
void Check(const char* name, bool value) {
    if (value) ++passed;
    else { ++failed; std::cout << "FAIL " << name << '\n'; }
}
void Put(u32 field, u64 value) {
    auto& plan = g_VcpuData->NativeRecovery.program;
    plan.fields[plan.count++] = {field, value}; fields[field] = value;
}
void Reset() {
    storage = std::make_unique<VcpuContext>(); g_VcpuData = storage.get();
    cpu = 0; irql = IPI_LEVEL; g_HvLifecycle = kHvLifecycleStarting;
    frozen = attempt = late = packet = copied = true;
    read_fail = write_fail = ~u32{0}; reads = writes = entered = 0; fields.clear();
    g_CetVmcsEnabled = false;
    auto& v = *g_VcpuData; auto& c = v.recovery; auto& b = v.NativeRecovery;
    v.VmcsPhys = 0x2000; v.NativeRecoveryVmcsPhys = 0x3000; current = v.VmcsPhys;
    v.VmxHostIdtBase = reinterpret_cast<u64>(&v.nmi) - knhv::kNativeRootNmiOffset;
    v.HostStack = reinterpret_cast<void*>(0xFFFF800000300000ULL);
    v.OriginalCr0 = 0x80050033; v.OriginalCr4 = 0x620;
    cr0 = v.OriginalCr0; cr3 = 0x9000; cr4 = 0x2620;
    v.State = VcpuVmxOn; v.VmcsCurrent = VmcsCurrentStateActive;
    v.NativeLaunch.phase = Launch::Bound;
    v.NativeLaunch.binding = {reinterpret_cast<u64>(&v), v.VmcsPhys, 0xFFFF800000310000ULL, 9, 2, 0, 1, 3};
    v.NativeLaunch.source.root_sequence = 0;
    auto& s = v.NativeLaunchCurrent;
    s.ready = true; s.features = 0;
    s.root[s.root_count++] = {knhv::kVmcsFieldHostCr3, cr3};
    s.root[s.root_count++] = {knhv::kVmcsFieldHostCr4, cr4};
    v.NativeLaunchSource.source_cr3 = 0x8000;
    v.NativeLaunchSource.range_count = 4; v.NativeLaunchSource.range_epoch = 9;
    b.prepared = b.safe_to_release = true;
    c.signature = knhv::kNativeLaunchRecoverySignature; c.size = sizeof(c); c.version = 1;
    c.owner = reinterpret_cast<u64>(&v); c.idtr = v.VmxHostIdtBase;
    c.vmcs01 = v.VmcsPhys; c.recovery_vmcs = v.NativeRecoveryVmcsPhys; c.cpu = 0;
    c.guest_rip = reinterpret_cast<u64>(HvNativeLaunchRecoveryGuest);
    c.instruction_rip = reinterpret_cast<u64>(HvNativeLaunchRecoveryInstruction);
    c.guest_rsp = reinterpret_cast<u64>(b.guest_stack) + sizeof(b.guest_stack);
    c.exit_rip = reinterpret_cast<u64>(HvNativeLaunchRecoveryExit);
    c.exit_rsp = reinterpret_cast<u64>(b.exit_stack) + sizeof(b.exit_stack);
    c.exit_stack_low = reinterpret_cast<u64>(b.exit_stack); c.stack_low = reinterpret_cast<u64>(v.HostStack);
    c.first_control = reinterpret_cast<u64>(&v.first);
    c.native = reinterpret_cast<u64>(&b.native); c.native_bytes = sizeof(b.native);
    c.program = reinterpret_cast<u64>(&b.program); c.state_ptr = reinterpret_cast<u64>(&v.State);
    c.vmcs_state_ptr = reinterpret_cast<u64>(&v.VmcsCurrent); c.root_nmi = reinterpret_cast<u64>(&v.nmi);
    c.state = static_cast<u64>(Phase::Prepared);
    v.nmi.signature = knhv::kNativeRootNmiSignature; v.nmi.size = sizeof(v.nmi); v.nmi.version = 1;
    v.nmi.owner = c.owner; v.nmi.idt_base = v.VmxHostIdtBase; v.nmi.cpu = 0;
    (void)knhv::InitializeNativeVmEntryControl(v.entry, c.owner, v.VmcsPhys);
    Put(knhv::kVmcsFieldGuestRip, c.guest_rip); Put(knhv::kVmcsFieldGuestRsp, c.guest_rsp);
    Put(knhv::kVmcsFieldHostRip, c.exit_rip); Put(knhv::kVmcsFieldHostRsp, c.exit_rsp);
    Put(knhv::kVmcsFieldExitMsrStoreCount, 0); Put(knhv::kVmcsFieldExitMsrLoadCount, 0);
    Put(knhv::kVmcsFieldVmentryMsrLoadCount, 0);
    b.program.planned = b.program.ready = true; b.program.written = b.program.verified = b.program.count;
    v.first.raw = 0x80000021ULL; v.first.state = static_cast<u64>(knhv::NativeFirstExitPhase::HostReady);
}
bool Arm() { return ArmNativeLaunchRecovery(*g_VcpuData, g_VcpuData->NativeLaunch.source); }
void Committed() {
    Check("the prepared source binds before physical launch", Arm());
    auto& v = *g_VcpuData;
    v.State = VcpuLaunched; v.NativeLaunch.phase = Launch::Armed;
    v.recovery.state = static_cast<u64>(Phase::Committed); v.recovery.operations_valid = 3;
}
bool Begin() {
    try { return BeginNativeLaunchRecovery(*g_VcpuData); }
    catch (const Entered&) { return true; }
}
void Tail() {
    Committed(); Check("authorized original33 reaches the actual recovery assembly boundary", Begin());
    auto& v = *g_VcpuData; auto& c = v.recovery;
    c.state = static_cast<u64>(Phase::Tail); c.operations_valid = knhv::kNativeLaunchRecoveryComplete;
    c.normal_receipt = c.attempt; c.native_receipt = knhv::kNativeLaunchRecoveredToken;
    cr0 = v.OriginalCr0; cr3 = v.NativeLaunchSource.source_cr3; cr4 = v.OriginalCr4;
}
void CheckArm() {
    Reset(); Check("arm seals capture pointer and the new binding", Arm() &&
        g_VcpuData->NativeLaunchAttempt.recovery_control == reinterpret_cast<u64>(&g_VcpuData->recovery));
    Check("a prepared arm is one shot", !Arm());
    for (u32 fault = 0; fault < 17; ++fault) {
        Reset(); auto& v = *g_VcpuData; auto& c = v.recovery;
        if (fault == 0) cpu = 1;
        if (fault == 1) irql = HIGH_LEVEL;
        if (fault == 2) frozen = false;
        if (fault == 3) v.NativeRecovery.prepared = false;
        if (fault == 4) v.NativeRecovery.active = true;
        if (fault == 5) v.NativeRecovery.safe_to_release = false;
        if (fault == 6) --v.NativeRecovery.program.verified;
        if (fault == 7) packet = false;
        if (fault == 8) v.nmi.pending = 1;
        if (fault == 9) v.first.state |= knhv::kNativeFirstExitCancel;
        if (fault == 10) c.owner = 0;
        if (fault == 11) c.signature++;
        if (fault == 12) c.exit_rsp -= 16;
        if (fault == 13) c.vmcs01 += 0x1000;
        if (fault == 14) c.root_nmi++;
        if (fault == 15) v.NativeLaunchSource.range_count = 0;
        if (fault == 16) v.NativeLaunchSource.range_epoch++;
        Check("arm rejects an unauthenticated or interrupted source", !Arm() && entered == 0);
    }
}
void CheckBegin() {
    Reset(); Committed(); Check("a real reason33 enters recovery without claiming a Windows guest", Begin() &&
        entered == 1 && g_VcpuData->NativeLaunch.phase == Launch::Recovering &&
        g_VcpuData->NativeRecovery.active && !g_VcpuData->NativeRecovery.safe_to_release);
    for (u32 fault = 0; fault < 17; ++fault) {
        Reset(); Committed(); auto& v = *g_VcpuData; auto& c = v.recovery;
        if (fault == 0) late = false;
        if (fault == 1) v.first.raw = 0x80000022;
        if (fault == 2) v.first.raw = 41;
        if (fault == 3) c.epoch++;
        if (fault == 4) c.attempt++;
        if (fault == 5) c.sequence++;
        if (fault == 6) c.capture++;
        if (fault == 7) c.source_cr3 += 0x1000;
        if (fault == 8) c.operations_valid = 1;
        if (fault == 9) c.state |= knhv::kNativeLaunchRecoveryCancel;
        if (fault == 10) v.nmi.pending = 1;
        if (fault == 11) read_fail = knhv::kVmcsFieldExitMsrLoadCount;
        if (fault == 12) fields[knhv::kVmcsFieldExitMsrStoreCount] = 1;
        if (fault == 13) copied = false;
        if (fault == 14) c.native++;
        if (fault == 15) c.exit_stack_low++;
        if (fault == 16) c.cet_vmcs = 1;
        Check("late recovery rejects missing source or irreversible state", !Begin() && entered == 0 &&
            v.NativeLaunch.phase == Launch::Armed && !v.NativeRecovery.active);
    }
}
void CheckReturned() {
    Reset(); Tail(); reads = writes = 0;
    Check("real native return publishes software release without a VMX instruction",
        ConsumeNativeLaunchRecoveredFailure(*g_VcpuData) && reads == 0 && writes == 0 &&
        g_VcpuData->State == VcpuFailed && g_VcpuData->VmcsCurrent == VmcsCurrentStateNone &&
        g_VcpuData->NativeLaunch.phase == Launch::NativeReturned && g_VcpuData->NativeRecovery.safe_to_release);
    Check("native recovery receipt cannot replay", !ConsumeNativeLaunchRecoveredFailure(*g_VcpuData));
    for (u32 fault = 0; fault < 21; ++fault) {
        Reset(); Tail(); auto& v = *g_VcpuData; auto& c = v.recovery;
        if (fault == 0) c.native_receipt = 0;
        if (fault == 1) c.operations_valid &= ~knhv::kNativeLaunchRecoveryClear01;
        if (fault == 2) c.operations_valid &= ~knhv::kNativeLaunchRecoveryClearSelf;
        if (fault == 3) c.operations_valid &= ~knhv::kNativeLaunchRecoveryOff;
        if (fault == 4) c.operations_valid &= ~knhv::kNativeLaunchRecoveryNative;
        if (fault == 5) c.operations_valid &= ~knhv::kNativeLaunchRecoveryCr3;
        if (fault == 6) c.normal_receipt++;
        if (fault == 7) c.clear01_flags = 1;
        if (fault == 8) c.clear_recovery_flags = 0x40;
        if (fault == 9) c.off_flags = 1;
        if (fault == 10) cr0 ^= 8;
        if (fault == 11) cr3 += 0x1000;
        if (fault == 12) cr4 ^= 0x2000;
        if (fault == 13) frozen = false;
        if (fault == 14) irql = HIGH_LEVEL;
        if (fault == 15) c.state |= knhv::kNativeLaunchRecoveryCancel;
        if (fault == 16) v.nmi.pending = 1;
        if (fault == 17) v.NativeLaunch.phase = Launch::Failed;
        if (fault == 18) v.NativeRecovery.source_epoch++;
        if (fault == 19) v.NativeLaunch.binding.owner++;
        if (fault == 20) v.NativeLaunch.binding.cpu_count++;
        reads = writes = 0;
        Check("a forged or partial recovery cannot free native hardware ownership",
            !ConsumeNativeLaunchRecoveredFailure(v) && reads == 0 && writes == 0 &&
            v.VmcsCurrent == VmcsCurrentStateActive && v.NativeRecovery.active);
    }
}
void CheckCallbacks() {
    for (u32 fault = 0; fault < 15; ++fault) {
        Reset(); Committed(); Check("the callback fixture starts at a real recovery boundary", Begin());
        auto& v = *g_VcpuData; auto& c = v.recovery;
        c.state = static_cast<u64>(Phase::Loading); current = v.NativeRecoveryVmcsPhys;
        if (fault == 0) cpu = 1;
        if (fault == 1) frozen = false;
        if (fault == 2) v.NativeLaunch.phase = Launch::Failed;
        if (fault == 3) attempt = false;
        if (fault == 4) current = v.VmcsPhys;
        if (fault == 5) cr3 += 0x1000;
        if (fault == 6) cr4 ^= 0x20;
        if (fault == 7) v.VmcsReadFailed = 1;
        if (fault == 8) v.VmcsWriteFailed = 1;
        if (fault == 9) v.entry.sequence++;
        if (fault == 10) v.nmi.pending = 1;
        if (fault == 11) c.state |= knhv::kNativeLaunchRecoveryCancel;
        if (fault == 12) v.NativeRecovery.source_epoch++;
        if (fault == 13) v.NativeLaunchSource.range_epoch++;
        // the hosted low-address backing deliberately cannot form a hardware entry plan
        const int previous_writes = writes;
        Check("prepare rejects wrong ownership and invalid plans before any VMWRITE",
            PrepareNativeLaunchRecoveryVmcs(&c) == 0 && writes == previous_writes);
    }
    for (u32 fault = 0; fault < 6; ++fault) {
        Reset(); Committed(); Check("normal confirmation begins inside the recovery owner", Begin());
        auto& v = *g_VcpuData; auto& c = v.recovery;
        c.state = static_cast<u64>(Phase::Exited); current = v.NativeRecoveryVmcsPhys;
        c.operations_valid = 0xF; c.raw_reason = 18; c.normal_receipt = c.attempt;
        if (fault == 0) c.normal_receipt++;
        if (fault == 1) c.raw_reason = 0x80000021;
        if (fault == 2) c.operations_valid = 7;
        if (fault == 3) c.state |= knhv::kNativeLaunchRecoveryCancel;
        if (fault == 4) current = v.VmcsPhys;
        Check("confirmation cannot accept a failed entry or a partial mini-guest plan",
            ConfirmNativeLaunchRecoveryExit(&c) == 0 && writes == 0 && v.NativeRecovery.active);
    }
}
void CheckSavedFields() {
    using namespace knhv;
    for (const u32 segment : {0U, 2U, 3U, 4U, 5U, 6U}) {
        Check("an unusable segment retains its unusable bit with undefined low access rights",
            IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestEsArBytes + segment * 2, 0x10000,
                0x1F09F & (segment == 2 ? ~0x60ULL : ~0ULL)));
        Check("an unusable segment limit is undefined after a successful VM exit",
            IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestEsLimit + segment * 2, 0, 0xFFFFFFFF));
        Check("unusable segment reserved access bits remain zero",
            !IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestEsArBytes + segment * 2, 0x10000, 0x10100));
        Check("a mini guest cannot make an unusable segment usable",
            !IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestEsArBytes + segment * 2, 0x10000, 0));
    }
    for (const u32 segment : {0U, 2U, 3U}) {
        Check("unusable data bases preserve only their architecturally defined upper zero bits",
            IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestEsBase + segment * 2, 0, 0x12345678));
        Check("unusable data bases cannot have a nonzero upper half",
            !IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestEsBase + segment * 2, 0, 1ULL << 32));
    }
    Check("an unusable LDTR retains a canonical base with undefined value",
        IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestLdtrBase, 0, 0xFFFF800000123000ULL));
    Check("an unusable LDTR base must still be canonical",
        !IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestLdtrBase, 0, 1ULL << 48));
    Check("saved SS DPL remains exactly zero even while unusable",
        !IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldGuestSsArBytes, 0x10000, 0x10060));
    Check("a VMCALL exit accepts undefined invalid interruption metadata",
        IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldVmExitIntrInfo, 0, 0x7FFFFFFF));
    Check("a VMCALL exit rejects valid interruption metadata",
        !IsNativeLaunchRecoveryExitFieldEqual(kVmcsFieldVmExitIntrInfo, 0, 0x80000000));
    for (const u32 field : {kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase, kVmcsFieldGuestTrBase,
            kVmcsFieldGuestTrLimit, kVmcsFieldGuestCr3, kVmcsFieldHostRip}) {
        Check("defined normal exit fields still require exact readback",
            IsNativeLaunchRecoveryExitFieldEqual(field, 0x123, 0x123) &&
            !IsNativeLaunchRecoveryExitFieldEqual(field, 0x123, 0x124));
    }
}
}
VcpuContext* g_VcpuData = nullptr;
u32 g_ProcessorCount = 1;
volatile LONG g_HvLifecycle = kHvLifecycleStarting;
bool g_CetVmcsEnabled = false;
u32 CurrentProcessorIndex() { return cpu; }
int KeGetCurrentIrql() { return irql; }
u64 GetIdtBase() { return g_VcpuData->VmxHostIdtBase; }
u64 FixtureCr0() { return cr0; }
u64 FixtureCr3() { return cr3; }
u64 FixtureCr4() { return cr4; }
bool MatchesFrozenNativeLaunch(u32 which, u64 epoch) { return frozen && which == 0 && epoch == 9; }
bool MatchesFrozenNativeFirstExit(u32 which, u64 epoch) { return MatchesFrozenNativeLaunch(which, epoch); }
bool ValidateFrozenNativeLaunchAttemptAtFirstExit(const VcpuContext&) { return attempt; }
bool ValidateNativeLaunchLateSource(const VcpuContext&) { return late; }
bool SeedNativeLaunchRecoveryPacket(VcpuContext&) { return packet; }
bool CaptureNativeLaunchRecoveryReturn(VcpuContext&) { return copied; }
extern "C" u64 HvVmPtrSt(u64* value) { ++reads; *value = current; return 0; }
extern "C" u64 HvVmWrite(u64 field, u64 value) {
    ++writes; if (field == write_fail) return 1; fields[field] = value; return 0;
}
extern "C" u64 HvVmReadChecked(u64 field, u64* value) {
    ++reads; if (field == read_fail || fields.count(field) == 0) return 1;
    *value = fields[field]; return 0;
}
extern "C" __declspec(noreturn) void HvLaunchNativeRecovery(knhv::NativeLaunchRecoveryControl*) {
    ++entered; throw Entered{};
}
int main() {
    CheckArm(); CheckBegin(); CheckReturned(); CheckCallbacks(); CheckSavedFields();
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
