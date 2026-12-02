#include "vmm_internal.h"
#include <cstdarg>
#include <cstdio>
#include <iostream>
#include <map>
#include <memory>
#include <string>
// the resident production state deliberately occupies complete cache lines
#pragma warning(push)
#pragma warning(disable: 4324)
#include "../src/vmx/native_stop_freeze.cpp"
#pragma warning(pop)
#include "../src/vmx/native_return_preflight.cpp"
#include "../src/vmx/native_stop_call.cpp"

namespace {
int failures = 0;
u32 current_cpu = 0, current_irql = 0, callback_count = 0, broadcast_count = 0;
u32 fault = 0, eligibility_calls = 0, physical_checks = 0, fail_physical_check = 0;
u64 tsc = 0;
u64 caller_flags = 2;
u32 disable_calls = 0, enable_calls = 0;
bool call_exception = false, force_enable = false, bypass_stop_call = false;
bool topology = true, callback_native = false, invoke_preflight = false;
std::string output;
u32 print_calls = 0, filtered_calls = 0;
u32 wrong_component_calls = 0, non_error_calls = 0;
std::array<VcpuContext, 2> vcpus{};
alignas(64) GuestContext guest_frame{};
struct DeleteMemory { void operator()(knhv_native::HostMemory* p) const { ::delete p; } };
std::unique_ptr<knhv_native::HostMemory, DeleteMemory> memory;
knhv_native::HostWindow window{};
std::map<u64, std::array<u64, 512>> tables;
constexpr u64 upper = 0xFFFF800000000000ULL;
void Check(const char* name, bool good) {
    if (!good) { ++failures; std::cout << "FAIL " << name << '\n'; }
}
void Reset() {
    current_cpu = current_irql = callback_count = broadcast_count = fault = eligibility_calls = 0;
    physical_checks = fail_physical_check = 0;
    tsc = 0; topology = true; callback_native = invoke_preflight = false; output.clear();
    caller_flags = 2; disable_calls = enable_calls = 0;
    call_exception = force_enable = bypass_stop_call = false;
    print_calls = filtered_calls = wrong_component_calls = non_error_calls = 0;
    vcpus = {}; guest_frame = {}; window = {}; tables.clear();
    g_VcpuData = vcpus.data(); g_ProcessorCount = 1; g_HvLifecycle = kHvLifecycleStopping;
    for (auto& slot : g_FrozenNativeStop.slots) slot = 0;
    g_FrozenNativeStop.owner = 0;
    memory.reset(::new knhv_native::HostMemory{});
    knhv_native::g_native_host_memory = memory.get();
    memory->ready = 1; memory->cpu_count = 1; memory->physical_bits = 48;
    memory->windows[0] = &window; window.ready = 1; window.probe_status = 2;
    window.vcpu = &vcpus[0]; window.host_pat = 0x0007040600070406ULL;
    auto& v = vcpus[0]; v.HostStackTop = reinterpret_cast<u64>(&guest_frame) + VMEXIT_FRAME_SIZE;
    knhv::InitializeNativeVmEntryControl(v.entry, reinterpret_cast<u64>(&v), v.VmcsPhys);
    guest_frame.GuestRsp = upper + 0x2008; guest_frame.GuestRip = upper + 0x10000;
    guest_frame.GuestCr0 = 0x80010033; guest_frame.GuestCr3 = 0x5000; guest_frame.GuestCr4 = 0x20;
    guest_frame.GuestEfer = 0xD01; guest_frame.GuestPat = window.host_pat;
    guest_frame.GuestCs = 0x10; guest_frame.GuestSs = 0x18; guest_frame.Rflags = 2;
    guest_frame.Rcx = HYPERVISOR_MAGIC; guest_frame.Rdx = VMCALL_RETURN_PREFLIGHT;
    tables[0x1000][256] = 0x2003; tables[0x2000][0] = 0x3003; tables[0x3000][0] = 0x4003;
    tables[0x5000][256] = 0x6003; tables[0x6000][0] = 0x7003; tables[0x7000][0] = 0x8003;
    for (u32 p = 0; p < 512; ++p) tables[0x4000][p] = tables[0x8000][p] = 0x1000003ULL + p * 4096ULL;
}
void Print(u32 target = 0) {
    const u32 previous_calls = print_calls;
    const u32 previous_wrong_component = wrong_component_calls;
    const u32 previous_non_error = non_error_calls;
    PrintNativeStopFailureDiagnostics(target);
    if (print_calls != previous_calls) {
        Check("failure evidence uses the driver component", wrong_component_calls == previous_wrong_component);
        Check("failure evidence is visible with the default filter", non_error_calls == previous_non_error);
    }
}
bool StopCallRaises() {
    __try { InvokeNativeStopCall(); }
    __except(EXCEPTION_EXECUTE_HANDLER) { return true; }
    return false;
}
void RunCases() {
    Reset();
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "hidden");
    Check("default Windows mask filters information", output.empty() && filtered_calls == 1);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "visible");
    Check("default Windows mask transmits errors", output == "visible" && filtered_calls == 1);
    Reset(); topology = false;
    Check("caller remains rejected", !RunFrozenNativeStop(0) && callback_count == 0);
    Print(); Check("caller rejection reported", output.find("stage=caller") != std::string::npos);
    Reset(); vcpus[0].nested = knhv::NativeNestedReleaseDisposition::Active;
    Check("nested owner still rejects before broadcast", !RunFrozenNativeStop(0) && broadcast_count == 0);
    Print(); Check("eligibility records rejected CPU", output.find("reject_cpu=0") != std::string::npos);
    Reset(); callback_native = true;
    Check("successful frozen stop unchanged", RunFrozenNativeStop(0) && callback_count == 1);
    Reset(); invoke_preflight = true;
    Check("preflight succeeds through actual adapter", !RunFrozenNativeStop(0) && guest_frame.Rax == 1 && callback_count == 1);
    const u32 success_physical_checks = physical_checks;
    Print(); Check("successful preflight is distinguished", output.find("preflight=ready") != std::string::npos);
    ResetNativeStopFailureDiagnostics(0); output.clear(); Print();
    Check("a worker that never enters freeze cannot reuse old evidence",
        output.find("unavailable=1") != std::string::npos && output.find("preflight=") == std::string::npos);
    for (const u64 entry_flags : {2ULL, 0x202ULL}) {
        Reset(); invoke_preflight = true; caller_flags = entry_flags;
        Check("private stop clears IF before the real proof adapter",
            !RunFrozenNativeStop(0) && guest_frame.Rax == 1 &&
            (vcpus[0].NativeReturnProof.preflight.rflags & 0x200U) == 0);
        Check("successful private stop restores caller IF", caller_flags == entry_flags);
        Reset(); invoke_preflight = true; caller_flags = entry_flags; tables[0x4000][1] = 0;
        Check("mapping deferral still returns", !RunFrozenNativeStop(0) && guest_frame.Rax == 0);
        Check("mapping deferral restores caller IF", caller_flags == entry_flags);
        Reset(); caller_flags = entry_flags; call_exception = force_enable = true;
        Check("stop SEH propagates to its caller", StopCallRaises());
        Check("stop SEH restores caller IF", caller_flags == entry_flags);
    }
    Reset(); invoke_preflight = bypass_stop_call = true; caller_flags = 0x202;
    Check("direct IF enabled preflight remains rejected",
        !RunFrozenNativeStop(0) && guest_frame.Rax == 0 &&
        g_StopDiagnostics[0].preflight.stage == knhv::NativeStopReturnStage::Proof);
    Print();
    Check("IF rejection records its precise proof predicate",
        output.find("proof_reject=0x200") != std::string::npos);
    Check("IF rejection records architectural source fields",
        output.find("rflags=0x202 cs=0x10 ss=0x18 len=3") != std::string::npos);
    Reset(); invoke_preflight = true; tables[0x4000][1] = 0;
    Check("missing owned stack mapping remains rejected", !RunFrozenNativeStop(0) && guest_frame.Rax == 0);
    Print(); Check("mapping status is reported", output.find("preflight=mapping") != std::string::npos);
    Check("unmapped status is the real walker result", g_StopDiagnostics[0].preflight.mapping_status ==
        static_cast<u32>(knhv::NativeReturnMappingStatus::Unmapped));
    Reset(); invoke_preflight = true; tables[0x8000][1] += 0x1000;
    Check("stale host stack mapping remains rejected", !RunFrozenNativeStop(0) && guest_frame.Rax == 0);
    Check("PFN mismatch differs from missing mapping", g_StopDiagnostics[0].preflight.mapping_status ==
        static_cast<u32>(knhv::NativeReturnMappingStatus::PhysicalMismatch));
    Reset(); invoke_preflight = true;
    const u64 first_attempt = static_cast<u64>(g_StopDiagnostics[0].issued) + 1;
    for (u32 attempt = 0; attempt < 32; ++attempt) {
        tables[0x4000][1] = 0; guest_frame.R8 = guest_frame.R9 = 0;
        Check("retry remains rejected", !RunFrozenNativeStop(0));
        output.clear(); Print();
        Check("retry evidence refreshed", output.find("preflight=mapping") != std::string::npos);
        Check("retry generation increases", g_StopDiagnostics[0].attempt == first_attempt + attempt &&
            g_StopDiagnostics[0].attempt == static_cast<u64>(g_StopDiagnostics[0].completed));
    }
    const char* const stages[]{"arguments", "owner", "binding", "window", "proof", "identity"};
    for (u32 index = 0; index < 6; ++index) {
        Reset(); invoke_preflight = true; fault = index + 1;
        if (fault == 6) fail_physical_check = success_physical_checks;
        Check("preflight short circuit remains rejected", !RunFrozenNativeStop(0) && guest_frame.Rax == 0);
        Print(); Check("preflight short circuit has exact cause", output.find(std::string("preflight=") + stages[index]) != std::string::npos);
    }
    Reset(); g_FrozenNativeStop.slots[static_cast<u32>(Slot::Epoch)] = -1;
    Check("epoch overflow remains rejected", !RunFrozenNativeStop(0) && broadcast_count == 0);
    Print(); Check("epoch overflow diagnosed", output.find("stage=epoch") != std::string::npos);
    Reset(); vcpus[0].State = VcpuTearingDown;
    Check("nonreleased CPU remains ineligible", !RunFrozenNativeStop(0) && broadcast_count == 0 && eligibility_calls == 1);
    Print(); Check("prebarrier failure does not inherit old masks", output.find("expected=0x0") != std::string::npos);
    Reset(); g_ProcessorCount = 2; vcpus[1].nested = knhv::NativeNestedReleaseDisposition::Invalid;
    Check("first failing peer prevents broadcast", !RunFrozenNativeStop(0) && broadcast_count == 0 && eligibility_calls == 2);
    Print(); Check("peer reason retained without second scan", output.find("reject_cpu=1 nested=2") != std::string::npos);
    Reset(); g_FrozenNativeStop.slots[0] = static_cast<LONG64>(knhv::NativeStopFreezePhase::Cancelled);
    Check("unjoined freeze cannot begin", !RunFrozenNativeStop(0) && broadcast_count == 0);
    Print(); Check("begin failure distinguished", output.find("stage=begin") != std::string::npos);
    Reset(); fault = 8;
    Check("IPI identity failure never calls stop", !RunFrozenNativeStop(0) && callback_count == 0 && broadcast_count == 1);
    Print(); Check("broadcast without callback diagnosed", output.find("stage=freeze broadcast=1 callback=0") != std::string::npos);
    Reset(); fault = 9; callback_native = true;
    Check("post caller recheck preserved", !RunFrozenNativeStop(0) && callback_count == 1);
    Print(); Check("post caller failure diagnosed", output.find("stage=post-caller") != std::string::npos);
    Reset(); g_FrozenNativeStop.owner = 1;
    Check("busy owner remains rejected", !RunFrozenNativeStop(0));
    g_FrozenNativeStop.owner = 0; Print();
    Check("busy owner cannot print older completed attempt", output.find("entry_reject=2") != std::string::npos && output.find("preflight=") == std::string::npos);
    Reset(); current_irql = IPI_LEVEL;
    Check("nonpassive rejected", !RunFrozenNativeStop(0));
    Print(); Check("no IPI printing", output.empty());
    current_irql = PASSIVE_LEVEL; Print();
    Check("IRQL rejection cannot report older completion", output.find("entry_reject=1") != std::string::npos);
    Reset(); Check("null preflight remains invalid", !HandleNativeReturnPreflight(nullptr));
    Check("invalid target rejected", !RunFrozenNativeStop(64)); Print(64); Check("invalid target not indexed", output.empty());
}
}
VcpuContext* g_VcpuData = nullptr;
u32 g_ProcessorCount = 0, g_LinearAddressBits = 48;
volatile LONG g_HvLifecycle = kHvLifecycleStopping;
bool g_CetVmcsEnabled = false;
namespace knhv_native { HostMemory* g_native_host_memory = nullptr; }
u32 CurrentProcessorIndex() { return current_cpu; }
u32 KeGetCurrentIrql() { return current_irql; }
USHORT KeQueryActiveGroupCount() { return topology ? 1 : 2; }
ULONG KeQueryActiveProcessorCountEx(USHORT) { return g_ProcessorCount; }
KAFFINITY KeQueryGroupAffinity(USHORT) { return knhv::NativeStopFreezeMask(g_ProcessorCount); }
void KeGetCurrentProcessorNumberEx(PROCESSOR_NUMBER* p) { *p = {}; p->Number = static_cast<BYTE>(current_cpu); }
ULONG KeGetProcessorIndexFromNumber(PROCESSOR_NUMBER* p) { return p->Number; }
LONG KeGetProcessorNumberFromIndex(ULONG cpu, PROCESSOR_NUMBER* p) { *p = {}; p->Number = static_cast<BYTE>(cpu); return 0; }
ULONG_PTR KeIpiGenericCall(ULONG_PTR (*callback)(ULONG_PTR), ULONG_PTR context) {
    ++broadcast_count; current_irql = IPI_LEVEL;
    if (fault == 8) topology = false;
    callback(context); current_irql = PASSIVE_LEVEL; return 0;
}
ULONG_PTR StopHvCallback(ULONG_PTR) {
    ++callback_count; auto& v = vcpus[0];
    if (invoke_preflight) {
        v.State = VcpuTearingDown; v.LaunchStage = LaunchStageTeardown; v.TeardownRequest = 1;
        auto binding = MakeNativeHandoffBinding(v, 0, 0, 0);
        Check("handoff armed", knhv::BeginNativeHandoff(v.NativeHandoff, binding));
        ++v.VmExitCount; v.LastGuestRip = guest_frame.GuestRip; v.LastGuestRsp = guest_frame.GuestRsp; v.LastRflags = guest_frame.Rflags;
        if (fault == 1) guest_frame.R8 = 1;
        if (fault == 2) v.HostStackTop += 64;
        if (fault == 3) v.has_entry = false;
        if (fault == 4) window.ready = 0;
        if (fault == 5) v.NativeReturnProof.phase = knhv::NativeReturnProofPhase::Prepared;
        if (bypass_stop_call) HvCall(HYPERVISOR_MAGIC, VMCALL_UNLOAD, 0, 0);
        else InvokeNativeStopCall();
        knhv::CancelNativeHandoff(v.NativeHandoff, binding);
        v.State = VcpuLaunched; v.LaunchStage = LaunchStageGuestActive; v.TeardownRequest = 0;
    }
    if (fault == 9) topology = false;
    v.native = callback_native; return 0;
}
bool CanReleaseNativeNestedExecution(const VcpuContext& v) { ++eligibility_calls; return v.nested == knhv::NativeNestedReleaseDisposition::Released; }
knhv::NativeNestedReleaseDisposition ClassifyNativeNestedExecution(const VcpuContext& v) { ++eligibility_calls; return v.nested; }
bool IsNativeProcessorReleased(const VcpuContext& v) { return v.native; }
u64 FixtureFlags() { return caller_flags; }
void FixtureDisable() { ++disable_calls; caller_flags &= ~0x200ULL; }
void FixtureEnable() { ++enable_calls; caller_flags |= 0x200ULL; }
void HvCall(u64 magic, u64 command, u64 arg1, u64 arg2) {
    Check("private call arguments preserved",
        magic == HYPERVISOR_MAGIC && command == VMCALL_UNLOAD && arg1 == 0 && arg2 == 0);
    if (force_enable) FixtureEnable();
    if (call_exception) RaiseException(0xE0424242, 0, 0, nullptr);
    guest_frame.Rflags = caller_flags;
    vcpus[0].LastRflags = caller_flags;
    HandleNativeReturnPreflight(&guest_frame);
}
u64 FixtureTsc() { return ++tsc; }
u64 FixtureCr0() { return 0x80010033; } u64 FixtureCr3() { return 0x1000; } u64 FixtureCr4() { return 0x20; }
u64 FixtureMsr(u32 msr) { return msr == MSR_IA32_EFER ? 0xD01 : 0; }
u64 HvVmPtrSt(u64* p) { *p = vcpus[0].VmcsPhys; return 0; }
bool VmReadChecked(u32 field, u64* value) { *value = field == GUEST_CR3 ? guest_frame.GuestCr3 : 0; return true; }
ULONG DbgPrintEx(ULONG component, ULONG level, const char* format, ...) {
    Check("logging only at passive", current_irql == PASSIVE_LEVEL);
    ++print_calls;
    if (component != DPFLTR_IHVDRIVER_ID) ++wrong_component_calls;
    if (level != DPFLTR_ERROR_LEVEL) ++non_error_calls;
    const ULONG importance = level < 32 ? 1UL << level : level;
    constexpr ULONG default_mask = 1;
    if ((importance & default_mask) == 0) { ++filtered_calls; return 0; }
    char text[2048]{}; va_list args; va_start(args, format);
    static_cast<void>(vsnprintf(text, sizeof(text), format, args));
    va_end(args); output += text; return 0;
}
namespace knhv_native {
knhv::NativeMemoryStatus CheckNativePhysicalContext(const HostWindow&, u64) {
    return ++physical_checks == fail_physical_check ? knhv::NativeMemoryStatus::HostFailure : knhv::NativeMemoryStatus::Success;
}
u64* FindOwnedTable(HostMemory&, u64 address) {
    auto found = tables.find(address); return address < 0x5000 && found != tables.end() ? found->second.data() : nullptr;
}
knhv::NativeMemoryResult ReadNativePhysical(HostWindow&, const knhv::NativePhysicalSpan* spans,
    u32, void* destination, u32, u64, bool) {
    const u64 address = spans[0].address;
    const auto found = tables.find(address & ~0xFFFULL);
    const u64 value = found == tables.end() ? upper + 0x123450 : found->second[(address & 0xFFF) / 8];
    std::memcpy(destination, &value, sizeof(value));
    return {knhv::NativeMemoryStatus::Success, 8};
}
}
int main() { RunCases(); std::cout << "failures=" << failures << '\n'; return failures == 0 ? 0 : 1; }
