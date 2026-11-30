#include "vmm_internal.h"

namespace {

bool Owner(const VcpuContext& vcpu, u32 cpu) {
    const auto* state = NativeSspBridgeState(vcpu);
    return state != nullptr && state->signature == knhv::kNativeSspBridgeSignature &&
        state->size == sizeof(*state) && state->version == 1 && state->owner == reinterpret_cast<u64>(&vcpu) &&
        state->idt == vcpu.VmxHostIdtBase && state->cpu == cpu && state->vmcs01 == vcpu.VmcsPhys &&
        vcpu.HostStackTop >= VMEXIT_FRAME_SIZE && state->frame == vcpu.HostStackTop - VMEXIT_FRAME_SIZE;
}

bool AllowsBoth(u64 capability, u32 bit) {
    return (static_cast<u32>(capability) & bit) == 0 &&
        (static_cast<u32>(capability >> 32) & bit) != 0;
}

bool ControlsAllowTransition() {
    u64 basic = 0, entry = 0, exit = 0, pin = 0, primary = 0, fixed0 = 0;
    if (!ReadMsrSafe(MSR_IA32_VMX_BASIC, &basic) ||
        !ReadMsrSafe(ControlMsr(basic, MSR_IA32_VMX_ENTRY_CTLS, MSR_IA32_VMX_TRUE_ENTRY_CTLS), &entry) ||
        !ReadMsrSafe(ControlMsr(basic, MSR_IA32_VMX_EXIT_CTLS, MSR_IA32_VMX_TRUE_EXIT_CTLS), &exit) ||
        !ReadMsrSafe(ControlMsr(basic, MSR_IA32_VMX_PINBASED_CTLS, MSR_IA32_VMX_TRUE_PINBASED_CTLS), &pin) ||
        !ReadMsrSafe(ControlMsr(basic, MSR_IA32_VMX_PROCBASED_CTLS, MSR_IA32_VMX_TRUE_PROCBASED_CTLS), &primary) ||
        !ReadMsrSafe(MSR_IA32_VMX_CR4_FIXED0, &fixed0)) return false;
    return AllowsBoth(entry, VM_ENTRY_LOAD_CET_STATE) && AllowsBoth(exit, VM_EXIT_LOAD_CET_STATE) &&
        (static_cast<u32>(pin) & (1U << 5)) == 0 &&
        (static_cast<u32>(pin >> 32) & (1U << 3)) != 0 &&
        (static_cast<u32>(primary) & (1U << 22)) == 0 && (fixed0 & CR4_CET) == 0;
}

struct BootstrapOps {
    VcpuContext& vcpu;
    GuestContext& context;
    u32 cpu;
    bool Identity() const {
        u64 current = 0;
        const auto* entry = NativeEntryControl(vcpu);
        return Owner(vcpu, cpu) && CurrentProcessorIndex() == cpu &&
            reinterpret_cast<u64>(&context) == NativeSspBridgeState(vcpu)->frame &&
            context.HaltVm == 0 && context.AbortVm == 0 &&
            InterlockedCompareExchange(&g_HvLifecycle, 0, 0) == kHvLifecycleStarting &&
            InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuLaunched && entry != nullptr &&
            entry->phase == knhv::NativeVmEntryPhase::Root01 &&
            knhv::IsNativeVmEntryControlValid(*entry, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) &&
            VmxOk(HvVmPtrSt(&current)) && current == vcpu.VmcsPhys;
    }
    bool Read(u32 field, u64& value) const { return VmReadChecked(field, &value); }
    bool Write(u32 field, u64 value) const { return VmWriteChecked(field, value); }
    bool ControlsAllowTransition() const { return ::ControlsAllowTransition(); }
    bool RootCetInactive() const {
        u64 cet = 0, ist = 0;
        if (!ReadMsrSafe(MSR_IA32_S_CET, &cet) || !ReadMsrSafe(MSR_IA32_INTERRUPT_SSP_TABLE, &ist)) return false;
        return NativeSspBridgeState(vcpu)->bootstrap_phase == static_cast<u64>(knhv::NativeCetBootstrapPhase::Uncaptured)
            ? (cet & IA32_CET_ENABLE_MASK) == 0 : cet == 0 && ist == 0;
    }
};
}  // namespace

bool InitializeNativeSspBridgeState(VcpuContext& vcpu, u32 cpu) {
    if (vcpu.VmxHostIdt == nullptr || vcpu.HostStackTop < VMEXIT_FRAME_SIZE || vcpu.VmcsPhys == 0) return false;
    auto* state = new (NativeSspBridgeState(vcpu)) knhv::NativeSspBridgeControl{};
    state->size = sizeof(*state); state->version = 1;
    state->owner = reinterpret_cast<u64>(&vcpu); state->idt = vcpu.VmxHostIdtBase;
    state->frame = vcpu.HostStackTop - VMEXIT_FRAME_SIZE; state->vmcs01 = vcpu.VmcsPhys; state->cpu = cpu;
    state->current_state_ptr = reinterpret_cast<u64>(&vcpu.VmcsCurrent);
    state->last_clear_flags_ptr = reinterpret_cast<u64>(&vcpu.LastVmclearFlags);
    state->signature = knhv::kNativeSspBridgeSignature;
    return Owner(vcpu, cpu) && (state->frame & 63U) == 0;
}

bool ConfigureNativeCetBootstrap(VcpuContext& vcpu) {
    const u32 cpu = CurrentProcessorIndex();
    if (!Owner(vcpu, cpu)) return false;
    auto& state = *NativeSspBridgeState(vcpu);
    if (!g_CetVmcsEnabled) return true;
    if (!ControlsAllowTransition()) return false;
    int registers[4]{};
    __cpuid(registers, static_cast<int>(0x80000000U));
    if (static_cast<u32>(registers[0]) < 0x80000008U) return false;
    __cpuidex(registers, static_cast<int>(0x80000008U), 0);
    state.linear_bits = (static_cast<u32>(registers[0]) >> 8) & 0xFFU;
    if (state.linear_bits != 48 && state.linear_bits != 57) return false;
    state.bootstrap_phase = static_cast<u64>(knhv::NativeCetBootstrapPhase::Uncaptured);
    state.arm_exit_count = 0;
    return true;
}

bool NativeCetBootstrapIsLive(const VcpuContext& vcpu) {
    if (!g_CetVmcsEnabled) return true;
    const auto* state = NativeSspBridgeState(vcpu);
    return state != nullptr && Owner(vcpu, state->cpu) &&
        state->bootstrap_phase == static_cast<u64>(knhv::NativeCetBootstrapPhase::Live);
}

bool IsNativeSspBridgeOwner(const VcpuContext& vcpu, u32 cpu) { return Owner(vcpu, cpu); }

bool ObserveNativeCetBootstrap(VcpuContext& vcpu, GuestContext& context) {
    if (!g_CetVmcsEnabled || NativeCetBootstrapIsLive(vcpu)) return true;
    auto* state = NativeSspBridgeState(vcpu);
    if (state == nullptr) return false;
    BootstrapOps ops{vcpu, context, CurrentProcessorIndex()};
    const LONG count = InterlockedCompareExchange(&vcpu.VmExitCount, 0, 0);
    return count > 0 && knhv::AdvanceNativeCetBootstrap(ops, *state, static_cast<u64>(count));
}

bool CanReleaseNativeSspBridge(const VcpuContext& vcpu) {
    const auto* state = NativeSspBridgeState(vcpu);
    if (state == nullptr) return true;
    if (state->signature == 0 && state->size == 0 && state->owner == 0 && state->async_state == 0) return true;
    return Owner(vcpu, state->cpu) &&
        (state->Phase() == knhv::NativeSspBridgePhase::Idle || state->Phase() == knhv::NativeSspBridgePhase::Restored);
}
