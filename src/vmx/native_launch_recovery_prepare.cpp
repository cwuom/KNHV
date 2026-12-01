#include "vmm_internal.h"
#include "knhv_native_launch_recovery.h"

extern "C" {
extern const u8 HvNativeLaunchRecoveryGuest[], HvNativeLaunchRecoveryInstruction[], HvNativeLaunchRecoveryExit[];
}

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using Phase = knhv::NativeLaunchRecoveryPhase;
using Control = knhv::NativeLaunchRecoveryControl;
using V = knhv::NativeLaunchValue;
enum class Failure : u64 { Source = 1, Page, Build, Clear, Load, Program, Restore, Current };
LONG ReadLong(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}
Control* State(const VcpuContext& vcpu) {
    return vcpu.VmxHostIdt == nullptr ? nullptr : reinterpret_cast<Control*>(
        static_cast<u8*>(vcpu.VmxHostIdt) + knhv::kNativeLaunchRecoveryOffset);
}
u64 ReadState(const Control& state) {
    return static_cast<u64>(InterlockedCompareExchange64(
        reinterpret_cast<volatile LONG64*>(const_cast<volatile u64*>(&state.state)), 0, 0));
}
void SetPhase(Control& state, Phase phase) {
    const auto old = ReadState(state);
    InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&state.state),
        static_cast<LONG64>((old & knhv::kNativeLaunchRecoveryCancel) | static_cast<u64>(phase)));
}
bool Owner(const VcpuContext& vcpu, u32 cpu) {
    return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu;
}
bool Fixed(const VcpuContext& vcpu, const Control& control) {
    const auto& back = vcpu.NativeRecovery;
    return control.signature == knhv::kNativeLaunchRecoverySignature && control.size == sizeof(control) &&
        control.version == 1 && Owner(vcpu, static_cast<u32>(control.cpu)) && control.cpu < 64 &&
        control.owner == reinterpret_cast<u64>(&vcpu) && control.idtr == vcpu.VmxHostIdtBase &&
        control.vmcs01 == vcpu.VmcsPhys && control.recovery_vmcs == vcpu.NativeRecoveryVmcsPhys &&
        control.first_frame == vcpu.HostStackTop - VMEXIT_FRAME_SIZE &&
        control.program == reinterpret_cast<u64>(&back.program) && control.native == reinterpret_cast<u64>(&back.native) &&
        control.state_ptr == reinterpret_cast<u64>(&vcpu.State) && control.vmcs_state_ptr == reinterpret_cast<u64>(&vcpu.VmcsCurrent) &&
        (ReadState(control) & ~(knhv::kNativeLaunchRecoveryCancel | 0xFFFFFFFFULL)) == 0;
}
bool Current(u64 expected) {
    u64 value = 0; return VmxOk(HvVmPtrSt(&value)) && value == expected;
}
[[noreturn]] void Quarantine(VcpuContext& vcpu, Failure failure) {
    auto& back = vcpu.NativeRecovery;
    back.active = true; back.safe_to_release = false;
    auto* state = State(vcpu);
    if (state != nullptr) { state->failure = static_cast<u64>(failure); SetPhase(*state, Phase::Failed); }
    InterlockedExchange(&vcpu.LaunchStage, LaunchStageParked);
    InterlockedExchange(&vcpu.State, VcpuParked);
    InterlockedExchange(&g_HvLifecycle, kHvLifecycleQuarantined);
    _disable();
    for (;;) YieldProcessor();
}
bool Page(const VcpuContext& vcpu) {
    const u64 physical = vcpu.NativeRecoveryVmcsPhys;
    const auto& caps = vcpu.NestedCapabilitySample;
    const auto bits = vcpu.NativeLaunchPrepared.Get(V::PhysicalBits);
    const u64 bytes = (caps.vmx_basic >> 32) & 0x1FFFU;
    if (vcpu.NativeRecoveryVmcsVirt == nullptr || (reinterpret_cast<u64>(vcpu.NativeRecoveryVmcsVirt) & 0xFFFU) != 0 ||
        physical == 0 || (physical & 0xFFFU) != 0 || bits < 32 || bits > 52 || (physical >> bits) != 0 ||
        physical == vcpu.VmcsPhys || physical == vcpu.VmxOnPhys || physical == vcpu.NativeVmcs02Phys || physical == vcpu.MsrBitmapPhys ||
        bytes == 0 || bytes > PAGE_SIZE || ((caps.vmx_basic >> 50) & 15U) != 6 ||
        ((caps.vmx_basic & (1ULL << 48)) != 0 && (physical >> 32) != 0) ||
        vcpu.RevisionId == 0 || vcpu.RevisionId != (caps.vmx_basic & 0x7FFFFFFFULL) || vcpu.VmxBasic != caps.vmx_basic) return false;
    const auto* bytes_begin = static_cast<u8*>(vcpu.NativeRecoveryVmcsVirt);
    return static_cast<u64>(MmGetPhysicalAddress(vcpu.NativeRecoveryVmcsVirt).QuadPart) == physical &&
        static_cast<u64>(MmGetPhysicalAddress(const_cast<u8*>(bytes_begin + PAGE_SIZE - 1)).QuadPart) == physical + PAGE_SIZE - 1;
}
bool DpcOwner(const VcpuContext& vcpu, u32 cpu, u64 source_cr3) {
    const auto* entry = NativeEntryControl(vcpu);
    const auto* control = State(vcpu);
    const auto& source = vcpu.NativeLaunchPrepared;
    return Owner(vcpu, cpu) && CurrentProcessorIndex() == cpu && KeGetCurrentIrql() == DISPATCH_LEVEL &&
        ReadLong(g_HvLifecycle) == kHvLifecycleStarting && ReadLong(vcpu.State) == VcpuVmxOn &&
        ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive && ReadLong(vcpu.TeardownRequest) == 0 &&
        !NativeLaunchFreezeHeld() && source.ready && source.Get(V::Owner) == reinterpret_cast<u64>(&vcpu) &&
        source.Get(V::Vmcs) == vcpu.VmcsPhys && source.Get(V::Cpu) == cpu && control != nullptr && Fixed(vcpu, *control) &&
        entry != nullptr && entry->phase == knhv::NativeVmEntryPhase::Root01 &&
        knhv::IsNativeVmEntryControlValid(*entry, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) &&
        __readcr0() == source.Get(V::Cr0) && __readcr4() == source.Get(V::Cr4) && __readcr3() == source_cr3 &&
        NormalizeCr3(source_cr3, source.Get(V::Cr4)) == source.Get(V::Cr3);
}
struct Hardware {
    VcpuContext& vcpu;
    u32 cpu;
    u64 source_cr3;
    bool Identity() const {
        return DpcOwner(vcpu, cpu, source_cr3) && Current(vcpu.NativeRecoveryVmcsPhys) && DpcOwner(vcpu, cpu, source_cr3);
    }
    bool Allows(u32 field, u64 value) const {
        const auto& plan = vcpu.NativeRecovery.program;
        u64 expected = 0;
        if (!knhv::native_launch_recovery_program_detail::Get(plan, field, expected) || value != expected) return false;
        const auto& caps = vcpu.NestedCapabilitySample;
        const knhv::VmxControlCapability* capability = nullptr;
        switch (field) {
        case knhv::kVmcsFieldPinControls: capability = &caps.pin_controls; break;
        case knhv::kVmcsFieldPrimaryControls: capability = &caps.primary_controls; break;
        case knhv::kVmcsFieldSecondaryControls: capability = &caps.secondary_controls; break;
        case knhv::kVmcsFieldTertiaryControls: capability = &caps.tertiary_controls; break;
        case knhv::kVmcsFieldEntryControls: capability = &caps.entry_controls; break;
        case knhv::kVmcsFieldExitControls: capability = &caps.exit_controls; break;
        default: break;
        }
        return capability == nullptr || knhv::IsVmxControlValueAllowed(capability, value);
    }
    bool Write(u32 field, u64 value) const { return VmxOk(HvVmWrite(field, value)); }
    bool Read(u32 field, u64& value) const { return VmxOk(HvVmReadChecked(field, &value)); }
};
void Restore01(VcpuContext& vcpu, u32 cpu, u64 source_cr3) {
    auto& back = vcpu.NativeRecovery;
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    back.prepared_restore_flags = HvVmPtrLd(&vcpu.VmcsPhys);
    if (!VmxOk(back.prepared_restore_flags)) Quarantine(vcpu, Failure::Restore);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    if (!Current(vcpu.VmcsPhys)) Quarantine(vcpu, Failure::Restore);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
}
void ClearRecovery(VcpuContext& vcpu, u32 cpu, u64 source_cr3) {
    auto& back = vcpu.NativeRecovery;
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    back.prepared_clear_flags = HvVmClear(&vcpu.NativeRecoveryVmcsPhys);
    if (!VmxOk(back.prepared_clear_flags)) Quarantine(vcpu, Failure::Clear);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
}
bool SafeFailure(VcpuContext& vcpu, u32 cpu, u64 source_cr3, Failure failure) {
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    if (!Current(vcpu.VmcsPhys)) Quarantine(vcpu, Failure::Current);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    auto& back = vcpu.NativeRecovery;
    back.prepared = false; back.active = false; back.safe_to_release = true;
    State(vcpu)->failure = static_cast<u64>(failure); SetPhase(*State(vcpu), Phase::Idle);
    return false;
}
} // namespace
#endif

bool InitializeNativeLaunchRecovery(VcpuContext& vcpu, u32 cpu) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* state = State(vcpu);
    if (!Owner(vcpu, cpu) || state == nullptr || vcpu.NativeRecoveryVmcsVirt == nullptr ||
        vcpu.NativeRecoveryVmcsPhys == 0 || vcpu.HostStackTop < VMEXIT_FRAME_SIZE ||
        state->signature != 0 || vcpu.NativeRecovery.active || vcpu.NativeRecovery.prepared ||
        ReadLong(vcpu.State) != VcpuUninitialized || ReadLong(vcpu.VmcsCurrent) != VmcsCurrentStateNone) return false;
    RtlZeroMemory(&vcpu.NativeRecovery, sizeof(vcpu.NativeRecovery));
    new (state) Control{};
    auto& back = vcpu.NativeRecovery;
    state->size = sizeof(*state); state->version = 1; state->owner = reinterpret_cast<u64>(&vcpu);
    state->idtr = vcpu.VmxHostIdtBase; state->first_frame = vcpu.HostStackTop - VMEXIT_FRAME_SIZE;
    state->vmcs01 = vcpu.VmcsPhys; state->recovery_vmcs = vcpu.NativeRecoveryVmcsPhys; state->cpu = cpu;
    state->guest_rip = reinterpret_cast<u64>(HvNativeLaunchRecoveryGuest);
    state->instruction_rip = reinterpret_cast<u64>(HvNativeLaunchRecoveryInstruction);
    state->exit_rip = reinterpret_cast<u64>(HvNativeLaunchRecoveryExit);
    state->guest_rsp = reinterpret_cast<u64>(back.guest_stack + sizeof(back.guest_stack)) & ~15ULL;
    state->exit_rsp = reinterpret_cast<u64>(back.exit_stack + sizeof(back.exit_stack)) & ~15ULL;
    state->stack_low = reinterpret_cast<u64>(vcpu.HostStack); state->exit_stack_low = reinterpret_cast<u64>(back.exit_stack);
    state->image = reinterpret_cast<u64>(vcpu.NativeLaunchAttempt.image);
    state->capture = reinterpret_cast<u64>(&vcpu.NativeLaunchAttempt.capture);
    state->first_control = reinterpret_cast<u64>(NativeFirstExitState(vcpu));
    state->native = reinterpret_cast<u64>(&back.native); state->program = reinterpret_cast<u64>(&back.program);
    state->state_ptr = reinterpret_cast<u64>(&vcpu.State); state->vmcs_state_ptr = reinterpret_cast<u64>(&vcpu.VmcsCurrent);
    state->root_nmi = reinterpret_cast<u64>(NativeRootNmiControl(vcpu)); state->native_bytes = sizeof(back.native);
    state->cet_vmcs = g_CetVmcsEnabled ? 1 : 0; back.safe_to_release = true;
    state->signature = knhv::kNativeLaunchRecoverySignature;
    return Fixed(vcpu, *state);
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(cpu); return true;
#endif
}
bool PrepareNativeLaunchRecovery(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const u32 cpu = CurrentProcessorIndex(); const u64 source_cr3 = __readcr3();
    auto* control = State(vcpu); auto& back = vcpu.NativeRecovery;
    if (!DpcOwner(vcpu, cpu, source_cr3) || control == nullptr || back.active || back.prepared ||
        !back.safe_to_release || ReadState(*control) != static_cast<u64>(Phase::Idle)) return false;
    if (!Current(vcpu.VmcsPhys)) Quarantine(vcpu, Failure::Current);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    SetPhase(*control, Phase::Preparing); back.safe_to_release = false;
    if (!Page(vcpu)) return SafeFailure(vcpu, cpu, source_cr3, Failure::Page);
    const auto& source = vcpu.NativeLaunchPrepared;
    const knhv::NativeLaunchRecoveryProgramInput input{&vcpu.NestedCapabilitySample, &source,
        control->guest_rip, control->guest_rsp, control->exit_rip, control->exit_rsp, vcpu.MsrBitmapPhys,
        static_cast<u32>(source.Get(V::LinearBits)), static_cast<u32>(source.Get(V::PhysicalBits))};
    if (!knhv::BuildNativeLaunchRecoveryProgram(input, back.program)) return SafeFailure(vcpu, cpu, source_cr3, Failure::Build);
    if (!knhv::native_launch_recovery_program_detail::Get(back.program, knhv::kVmcsFieldHostCr3, control->root_cr3) ||
        !knhv::native_launch_recovery_program_detail::Get(back.program, knhv::kVmcsFieldHostCr4, control->root_cr4))
        return SafeFailure(vcpu, cpu, source_cr3, Failure::Build);
    control->source_cr3 = source_cr3; control->original_cr0 = vcpu.OriginalCr0; control->original_cr4 = vcpu.OriginalCr4;
    control->features = source.features;
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    RtlZeroMemory(vcpu.NativeRecoveryVmcsVirt, PAGE_SIZE);
    *static_cast<u32*>(vcpu.NativeRecoveryVmcsVirt) = vcpu.RevisionId;
    back.active = true;
    ClearRecovery(vcpu, cpu, source_cr3);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    const u64 selected = HvVmPtrLd(&vcpu.NativeRecoveryVmcsPhys);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    if (!VmxOk(selected)) { Restore01(vcpu, cpu, source_cr3); return SafeFailure(vcpu, cpu, source_cr3, Failure::Load); }
    Hardware hardware{vcpu, cpu, source_cr3};
    const bool programmed = knhv::ProgramNativeLaunchRecovery(hardware, back.program);
    if (!DpcOwner(vcpu, cpu, source_cr3)) Quarantine(vcpu, Failure::Source);
    u64 current = 0;
    if (!VmxOk(HvVmPtrSt(&current)) || (current != vcpu.NativeRecoveryVmcsPhys && current != vcpu.VmcsPhys))
        Quarantine(vcpu, Failure::Current);
    ClearRecovery(vcpu, cpu, source_cr3); Restore01(vcpu, cpu, source_cr3);
    if (!programmed) return SafeFailure(vcpu, cpu, source_cr3, Failure::Program);
    back.prepared = true; back.active = false; back.safe_to_release = true;
    control->operations_valid = knhv::kNativeLaunchRecoveryProgram;
    MemoryBarrier(); SetPhase(*control, Phase::Prepared); return true;
#else
    UNREFERENCED_PARAMETER(vcpu); return true;
#endif
}
bool CanReleaseNativeLaunchRecovery(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const auto& back = vcpu.NativeRecovery; const auto* control = State(vcpu);
    const LONG state = ReadLong(vcpu.State);
    const bool released = ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateNone &&
        (state == VcpuUninitialized || state == VcpuFailed || state == VcpuStopped);
    if (back.active) return false;
    if (control == nullptr || control->signature == 0) return released && !back.prepared;
    if (!Fixed(vcpu, *control) || !back.safe_to_release) return false;
    const auto phase = static_cast<Phase>(static_cast<u32>(ReadState(*control)));
    if (phase == Phase::Idle) return true;
    if (!back.prepared || !back.program.ready || !VmxOk(back.prepared_clear_flags) || !VmxOk(back.prepared_restore_flags)) return false;
    if (phase == Phase::Prepared) return true;
    if (phase == Phase::Armed || phase == Phase::Committed) return released || HasNativeFirstExitCanonicalRoot(vcpu);
    return phase == Phase::Consumed && released && control->operations_valid == knhv::kNativeLaunchRecoveryComplete &&
        control->native_receipt == knhv::kNativeLaunchRecoveredToken && control->attempt != 0 &&
        control->normal_receipt == control->attempt && control->clear01_flags == 0 &&
        control->clear_recovery_flags == 0 && control->off_flags == 0;
#else
    UNREFERENCED_PARAMETER(vcpu); return true;
#endif
}
