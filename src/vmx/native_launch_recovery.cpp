#include "vmm_internal.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using Phase = knhv::NativeLaunchRecoveryPhase;
using Launch = knhv::NativeLaunchPhase;
using Control = knhv::NativeLaunchRecoveryControl;
LONG ReadLong(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}
u64 ReadState(const Control& control) {
    return static_cast<u64>(InterlockedCompareExchange64(
        reinterpret_cast<volatile LONG64*>(const_cast<volatile u64*>(&control.state)), 0, 0));
}
bool SetPhase(Control& control, Phase before, Phase after) {
    return static_cast<u64>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&control.state),
        static_cast<LONG64>(after), static_cast<LONG64>(before))) == static_cast<u64>(before);
}
bool RootValue(const VcpuContext& vcpu, u32 field, u64& value) {
    return knhv::native_launch_recovery_program_detail::Get(vcpu.NativeLaunchCurrent, field, value);
}
bool ProgramValue(const VcpuContext& vcpu, u32 field, u64 expected) {
    return knhv::native_launch_recovery_program_detail::Equal(vcpu.NativeRecovery.program, field, expected);
}
bool NoPendingNmi(const VcpuContext& vcpu) {
    const auto* root = NativeRootNmiControl(vcpu);
    const auto* first = NativeFirstExitState(vcpu);
    const auto* control = NativeLaunchRecoveryState(vcpu);
    return root != nullptr && first != nullptr && control != nullptr &&
        knhv::IsNativeRootNmiControlValid(*root, reinterpret_cast<u64>(&vcpu), vcpu.VmxHostIdtBase,
            vcpu.NativeLaunch.binding.cpu) && root->pending == 0 &&
        (first->state & knhv::kNativeFirstExitCancel) == 0 &&
        (ReadState(*control) & knhv::kNativeLaunchRecoveryCancel) == 0;
}
bool ControlSource(const VcpuContext& vcpu, const knhv::NativeLaunchFrameSource* arming = nullptr) {
    const auto* c = NativeLaunchRecoveryState(vcpu);
    const auto& b = vcpu.NativeLaunch.binding;
    const auto& backing = vcpu.NativeRecovery;
    const auto& source = arming != nullptr ? *arming : vcpu.NativeLaunch.source;
    u64 cr3 = 0, cr4 = 0;
    return c != nullptr && c->signature == knhv::kNativeLaunchRecoverySignature &&
        c->size == sizeof(*c) && c->version == 1 && c->owner == reinterpret_cast<u64>(&vcpu) &&
        b.owner == c->owner && b.vmcs == vcpu.VmcsPhys && b.cpu_count == g_ProcessorCount &&
        c->idtr == vcpu.VmxHostIdtBase && c->first_frame == b.root_frame && c->vmcs01 == vcpu.VmcsPhys &&
        c->recovery_vmcs == vcpu.NativeRecoveryVmcsPhys && c->recovery_vmcs != c->vmcs01 && c->cpu == b.cpu &&
        c->epoch == b.epoch && c->attempt == b.attempt && c->sequence == source.root_sequence &&
        knhv::native_launch_attempt_detail::SameBinding(backing.binding, b) &&
        c->guest_rip == reinterpret_cast<u64>(HvNativeLaunchRecoveryGuest) &&
        c->instruction_rip == reinterpret_cast<u64>(HvNativeLaunchRecoveryInstruction) &&
        c->guest_rsp == reinterpret_cast<u64>(backing.guest_stack) + sizeof(backing.guest_stack) &&
        c->exit_rip == reinterpret_cast<u64>(HvNativeLaunchRecoveryExit) &&
        c->exit_rsp == reinterpret_cast<u64>(backing.exit_stack) + sizeof(backing.exit_stack) &&
        c->exit_stack_low == reinterpret_cast<u64>(backing.exit_stack) &&
        c->stack_low == reinterpret_cast<u64>(vcpu.HostStack) &&
        c->first_control == reinterpret_cast<u64>(NativeFirstExitState(vcpu)) &&
        c->capture == reinterpret_cast<u64>(&vcpu.NativeLaunchAttempt.capture) &&
        c->image == reinterpret_cast<u64>(vcpu.NativeLaunchAttempt.image) &&
        c->native == reinterpret_cast<u64>(&backing.native) && c->native_bytes == sizeof(backing.native) &&
        c->program == reinterpret_cast<u64>(&backing.program) &&
        c->state_ptr == reinterpret_cast<u64>(&vcpu.State) && c->vmcs_state_ptr == reinterpret_cast<u64>(&vcpu.VmcsCurrent) &&
        c->root_nmi == reinterpret_cast<u64>(NativeRootNmiControl(vcpu)) &&
        c->original_cr0 == vcpu.OriginalCr0 && c->original_cr4 == vcpu.OriginalCr4 &&
        c->source_cr3 == vcpu.NativeLaunchSource.source_cr3 && c->features == vcpu.NativeLaunchCurrent.features &&
        c->cet_vmcs == (g_CetVmcsEnabled ? 1ULL : 0ULL) && c->return_token == knhv::kNativeLaunchRecoveredToken &&
        vcpu.NativeLaunchAttempt.recovery_control == reinterpret_cast<u64>(c) &&
        RootValue(vcpu, knhv::kVmcsFieldHostCr3, cr3) && c->root_cr3 == cr3 &&
        RootValue(vcpu, knhv::kVmcsFieldHostCr4, cr4) && c->root_cr4 == cr4 &&
        ProgramValue(vcpu, knhv::kVmcsFieldGuestRip, c->guest_rip) &&
        ProgramValue(vcpu, knhv::kVmcsFieldGuestRsp, c->guest_rsp) &&
        ProgramValue(vcpu, knhv::kVmcsFieldHostRip, c->exit_rip) &&
        ProgramValue(vcpu, knhv::kVmcsFieldHostRsp, c->exit_rsp);
}
bool RuntimeOwner(const VcpuContext& vcpu, Phase phase) {
    const auto cpu = CurrentProcessorIndex();
    const auto* c = NativeLaunchRecoveryState(vcpu);
    const auto* entry = NativeEntryControl(vcpu);
    u64 current = 0;
    return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu &&
        cpu == vcpu.NativeLaunch.binding.cpu && ReadLong(g_HvLifecycle) == kHvLifecycleStarting &&
        (KeGetCurrentIrql() == IPI_LEVEL || KeGetCurrentIrql() == HIGH_LEVEL) &&
        MatchesFrozenNativeFirstExit(cpu, vcpu.NativeLaunch.binding.epoch) &&
        vcpu.NativeLaunch.phase == Launch::Recovering && vcpu.NativeRecovery.prepared && vcpu.NativeRecovery.active &&
        !vcpu.NativeRecovery.safe_to_release && c != nullptr && ReadState(*c) == static_cast<u64>(phase) &&
        ControlSource(vcpu) && NoPendingNmi(vcpu) && ReadLong(vcpu.State) == VcpuLaunched &&
        ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive && ReadLong(vcpu.VmcsReadFailed) == 0 &&
        ReadLong(vcpu.VmcsWriteFailed) == 0 && ValidateFrozenNativeLaunchAttemptAtFirstExit(vcpu) &&
        entry != nullptr && entry->phase == knhv::NativeVmEntryPhase::Root01 && entry->sequence == c->sequence &&
        knhv::IsNativeVmEntryControlValid(*entry, c->owner, c->vmcs01) &&
        GetIdtBase() == c->idtr && __readcr3() == c->root_cr3 && __readcr4() == c->root_cr4 &&
        vcpu.NativeRecovery.source_epoch == c->epoch && vcpu.NativeLaunchSource.range_epoch == c->epoch &&
        vcpu.NativeLaunchSource.range_count == 4 && VmxOk(HvVmPtrSt(&current)) && current == c->recovery_vmcs;
}
const knhv::VmxControlCapability* Capability(const VcpuContext& vcpu, u32 field) {
    const auto& c = vcpu.NestedCapabilitySample;
    switch (field) {
    case knhv::kVmcsFieldPinControls: return &c.pin_controls;
    case knhv::kVmcsFieldPrimaryControls: return &c.primary_controls;
    case knhv::kVmcsFieldSecondaryControls: return &c.secondary_controls;
    case knhv::kVmcsFieldTertiaryControls: return &c.tertiary_controls;
    case knhv::kVmcsFieldEntryControls: return &c.entry_controls;
    case knhv::kVmcsFieldExitControls: return &c.exit_controls;
    default: return nullptr;
    }
}
struct RecoveryOps {
    VcpuContext& vcpu;
    bool Identity() const { return RuntimeOwner(vcpu, Phase::Loading); }
    bool Allows(u32 field, u64 value) const {
        if (!ProgramValue(vcpu, field, value)) return false;
        const auto* cap = Capability(vcpu, field);
        return cap == nullptr || knhv::IsVmxControlValueAllowed(cap, value);
    }
    bool Write(u32 field, u64 value) const { return VmxOk(HvVmWrite(field, value)); }
    bool Read(u32 field, u64& value) const { return VmxOk(HvVmReadChecked(field, &value)); }
};
VcpuContext* ActualOwner(const Control* control) {
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount) return nullptr;
    auto& vcpu = g_VcpuData[cpu];
    return control != nullptr && control == NativeLaunchRecoveryState(vcpu) ? &vcpu : nullptr;
}
bool ReadEqual(u32 field, u64 expected) {
    u64 value = 0;
    return VmxOk(HvVmReadChecked(field, &value)) && knhv::IsNativeLaunchRecoveryExitFieldEqual(field, expected, value);
}
}
#endif

bool ArmNativeLaunchRecovery(VcpuContext& vcpu, const knhv::NativeLaunchFrameSource& source) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* c = NativeLaunchRecoveryState(vcpu);
    auto& backing = vcpu.NativeRecovery;
    const auto& binding = vcpu.NativeLaunch.binding;
    const u32 cpu = CurrentProcessorIndex();
    if (c == nullptr || g_VcpuData == nullptr || cpu >= g_ProcessorCount || &g_VcpuData[cpu] != &vcpu ||
        cpu != binding.cpu || KeGetCurrentIrql() != IPI_LEVEL ||
        !MatchesFrozenNativeLaunch(binding.cpu, binding.epoch) || vcpu.NativeLaunch.phase != Launch::Bound ||
        vcpu.NativeLaunchSource.range_count != 4 || vcpu.NativeLaunchSource.range_epoch != binding.epoch ||
        !backing.prepared || backing.active || !backing.safe_to_release || !backing.program.ready ||
        backing.program.written != backing.program.count || backing.program.verified != backing.program.count ||
        ReadState(*c) != static_cast<u64>(Phase::Prepared) || ReadLong(vcpu.State) != VcpuVmxOn) return false;
    backing.binding = binding; backing.source_epoch = 0;
    c->epoch = binding.epoch; c->attempt = binding.attempt; c->sequence = source.root_sequence;
    c->first_frame = binding.root_frame;
    c->image = reinterpret_cast<u64>(vcpu.NativeLaunchAttempt.image);
    c->capture = reinterpret_cast<u64>(&vcpu.NativeLaunchAttempt.capture);
    c->original_cr0 = vcpu.OriginalCr0; c->original_cr4 = vcpu.OriginalCr4;
    c->source_cr3 = vcpu.NativeLaunchSource.source_cr3; c->features = vcpu.NativeLaunchCurrent.features;
    c->return_token = knhv::kNativeLaunchRecoveredToken;
    c->operations_valid = knhv::kNativeLaunchRecoveryProgram;
    c->early_flags = c->raw_reason = c->qualification = c->guest_ssp = c->normal_receipt = 0;
    c->clear01_flags = c->clear_recovery_flags = c->off_flags = c->native_receipt = c->failure = c->ssp_valid = 0;
    if (!RootValue(vcpu, knhv::kVmcsFieldHostCr3, c->root_cr3) ||
        !RootValue(vcpu, knhv::kVmcsFieldHostCr4, c->root_cr4) || !SeedNativeLaunchRecoveryPacket(vcpu)) return false;
    vcpu.NativeLaunchAttempt.recovery_control = reinterpret_cast<u64>(c);
    MemoryBarrier();
    return ControlSource(vcpu, &source) && NoPendingNmi(vcpu) && SetPhase(*c, Phase::Prepared, Phase::Armed);
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(source);
    return true;
#endif
}

bool BeginNativeLaunchRecovery(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* c = NativeLaunchRecoveryState(vcpu);
    const auto* first = NativeFirstExitState(vcpu);
    auto& backing = vcpu.NativeRecovery;
    if (c == nullptr || first == nullptr || !ValidateNativeLaunchLateSource(vcpu) ||
        vcpu.NativeLaunch.phase != Launch::Armed || first->raw != 0x80000021ULL ||
        !backing.prepared || backing.active || !backing.safe_to_release || !ControlSource(vcpu) ||
        ReadState(*c) != static_cast<u64>(Phase::Committed) || c->operations_valid != 3 ||
        !NoPendingNmi(vcpu)) return false;
    constexpr u32 lists[] = {knhv::kVmcsFieldExitMsrStoreCount, knhv::kVmcsFieldExitMsrLoadCount,
        knhv::kVmcsFieldVmentryMsrLoadCount};
    for (const auto field : lists) if (!ReadEqual(field, 0)) return false;
    if (!CaptureNativeLaunchRecoveryReturn(vcpu) || !ValidateNativeLaunchLateSource(vcpu) || !NoPendingNmi(vcpu)) return false;
    backing.source_epoch = c->epoch;
    if (!SetPhase(*c, Phase::Committed, Phase::Handling)) return false;
    backing.active = true; backing.safe_to_release = false;
    vcpu.NativeLaunch.phase = Launch::Recovering;
    MemoryBarrier();
    HvLaunchNativeRecovery(c);
#else
    UNREFERENCED_PARAMETER(vcpu);
    return false;
#endif
}

extern "C" u64 PrepareNativeLaunchRecoveryVmcs(knhv::NativeLaunchRecoveryControl* control) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* vcpu = ActualOwner(control);
    if (vcpu == nullptr || !RuntimeOwner(*vcpu, Phase::Loading) || control->operations_valid != 3) return 0;
    auto& program = vcpu->NativeRecovery.program;
    if (!program.ready || program.written != program.count || program.verified != program.count) return 0;
    program.written = program.verified = 0;
    RecoveryOps ops{*vcpu};
    return knhv::ProgramNativeLaunchRecovery(ops, program) && RuntimeOwner(*vcpu, Phase::Loading) ? 1 : 0;
#else
    UNREFERENCED_PARAMETER(control);
    return 0;
#endif
}

extern "C" u64 ConfirmNativeLaunchRecoveryExit(knhv::NativeLaunchRecoveryControl* control) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* vcpu = ActualOwner(control);
    if (vcpu == nullptr || !RuntimeOwner(*vcpu, Phase::Exited) || control->operations_valid != 0xF ||
        control->normal_receipt != control->attempt || control->raw_reason != 18) return 0;
    const auto& program = vcpu->NativeRecovery.program;
    if (!program.ready || program.written != program.count || program.verified != program.count ||
        !knhv::native_launch_recovery_program_detail::ProtocolValid(program)) return 0;
    for (u32 index = 0; index < program.count; ++index) {
        const auto& field = program.fields[index];
        const u64 expected = field.field == knhv::kVmcsFieldGuestRip ? control->instruction_rip : field.value;
        if (!RuntimeOwner(*vcpu, Phase::Exited) || !ReadEqual(field.field, expected)) return 0;
    }
    if (!ReadEqual(VM_EXIT_REASON, 18) || !ReadEqual(VM_EXIT_INSTRUCTION_LEN, 3) ||
        !ReadEqual(VM_EXIT_INTR_INFO, 0)) return 0;
    if (g_CetVmcsEnabled) {
        u64 ssp = 0;
        if (!VmxOk(HvVmReadChecked(knhv::kVmcsFieldGuestSsp, &ssp))) return 0;
        control->guest_ssp = ssp; control->ssp_valid = 1;
    }
    return RuntimeOwner(*vcpu, Phase::Exited) ? 1 : 0;
#else
    UNREFERENCED_PARAMETER(control);
    return 0;
#endif
}

bool ConsumeNativeLaunchRecoveredFailure(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* c = NativeLaunchRecoveryState(vcpu);
    const u32 cpu = CurrentProcessorIndex();
    auto& backing = vcpu.NativeRecovery;
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || &g_VcpuData[cpu] != &vcpu ||
        cpu != vcpu.NativeLaunch.binding.cpu || KeGetCurrentIrql() != IPI_LEVEL ||
        !MatchesFrozenNativeLaunch(cpu, vcpu.NativeLaunch.binding.epoch) || c == nullptr ||
        vcpu.NativeLaunch.phase != Launch::Recovering || !ControlSource(vcpu) || !NoPendingNmi(vcpu) ||
        !backing.active || backing.safe_to_release || backing.source_epoch != c->epoch ||
        ReadLong(vcpu.State) != VcpuLaunched || ReadLong(vcpu.VmcsCurrent) != VmcsCurrentStateActive ||
        ReadState(*c) != static_cast<u64>(Phase::Tail) || c->operations_valid != knhv::kNativeLaunchRecoveryComplete ||
        c->native_receipt != knhv::kNativeLaunchRecoveredToken || c->normal_receipt != c->attempt ||
        c->clear01_flags != 0 || c->clear_recovery_flags != 0 || c->off_flags != 0 ||
        __readcr0() != vcpu.OriginalCr0 || __readcr4() != vcpu.OriginalCr4 ||
        __readcr3() != vcpu.NativeLaunchSource.source_cr3 || !SetPhase(*c, Phase::Tail, Phase::Consumed)) return false;
    // this caller is reached only after the real IRET and near RET have completed
    InterlockedExchange(&vcpu.VmcsCurrent, VmcsCurrentStateNone);
    InterlockedExchange(&vcpu.LaunchStage, LaunchStageAbort);
    InterlockedExchange(&vcpu.State, VcpuFailed);
    if (!knhv::CompleteRecoveredNativeLaunchReturn(vcpu.NativeLaunch, backing.binding, true)) return false;
    auto* first = NativeFirstExitState(vcpu);
    if (static_cast<u64>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&first->state),
        static_cast<LONG64>(knhv::NativeFirstExitPhase::Idle),
        static_cast<LONG64>(knhv::NativeFirstExitPhase::HostReady))) !=
        static_cast<u64>(knhv::NativeFirstExitPhase::HostReady)) return false;
    backing.active = false; backing.safe_to_release = true;
    return true;
#else
    UNREFERENCED_PARAMETER(vcpu);
    return false;
#endif
}
