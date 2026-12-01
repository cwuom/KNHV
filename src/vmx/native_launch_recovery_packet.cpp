#include "vmm_internal.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using namespace knhv;
using Value = NativeLaunchValue;
LONG ReadLong(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}
bool Owner(const VcpuContext& vcpu, NativeLaunchPhase phase) {
    const auto& binding = vcpu.NativeLaunch.binding;
    const auto& source = vcpu.NativeLaunchSource;
    const auto& current = vcpu.NativeLaunchCurrent;
    const auto& backing = vcpu.NativeRecovery;
    const auto* control = NativeLaunchRecoveryState(vcpu);
    return g_VcpuData != nullptr && IsNativeLaunchBindingValid(binding) && binding.cpu_count == g_ProcessorCount &&
        binding.cpu < g_ProcessorCount && &g_VcpuData[binding.cpu] == &vcpu && CurrentProcessorIndex() == binding.cpu &&
        ReadLong(g_HvLifecycle) == kHvLifecycleStarting && ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive &&
        vcpu.NativeLaunch.phase == phase && current.ready && backing.prepared && !backing.active && backing.safe_to_release &&
        native_launch_attempt_detail::SameBinding(backing.binding, binding) && current.Get(Value::Owner) == binding.owner &&
        binding.owner == reinterpret_cast<u64>(&vcpu) && binding.vmcs == vcpu.VmcsPhys &&
        current.Get(Value::Vmcs) == binding.vmcs && current.Get(Value::Cpu) == binding.cpu &&
        source.ready && !source.preparing && source.stack_locked && source.owner == binding.owner &&
        source.vmcs == binding.vmcs && source.cpu == binding.cpu && source.frozen_epoch == binding.epoch &&
        source.failure == NativeLaunchSourceFailure::None && source.prepared_attempt != ~u64{0} &&
        source.prepared_attempt + 1 == binding.attempt &&
        (source.source_cr3 & kNativePagingAddressMask) == (current.Get(Value::Cr3) & kNativePagingAddressMask) &&
        source.range_count == 4 && source.range_epoch == binding.epoch && source.source_cr3 != 0 &&
        control != nullptr && control->signature == kNativeLaunchRecoverySignature && control->size == sizeof(*control) &&
        control->version == 1 && control->owner == binding.owner && control->idtr == vcpu.VmxHostIdtBase &&
        control->vmcs01 == binding.vmcs && control->cpu == binding.cpu && control->epoch == binding.epoch &&
        control->attempt == binding.attempt && control->native == reinterpret_cast<u64>(&backing.native) &&
        control->first_frame == binding.root_frame && control->sequence == vcpu.NativeLaunchAttempt.root_sequence &&
        control->native_bytes == sizeof(backing.native);
}
bool NativeTables(const VcpuContext& vcpu) {
    const auto& current = vcpu.NativeLaunchCurrent;
    const auto& tr = current.segments[7];
    const u64 bits = current.Get(Value::LinearBits);
    return (bits == 48 || bits == 57) && current.Get(Value::GdtLimit) <= 0xFFFF &&
        current.Get(Value::IdtLimit) <= 0xFFFF && current.segments[6].selector == 0 &&
        tr.selector != 0 && (tr.selector & 7U) == 0 && tr.selector == static_cast<u16>(vcpu.HostSegmentSelectorsHigh >> 48) &&
        tr.base == vcpu.HostTrBase && tr.limit == 0x67 && tr.ar == 0x8B &&
        vcpu.HostTrLimit == tr.limit && vcpu.HostTrAr == tr.ar &&
        native_launch_attempt_detail::Canonical(current.Get(Value::GdtBase), static_cast<u32>(bits)) &&
        native_launch_attempt_detail::Canonical(current.Get(Value::IdtBase), static_cast<u32>(bits));
}
bool PreparedImage(const VcpuContext& vcpu) {
    const auto& attempt = vcpu.NativeLaunchAttempt;
    const auto& capture = attempt.capture;
    const auto& binding = vcpu.NativeLaunch.binding;
    const auto& current = vcpu.NativeLaunchCurrent;
    if (capture.phase != static_cast<u64>(NativeLaunchAttemptPhase::Prepared) ||
        !native_launch_attempt_detail::SameBinding(attempt.binding, binding) || capture.owner != binding.owner ||
        capture.vmcs != binding.vmcs || capture.epoch != binding.epoch || capture.attempt != binding.attempt ||
        capture.image != reinterpret_cast<u64>(attempt.image) || capture.mode > 2 ||
        capture.xsaves != (capture.mode == 2 ? 1U : 0U) || capture.image_bytes < 512 || capture.image_bytes > 0x1000 ||
        !vcpu.NativeLaunchPlan.ready || capture.inner_frame != vcpu.NativeLaunchPlan.frame) return false;
    if (capture.mode == 0) return capture.image_bytes == 512 && capture.user_mask == 0 && capture.supervisor_mask == 0 &&
        capture.native_user == 0 && capture.native_supervisor == 0 && (current.features & NativeLaunchXsave) == 0;
    return capture.image_bytes >= 576 && (current.features & NativeLaunchXsave) != 0 &&
        (capture.user_mask & capture.supervisor_mask) == 0 && ((capture.user_mask | capture.supervisor_mask) >> 63) == 0 &&
        (capture.native_user & 1U) != 0 && capture.native_user == current.Get(Value::Xcr0) &&
        (capture.native_user & ~capture.user_mask) == 0 && (capture.native_supervisor & ~capture.supervisor_mask) == 0 &&
        (capture.mode == 2 ? (current.features & NativeLaunchXsaves) != 0 && capture.native_supervisor == current.Get(Value::Xss) :
            capture.supervisor_mask == 0 && capture.native_supervisor == 0);
}
void TableImage(u8 (&output)[16], u64 limit, u64 base) {
    const auto short_limit = static_cast<u16>(limit);
    RtlCopyMemory(output, &short_limit, sizeof(short_limit));
    RtlCopyMemory(output + 2, &base, sizeof(base));
}
u64 Word(const u8* source, u32 offset) {
    u64 value = 0;
    RtlCopyMemory(&value, source + offset, sizeof(value));
    return value;
}
bool CapturedGeometry(const VcpuContext& vcpu) {
    const auto& capture = vcpu.NativeLaunchAttempt.capture;
    const auto& record = vcpu.NativeLaunch;
    const u64 inner = record.source.frame;
    return capture.phase == static_cast<u64>(NativeLaunchAttemptPhase::Captured) && capture.early_flags == 0 &&
        capture.inner_frame == inner && inner == vcpu.NativeLaunchPlan.frame && inner >= 0x228 &&
        native_launch_attempt_detail::Range(inner - 0x228, 0x3B0, 48) && (inner & 15U) == 0 &&
        capture.near_rsp == inner - 0x28 && capture.far_rsp == inner - 0x228 && capture.post_rsp == inner - 0x218 &&
        capture.rbp == inner + 0x80 && capture.expected_far_return == reinterpret_cast<u64>(HvNativeLaunchFarReturn) &&
        capture.far_return == capture.expected_far_return && capture.cs == vcpu.NativeLaunchCurrent.segments[1].selector &&
        capture.ss == vcpu.NativeLaunchCurrent.segments[2].selector &&
        capture.cs == vcpu.NativeLaunchAttempt.expected_cs && capture.ss == vcpu.NativeLaunchAttempt.expected_ss &&
        native_launch_attempt_detail::Flags(capture.rflags) && native_launch_attempt_detail::Flags(record.source.flags) &&
        record.source.flags == vcpu.NativeLaunchPlan.flags;
}
bool StackMatches(const VcpuContext& vcpu) {
    const auto& capture = vcpu.NativeLaunchAttempt.capture;
    const auto* source = vcpu.NativeRecovery.source;
    return Word(source, 0) == capture.far_return && Word(source, 8) == capture.cs &&
        Word(source, 0x10) == capture.rflags && Word(source, 0x18) == capture.post_rsp && Word(source, 0x20) == capture.ss &&
        Word(source, 0x200) == reinterpret_cast<u64>(HvNativeLaunchReturned) &&
        Word(source, 0x3A0) == vcpu.NativeLaunch.source.flags && Word(source, 0x378) == Word(source, 0x3A8) &&
        Word(source, 0x68) == Word(source, 0x370) && Word(source, 0x70) == Word(source, 0x368) &&
        Word(source, 0x78) == Word(source, 0x330) && Word(source, 0x80) == Word(source, 0x328);
}
bool Range(u64 base, u64 bytes, u32 flags, NativeLaunchSourceRangeInput& output) {
    if (base == 0 || bytes == 0 || bytes > 0x2000 || !native_launch_attempt_detail::Range(base, bytes, 48) ||
        ((base & 0xFFFU) + bytes + 0xFFFU) / 0x1000 > kNativeLaunchSourceRangePages) return false;
    output = {base, static_cast<u32>(bytes), flags};
    return true;
}
bool CodeRange(u64 first, u64 second, u64 continuation, NativeLaunchSourceRangeInput& output) {
    const u64 low = first < second ? first : second, high = first < second ? second : first;
    if (high > ~u64{0} - continuation || high + continuation <= low) return false;
    return Range(low, high + continuation - low, 5, output);
}
} // namespace
#endif

bool SeedNativeLaunchRecoveryPacket(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const auto& current = vcpu.NativeLaunchCurrent;
    const auto& capture = vcpu.NativeLaunchAttempt.capture;
    const auto* control = NativeLaunchRecoveryState(vcpu);
    u64 entry = 0, exit = 0, actual = 0;
    if (!Owner(vcpu, NativeLaunchPhase::Bound) || KeGetCurrentIrql() != IPI_LEVEL || ReadLong(vcpu.State) != VcpuVmxOn ||
        !MatchesFrozenNativeLaunch(vcpu.NativeLaunch.binding.cpu, vcpu.NativeLaunch.binding.epoch) ||
        control->state != static_cast<u64>(NativeLaunchRecoveryPhase::Prepared) || !NativeTables(vcpu) || !PreparedImage(vcpu) ||
        (current.features & ~0x1FFU) != 0 || ((current.features & NativeLaunchCet) != 0 && (current.Get(Value::SCet) & 5U) != 0) ||
        !native_launch_recovery_program_detail::Get(current, kVmcsFieldEntryControls, entry) ||
        !native_launch_recovery_program_detail::Get(current, kVmcsFieldExitControls, exit) ||
        !VmxOk(HvVmPtrSt(&actual)) || actual != vcpu.VmcsPhys) return false;
    auto& native = vcpu.NativeRecovery.native;
    RtlZeroMemory(&native, sizeof(native));
    native.cr0 = vcpu.OriginalCr0; native.cr3 = vcpu.NativeLaunchSource.source_cr3; native.cr4 = vcpu.OriginalCr4;
    native.live_cr0 = current.Get(Value::Cr0); native.live_cr4 = current.Get(Value::Cr4);
    native.efer = current.Get(Value::Efer); native.pat = current.Get(Value::Pat);
    native.fs = current.Get(Value::FsBase); native.gs = current.Get(Value::GsBase); native.kgs = current.Get(Value::KernelGs);
    native.dr7 = current.Get(Value::Dr7); native.debugctl = current.Get(Value::Debugctl);
    native.sysenter_cs = current.Get(Value::SysenterCs); native.sysenter_esp = current.Get(Value::SysenterEsp);
    native.sysenter_eip = current.Get(Value::SysenterEip);
    TableImage(native.gdtr, current.Get(Value::GdtLimit), current.Get(Value::GdtBase));
    TableImage(native.idtr, current.Get(Value::IdtLimit), current.Get(Value::IdtBase));
    native.selectors = static_cast<u64>(current.segments[3].selector) | (static_cast<u64>(current.segments[0].selector) << 16) |
        (static_cast<u64>(current.segments[4].selector) << 32) | (static_cast<u64>(current.segments[5].selector) << 48);
    native.features = current.features;
    if ((current.features & NativeLaunchCet) != 0) native.s_cet = current.Get(Value::SCet);
    if ((current.features & NativeLaunchUserShadow) != 0) {
        native.ist = current.Get(Value::Ist); native.pl0 = current.Get(Value::Pl0); native.pl1 = current.Get(Value::Pl1);
        native.pl2 = current.Get(Value::Pl2); native.pl3 = current.Get(Value::Pl3);
    }
    if ((current.features & (NativeLaunchUserShadow | NativeLaunchUserIbt)) != 0) native.u_cet = current.Get(Value::UCet);
    if ((current.features & NativeLaunchPt) != 0) native.pt_control = current.Get(Value::Pt);
    if ((current.features & NativeLaunchXfd) != 0) { native.xfd = current.Get(Value::Xfd); native.xfd_error = current.Get(Value::XfdError); }
    native.image = capture.image; native.xstate_mode = capture.mode; native.xsaves = capture.xsaves;
    native.user_mask = capture.user_mask; native.supervisor_mask = capture.supervisor_mask;
    native.token = kNativeLaunchRecoveredToken; native.tr_selector = current.segments[7].selector;
    native.tr_base = current.segments[7].base; native.tr_limit = current.segments[7].limit; native.tr_ar = current.segments[7].ar;
    native.entry_controls = entry; native.exit_controls = exit;
    return true;
#else
    UNREFERENCED_PARAMETER(vcpu); return false;
#endif
}
bool CaptureNativeLaunchRecoveryReturn(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const auto* control = NativeLaunchRecoveryState(vcpu);
    auto& backing = vcpu.NativeRecovery;
    if (!Owner(vcpu, NativeLaunchPhase::Armed) || ReadLong(vcpu.State) != VcpuLaunched ||
        control->state != static_cast<u64>(NativeLaunchRecoveryPhase::Committed) || !ValidateNativeLaunchLateSource(vcpu) ||
        !CapturedGeometry(vcpu) || !ValidateFrozenNativeLaunchReturnMappings(vcpu) ||
        !ReadFrozenNativeLaunchStack(vcpu, vcpu.NativeLaunchAttempt.capture.far_rsp, backing.source, sizeof(backing.source)) ||
        !ValidateNativeLaunchLateSource(vcpu) || !StackMatches(vcpu)) return false;
    const auto& capture = vcpu.NativeLaunchAttempt.capture;
    auto& native = backing.native;
    native.near_rsp = capture.near_rsp; native.far_rsp = capture.far_rsp; native.far_return = capture.far_return;
    native.flags = capture.rflags; native.post_rsp = capture.post_rsp; native.cs = capture.cs; native.ss = capture.ss;
    native.rbp = capture.inner_frame + 0x80;
    native.rbx = Word(backing.source, 0x380); native.rsi = Word(backing.source, 0x370); native.rdi = Word(backing.source, 0x368);
    native.r12 = Word(backing.source, 0x340); native.r13 = Word(backing.source, 0x338);
    native.r14 = Word(backing.source, 0x330); native.r15 = Word(backing.source, 0x328);
    for (u32 index = 0; index < 5; ++index) native.iret[index] = Word(backing.source, index * sizeof(u64));
    return true;
#else
    UNREFERENCED_PARAMETER(vcpu); return false;
#endif
}
u32 NativeLaunchRecoverySourceRanges(const VcpuContext& vcpu, knhv::NativeLaunchSourceRangeInput* ranges, u32 capacity) {
#if KNHV_NATIVE_HOST_MEMORY
    if (ranges == nullptr || capacity < 4 || !vcpu.NativeRecovery.prepared ||
        vcpu.NativeRecoveryVmcsVirt == nullptr || !knhv::IsNativeVmcsFrame(vcpu.NativeRecoveryVmcsPhys)) return 0;
    const auto* control = NativeLaunchRecoveryState(vcpu);
    knhv::NativeLaunchSourceRangeInput prepared[4]{};
    if (control == nullptr ||
        !CodeRange(reinterpret_cast<u64>(HvNativeLaunchRecoveryNativeBegin), reinterpret_cast<u64>(HvNativeLaunchRecoveryNativeEnd), 0, prepared[0]) ||
        !Range(reinterpret_cast<u64>(&vcpu.NativeRecovery.native), sizeof(vcpu.NativeRecovery.native), 3, prepared[1]) ||
        !Range(reinterpret_cast<u64>(control), sizeof(*control), 3, prepared[2]) ||
        !CodeRange(reinterpret_cast<u64>(HvNativeLaunchFarReturn), reinterpret_cast<u64>(HvNativeLaunchReturned), 0x20, prepared[3])) return 0;
    for (u32 index = 0; index < 4; ++index) ranges[index] = prepared[index];
    return 4;
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(ranges); UNREFERENCED_PARAMETER(capacity); return 0;
#endif
}
