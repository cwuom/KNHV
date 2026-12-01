#include "vmm_internal.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
LONG ReadAttemptState(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}
bool LocalAttemptOwner(const VcpuContext& vcpu, bool first_exit = false) {
    const u32 cpu = CurrentProcessorIndex();
    const auto& binding = vcpu.NativeLaunch.binding;
    return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu &&
        (KeGetCurrentIrql() == IPI_LEVEL || (first_exit && KeGetCurrentIrql() == HIGH_LEVEL)) &&
        ReadAttemptState(g_HvLifecycle) == kHvLifecycleStarting &&
        knhv::IsNativeLaunchOwner(vcpu.NativeLaunch, binding) && binding.owner == reinterpret_cast<u64>(&vcpu) &&
        binding.cpu == cpu && binding.vmcs == vcpu.VmcsPhys &&
        ReadAttemptState(vcpu.VmcsCurrent) == VmcsCurrentStateActive &&
        vcpu.NativeLaunchCurrent.ready && vcpu.NativeLaunchPlan.ready &&
        (first_exit ? MatchesFrozenNativeFirstExit(cpu, binding.epoch) : MatchesFrozenNativeLaunch(cpu, binding.epoch));
}
bool BuildAttemptSeed(const VcpuContext& vcpu, u64 frame, u64 sequence,
                      knhv::NativeLaunchAttemptSeed& seed) {
    const auto& current = vcpu.NativeLaunchCurrent;
    if (g_XstateMode > 2 || (g_XstateMode == 2) != static_cast<bool>(g_XsavesEnabled) ||
        g_XsaveStateSize == 0 || g_XsaveStateSize > 0x1000 ||
        (current.Get(knhv::NativeLaunchValue::SCet) & 1U) != 0) return false;
    seed.binding = vcpu.NativeLaunch.binding;
    seed.root_sequence = sequence;
    seed.inner_frame = frame;
    seed.image = reinterpret_cast<u64>(vcpu.NativeLaunchAttempt.image);
    seed.image_bytes = g_XsaveStateSize;
    seed.mode = g_XstateMode;
    if (g_XstateMode != 0) {
        seed.user_mask = g_XsaveXcr0Mask;
        seed.native_user = current.Get(knhv::NativeLaunchValue::Xcr0);
        if (g_XsavesEnabled) {
            seed.supervisor_mask = g_XsavesMask;
            seed.native_supervisor = current.Get(knhv::NativeLaunchValue::Xss);
        }
    }
    seed.cet_mode = (current.features & knhv::NativeLaunchCet) != 0 ? 1 : 0;
    seed.expected_far_return = reinterpret_cast<u64>(HvNativeLaunchFarReturn);
    seed.expected_cs = current.segments[1].selector;
    seed.expected_ss = current.segments[2].selector;
    seed.linear_bits = g_LinearAddressBits;
    return true;
}
}
#endif

knhv::NativeLaunchAttemptCapture* PrepareFrozenNativeLaunchAttempt(VcpuContext& vcpu, u64 frame, u64 sequence) {
#if KNHV_NATIVE_HOST_MEMORY
    if (!LocalAttemptOwner(vcpu) || vcpu.NativeLaunch.phase != knhv::NativeLaunchPhase::Bound ||
        ReadAttemptState(vcpu.State) != VcpuVmxOn) return nullptr;
    auto& attempt = vcpu.NativeLaunchAttempt;
    if (attempt.capture.phase != static_cast<u64>(knhv::NativeLaunchAttemptPhase::Empty)) {
        const auto& next = vcpu.NativeLaunch.binding;
        if (!knhv::IsNativeLaunchBindingValid(attempt.binding) ||
            attempt.capture.phase > static_cast<u64>(knhv::NativeLaunchAttemptPhase::Rejected) ||
            attempt.binding.owner != next.owner || attempt.binding.vmcs != next.vmcs ||
            attempt.binding.attempt >= next.attempt || attempt.binding.epoch >= next.epoch) return nullptr;
        // BeginNativeLaunch permits a new binding only after the earlier invocation joined or cancelled
        RtlZeroMemory(&attempt, sizeof(attempt));
    }
    knhv::NativeLaunchAttemptSeed seed{};
    if (!BuildAttemptSeed(vcpu, frame, sequence, seed) || !knhv::PrepareNativeLaunchAttempt(attempt, seed)) return nullptr;
    MemoryBarrier();
    return &attempt.capture;
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(frame); UNREFERENCED_PARAMETER(sequence);
    return nullptr;
#endif
}

bool ValidateFrozenNativeLaunchAttempt(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    if (!LocalAttemptOwner(vcpu) || ReadAttemptState(vcpu.State) != VcpuLaunched) return false;
    knhv::NativeLaunchAttemptSeed seed{};
    const auto& source = vcpu.NativeLaunch.source;
    return BuildAttemptSeed(vcpu, source.frame, source.root_sequence, seed) &&
        knhv::IsNativeLaunchAttemptCaptured(vcpu.NativeLaunchAttempt, seed);
#else
    UNREFERENCED_PARAMETER(vcpu);
    return true;
#endif
}
bool ValidateFrozenNativeLaunchAttemptAtFirstExit(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    if (!LocalAttemptOwner(vcpu, true) || ReadAttemptState(vcpu.State) != VcpuLaunched) return false;
    knhv::NativeLaunchAttemptSeed seed{};
    const auto& source = vcpu.NativeLaunch.source;
    return BuildAttemptSeed(vcpu, source.frame, source.root_sequence, seed) &&
        knhv::IsNativeLaunchAttemptCaptured(vcpu.NativeLaunchAttempt, seed);
#else
    UNREFERENCED_PARAMETER(vcpu);
    return true;
#endif
}
