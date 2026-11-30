#pragma once

#include "knhv_abi.h"

namespace knhv {

enum class NativeVmcsSwitchStep : u32 {
    None,
    ValidatePages,
    ReadOriginal,
    VerifyOriginal,
    ClearProbe,
    LoadProbe,
    ReadProbe,
    VerifyProbe,
    WriteLink,
    ReadLink,
    VerifyLink,
    ClearProbeAfterUse,
    RestoreOriginal,
    ReadRestored,
    VerifyRestored,
    ReadSourceField,
    WriteProbeField,
    ReadProbeField,
    VerifyProbeField,
};

struct NativeVmcsSwitchResult {
    NativeVmcsSwitchStep failure;
    NativeVmcsSwitchStep recovery_failure;
    // only report ownership that was confirmed in this check
    bool original_current;
    bool probe_released;

    bool Succeeded() const noexcept {
        return failure == NativeVmcsSwitchStep::None &&
               recovery_failure == NativeVmcsSwitchStep::None &&
               original_current && probe_released;
    }
};

namespace native_vmcs_switch_detail {

template <typename Ops>
NativeVmcsSwitchResult RecoverOriginalVmcs(Ops& ops, u64 original, u64 probe,
                                          NativeVmcsSwitchStep failure) {
    using Step = NativeVmcsSwitchStep;
    u64 current = 0;
    // attempt every recovery operation before deciding what the owner can reuse
    const bool released = ops.Clear(probe);
    const bool restored = ops.Load(original);
    const bool read_restored = ops.ReadCurrent(current);
    const bool original_current = read_restored && current == original;
    Step recovery_failure = Step::None;
    if (!released) recovery_failure = Step::ClearProbeAfterUse;
    else if (!restored) recovery_failure = Step::RestoreOriginal;
    else if (!read_restored) recovery_failure = Step::ReadRestored;
    else if (!original_current) recovery_failure = Step::VerifyRestored;
    return {failure, recovery_failure, original_current, released};
}

template <typename Ops>
NativeVmcsSwitchStep CheckProbeVmcs(Ops& ops, u64 probe) {
    using Step = NativeVmcsSwitchStep;
    constexpr u64 no_link = ~u64{0};
    u64 current = 0;
    u64 link = 0;
    if (!ops.Clear(probe)) return Step::ClearProbe;
    if (!ops.Load(probe)) return Step::LoadProbe;
    if (!ops.ReadCurrent(current)) return Step::ReadProbe;
    if (current != probe) return Step::VerifyProbe;
    if (!ops.WriteLink(no_link)) return Step::WriteLink;
    if (!ops.ReadLink(link)) return Step::ReadLink;
    return link == no_link ? Step::None : Step::VerifyLink;
}

}  // namespace native_vmcs_switch_detail

// the VMX owner supplies its current VMCS and a distinct, registered probe page
// keep both pages resident on the same CPU throughout the check and recovery
// each operation reports its own failure and a successful read supplies its output
template <typename Ops>
NativeVmcsSwitchResult RunNativeVmcsSwitch(Ops& ops, u64 original, u64 probe) {
    using Step = NativeVmcsSwitchStep;
    constexpr u64 page_offset_mask = 0xFFFU;
    if (original == 0 || probe == 0 || original == probe ||
        ((original | probe) & page_offset_mask) != 0) {
        return {Step::ValidatePages, Step::None, false, false};
    }

    u64 current = 0;
    if (!ops.ReadCurrent(current)) return {Step::ReadOriginal, Step::None, false, false};
    if (current != original) return {Step::VerifyOriginal, Step::None, false, false};

    const auto failure = native_vmcs_switch_detail::CheckProbeVmcs(ops, probe);
    return native_vmcs_switch_detail::RecoverOriginalVmcs(ops, original, probe, failure);
}

}  // namespace knhv
