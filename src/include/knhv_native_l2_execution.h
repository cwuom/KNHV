#pragma once

#include "knhv_native_l2_transition.h"
#include "knhv_vmx_probe_payload.h"

namespace knhv {

enum class NativeL2ProbeFailure : u32 {
    None, Ownership, Retention, Selection, Configuration, EntryBacking,
    EntryPermit, EntryFields, PhysicalEntry, ExitObservation, Interrupted, Recovery,
    InitialInvalidation
};

struct NativeL2ExecutionInput {
    const VmxProbeRoundRequest& request;
    const VmxProbeHardwareBinding& binding;
    u64 original_vmcs;
    const VmxProbePayloadPage& code;
    const VmxProbePayloadPage& result;
    const VmxProbeResidentBacking& backing;
    NativeL2Transition& transition;
};

struct NativeL2ExecutionResult {
    NativeL2ProbeFailure failure = NativeL2ProbeFailure::None;
    u32 exit_count = 0;
    u64 last_entry_sequence = 0;
    u64 last_reason = 0;
    bool passed = false;
    bool safe_to_release = false;
    bool needs_nmi_handoff = false;
    bool fatal_required = false;
    bool original_current = false;
    bool probe_released = false;
    bool ept_invalidated = false;
    bool recovery_failed = false;
};

namespace native_l2_execution_detail {

inline void ResetTransition(NativeL2Transition& transition,
                             const VmxProbeHardwareBinding& binding, u64 sequence) {
    NativeL2Transition fresh{};
    fresh.expected_vmcs = binding.vmcs_frame;
    fresh.expected_eptp = binding.ept_pointer;
    fresh.entry_sequence = sequence;
    for (u32 index = 0; index < sizeof(fresh.probe_idtr); ++index) {
        fresh.probe_idtr[index] = transition.probe_idtr[index];
    }
    transition = fresh;
}

inline bool IsMachineCheck(const NativeL2Transition& transition) {
    if ((transition.read_mask & kNativeL2ReadReason) == 0) return false;
    if ((transition.raw_exit_reason & 0xFFFFU) == 41) return true;
    return transition.raw_exit_reason == 0 &&
        (transition.read_mask & kNativeL2ReadInterruption) != 0 &&
        (transition.interruption_info & 0x800007FFULL) == 0x80000312ULL;
}

template <typename Ops>
bool EnterRound(Ops& ops, VmxProbeRoundTrip& trial, const NativeL2ExecutionInput& input,
                 u32 round, NativeL2ExecutionResult& result) {
    if (trial.VerifyEntryBacking(input.binding, input.backing) != VmxProbeBackingStatus::Ready) {
        result.failure = NativeL2ProbeFailure::EntryBacking;
        return false;
    }
    const auto entry = round == 0 ? VmxProbeRoundEntry::Launch : VmxProbeRoundEntry::Resume;
    const u64 sequence = input.request.launch_sequence + round;
    const VmxProbeEntryRequest request{input.request.identity, sequence, ops.ReadPhysicalTsc(), entry};
    const auto permit = trial.AuthorizeEntry(request, input.backing.vmcs->observation.timer);
    const auto action = round == 0 ? VmxProbeRoundAction::Launch : VmxProbeRoundAction::Resume;
    if (permit.action != action) {
        result.failure = NativeL2ProbeFailure::EntryPermit;
        return false;
    }
    result.last_entry_sequence = sequence;
    if (!ops.ProgramEntry(permit)) {
        result.failure = NativeL2ProbeFailure::EntryFields;
        return false;
    }
    auto& transition = input.transition;
    ResetTransition(transition, input.binding, sequence);
    const auto returned = ops.Enter(transition, entry);
    const auto event = ClassifyNativeL2Event(transition);
    result.needs_nmi_handoff = event == NativeL2EventDisposition::Nmi;
    result.last_reason = (transition.read_mask & kNativeL2ReadReason) != 0
                             ? transition.raw_exit_reason : 0;
    if (returned != transition.result || event == NativeL2EventDisposition::Unknown ||
        returned == NativeL2Return::ExitReadFailure || IsMachineCheck(transition)) {
        result.fatal_required = true;
        result.failure = NativeL2ProbeFailure::ExitObservation;
        return false;
    }
    if (result.needs_nmi_handoff) {
        result.failure = NativeL2ProbeFailure::Interrupted;
        return false;
    }
    if (returned != NativeL2Return::Exited) {
        result.failure = NativeL2ProbeFailure::PhysicalEntry;
        return false;
    }
    ++result.exit_count;
    const VmxProbeRoundExit observation{
        input.request.identity, sequence, permit.next_rip, transition.guest_rip,
        entry, static_cast<u32>(transition.raw_exit_reason),
        static_cast<u32>(transition.instruction_length), transition.observed_tsc,
        transition.observed_vmcs, transition.observed_eptp};
    const auto observed = trial.Observe(observation, input.backing);
    if (round == 0 && observed.action == VmxProbeRoundAction::AwaitResume) return true;
    if (round == 1 && observed.action == VmxProbeRoundAction::Complete) {
        result.passed = true;
        return true;
    }
    result.failure = NativeL2ProbeFailure::ExitObservation;
    return false;
}

template <typename Ops>
void Recover(Ops& ops, VmxProbeRoundTrip& trial, const NativeL2ExecutionInput& input,
              NativeL2ExecutionResult& result) {
    trial.Abort();
    const auto acknowledge = [&](VmxProbeRecoveryStep step) {
        return trial.AcknowledgeRecovery(input.binding, result.last_entry_sequence, step);
    };
    const bool quiescent = acknowledge(VmxProbeRecoveryStep::HostQuiescent);
    result.probe_released = ops.Clear(input.binding.vmcs_frame);
    const bool restored = ops.Load(input.original_vmcs);
    u64 current = 0;
    result.original_current = ops.ReadCurrent(current) && current == input.original_vmcs;
    result.ept_invalidated = ops.Invalidate(input.binding.ept_pointer);
    const bool drained = ops.ReferencesDrained();
    const bool released = quiescent && result.probe_released &&
        acknowledge(VmxProbeRecoveryStep::VmcsCleared) && result.ept_invalidated &&
        acknowledge(VmxProbeRecoveryStep::EptInvalidated) && drained &&
        acknowledge(VmxProbeRecoveryStep::ReferencesDrained) && trial.TryReleasePages();
    result.recovery_failed = !released || !restored || !result.original_current;
    if (result.recovery_failed) {
        if (result.failure == NativeL2ProbeFailure::None) result.failure = NativeL2ProbeFailure::Recovery;
        result.fatal_required = true;
        result.passed = false;
    }
    result.safe_to_release = !result.fatal_required && !result.recovery_failed;
}

}  // namespace native_l2_execution_detail

// the owner serializes this fresh trial; Enter returns only after L2 has stopped
// every callback and backing view remains valid until hardware recovery completes
template <typename Ops>
NativeL2ExecutionResult RunNativeL2Execution(Ops& ops, VmxProbeRoundTrip& trial,
                                           const NativeL2ExecutionInput& input) {
    NativeL2ExecutionResult result;
    u64 current = 0;
    if (input.original_vmcs == 0 || input.original_vmcs == input.binding.vmcs_frame ||
        ((input.original_vmcs | input.binding.vmcs_frame) & 0xFFFU) != 0 ||
        !ops.ReadCurrent(current) || current != input.original_vmcs) {
        result.failure = NativeL2ProbeFailure::Ownership;
        result.fatal_required = true;
        return result;
    }
    result.original_current = true;
    if (!trial.Begin(input.request, input.code, input.result)) {
        result.failure = NativeL2ProbeFailure::Retention;
        result.fatal_required = true;
        return result;
    }
    if (!trial.RetainForHardware(input.binding, input.backing)) {
        result.failure = NativeL2ProbeFailure::Retention;
        trial.Abort();
        result.safe_to_release = trial.TryReleasePages();
        result.fatal_required = !result.safe_to_release;
        return result;
    }
    if (!ops.Clear(input.binding.vmcs_frame) || !ops.Load(input.binding.vmcs_frame) ||
        !ops.ReadCurrent(current) || current != input.binding.vmcs_frame) {
        result.failure = NativeL2ProbeFailure::Selection;
    } else if (!ops.Configure(input.binding)) {
        result.failure = NativeL2ProbeFailure::Configuration;
    } else if (!ops.Invalidate(input.binding.ept_pointer)) {
        // a reused root frame may retain translations from an earlier VMX lifetime
        result.failure = NativeL2ProbeFailure::InitialInvalidation;
    } else {
        for (u32 round = 0; round < kVmxProbePayloadMarkerCount; ++round) {
            if (!native_l2_execution_detail::EnterRound(ops, trial, input, round, result)) break;
        }
    }
    native_l2_execution_detail::Recover(ops, trial, input, result);
    return result;
}

}  // namespace knhv
