#include "knhv_nested_execution.h"

namespace knhv {
namespace {

bool IsVersionedSizeValid(u32 version, u32 size, u32 required) {
    return version == kNestedExecutionContractVersion && size >= required &&
           size <= kNestedExecutionMaxStructSize;
}

bool IsStateValueValid(u32 state) {
    return state <= static_cast<u32>(NestedExecutionState::Quarantined);
}

bool IsIdentityValid(const NestedExecutionContext& context) {
    return context.generation != 0 && context.vmcs12_id != 0 &&
           context.vmcs02_id != 0 && context.vmcs12_id != context.vmcs02_id &&
           (context.flags & kNestedExecutionFlagTimeBound) != 0 &&
           (context.flags & kNestedExecutionFlagInterruptBound) != 0 &&
           context.time_generation == context.generation &&
           context.interrupt_generation == context.generation;
}

bool IsPendingExitValid(const NestedExecutionContext& context) {
    if (context.pending_exit_reserved != 0) return false;
    if (context.pending_exit_sequence == 0) {
        return context.pending_exit_reason == 0 &&
               context.pending_exit_qualification == 0;
    }
    return context.pending_exit_reason <= 0xFFFFU;
}

void ClearPendingExit(NestedExecutionContext* context) {
    context->pending_exit_reason = 0;
    context->pending_exit_reserved = 0;
    context->pending_exit_sequence = 0;
    context->pending_exit_qualification = 0;
}

bool IsGenerationMatch(const NestedExecutionContext* context,
                       u64 expected_generation) {
    return expected_generation != 0 && context != nullptr &&
           context->generation == expected_generation;
}

bool MatchesCurrentVmcs12(const Vmcs02Image& image, const Vmcs12Model& vmcs12,
                           const NestedCapabilities& capabilities,
                           const Vmcs02Policy& policy) {
    Vmcs02Image expected = {};
    return BuildVmcs02Model(&vmcs12, &capabilities, &policy, &expected) ==
               Vmcs02BuildStatus::Success &&
           image.pin_controls == expected.pin_controls &&
           image.primary_controls == expected.primary_controls &&
           image.secondary_controls == expected.secondary_controls &&
           image.exit_controls == expected.exit_controls &&
           image.entry_controls == expected.entry_controls &&
           image.exception_bitmap == expected.exception_bitmap &&
           image.guest_cr0 == expected.guest_cr0 &&
           image.guest_cr3 == expected.guest_cr3 &&
           image.guest_cr4 == expected.guest_cr4 &&
           image.guest_rip == expected.guest_rip &&
           image.guest_rsp == expected.guest_rsp &&
           image.guest_rflags == expected.guest_rflags;
}

}  // namespace

bool IsNestedExecutionContextValid(const NestedExecutionContext* context) {
    if (context == nullptr ||
        !IsVersionedSizeValid(context->version, context->size,
                              sizeof(NestedExecutionContext)) ||
        !IsStateValueValid(context->state) ||
        (context->flags & ~kNestedExecutionKnownFlagMask) != 0) {
        return false;
    }
    for (const u32 value : context->reserved) {
        if (value != 0) return false;
    }

    const auto state = static_cast<NestedExecutionState>(context->state);
    if (state == NestedExecutionState::Empty) {
        return context->flags == 0 && context->generation == 0 &&
               context->vmcs12_id == 0 && context->vmcs02_id == 0 &&
               context->ept_generation == 0 &&
               context->vpid_generation == 0 &&
               context->time_generation == 0 &&
               context->interrupt_generation == 0 && context->l1_vpid == 0 &&
               context->l0_vpid == 0 && IsPendingExitValid(*context);
    }
    if (!IsIdentityValid(*context) ||
        !IsPendingExitValid(*context)) {
        return false;
    }
    if ((context->flags & kNestedExecutionFlagEptBound) != 0) {
        if (context->ept_generation != context->generation) return false;
    } else if (context->ept_generation != 0) {
        return false;
    }
    if ((context->flags & kNestedExecutionFlagVpidBound) != 0) {
        if (context->vpid_generation != context->generation ||
            context->l1_vpid == 0 || context->l0_vpid == 0 ||
            context->l1_vpid > kVpidMaximum ||
            context->l0_vpid > kVpidMaximum ||
            context->l1_vpid == context->l0_vpid) {
            return false;
        }
    } else if (context->vpid_generation != 0 || context->l1_vpid != 0 ||
               context->l0_vpid != 0) {
        return false;
    }

    if (state == NestedExecutionState::ExitPending) {
        return context->pending_exit_sequence != 0;
    }
    if (state == NestedExecutionState::Prepared ||
        state == NestedExecutionState::Running) {
        return context->pending_exit_sequence == 0;
    }
    return true;
}

NestedExecutionStatus PrepareNestedExecution(
    const Vmcs12Model* vmcs12, const NestedCapabilities* capabilities,
    const Vmcs02Policy* policy, const Vmcs02Image* vmcs02,
    const Vmcs02EptBinding* ept_binding, const VpidLease* vpid_lease,
    const Vmcs02VpidBinding* vpid_binding, const NestedTimeState* time_state,
    const InterruptState* interrupt_state, u64 vmcs12_id, u64 vmcs02_id,
    NestedExecutionContext* context) {
    if (context == nullptr) return NestedExecutionStatus::InvalidParameter;
    *context = {};
    context->size = sizeof(*context);
    context->version = kNestedExecutionContractVersion;
    if (vmcs12 == nullptr || capabilities == nullptr || policy == nullptr ||
        vmcs02 == nullptr || time_state == nullptr ||
        interrupt_state == nullptr || vmcs12_id == 0 || vmcs02_id == 0 ||
        vmcs12_id == vmcs02_id ||
        !IsVmcs02ImageValid(vmcs02, capabilities, policy) ||
        !MatchesCurrentVmcs12(*vmcs02, *vmcs12, *capabilities, *policy) ||
        !IsNestedTimeStateValid(time_state) ||
        !IsInterruptStateValid(interrupt_state) ||
        time_state->generation != policy->generation ||
        interrupt_state->generation != policy->generation) {
        return NestedExecutionStatus::InvalidParameter;
    }

    NestedExecutionContext staged = *context;
    const bool ept_enabled =
        (vmcs12->secondary_controls & kNestedSecondaryEnableEpt) != 0;
    if (ept_enabled) {
        if (ept_binding == nullptr ||
            !IsVmcs02EptBindingCompatible(vmcs12, policy, ept_binding,
                                          capabilities)) {
            return NestedExecutionStatus::InvalidParameter;
        }
        staged.flags |= kNestedExecutionFlagEptBound;
        staged.ept_generation = ept_binding->generation;
    } else if (ept_binding != nullptr) {
        return NestedExecutionStatus::InvalidParameter;
    }

    const bool vpid_enabled =
        (vmcs12->secondary_controls & kNestedSecondaryEnableVpid) != 0;
    if (vpid_enabled) {
        if (vpid_lease == nullptr || vpid_binding == nullptr ||
            !IsVmcs02VpidBindingCompatible(vmcs12, vpid_lease, vpid_binding,
                                            capabilities)) {
            return NestedExecutionStatus::InvalidParameter;
        }
        staged.flags |= kNestedExecutionFlagVpidBound;
        staged.vpid_generation = vpid_binding->generation;
        staged.l1_vpid = vpid_binding->l1_vpid;
        staged.l0_vpid = vpid_binding->l0_vpid;
    } else if (vpid_lease != nullptr || vpid_binding != nullptr) {
        return NestedExecutionStatus::InvalidParameter;
    }

    staged.state = static_cast<u32>(NestedExecutionState::Prepared);
    staged.flags |= kNestedExecutionFlagTimeBound | kNestedExecutionFlagInterruptBound;
    staged.generation = policy->generation;
    staged.vmcs12_id = vmcs12_id;
    staged.vmcs02_id = vmcs02_id;
    staged.time_generation = time_state->generation;
    staged.interrupt_generation = interrupt_state->generation;
    if (!IsNestedExecutionContextValid(&staged)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    *context = staged;
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus BeginNestedExecution(NestedExecutionContext* context,
                                            u64 expected_generation) {
    if (!IsNestedExecutionContextValid(context)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (!IsGenerationMatch(context, expected_generation)) {
        return NestedExecutionStatus::GenerationMismatch;
    }
    if (context->state != static_cast<u32>(NestedExecutionState::Prepared)) {
        return context->state ==
                       static_cast<u32>(NestedExecutionState::Quarantined)
                   ? NestedExecutionStatus::QuarantineRequired
                   : NestedExecutionStatus::StateConflict;
    }
    context->state = static_cast<u32>(NestedExecutionState::Running);
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus RecordNestedExecutionExit(
    NestedExecutionContext* context, u64 expected_generation, u32 reason,
    u64 sequence, u64 qualification) {
    if (!IsNestedExecutionContextValid(context) || sequence == 0 ||
        reason > 0xFFFFU) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (!IsGenerationMatch(context, expected_generation)) {
        return NestedExecutionStatus::GenerationMismatch;
    }
    if (context->state != static_cast<u32>(NestedExecutionState::Running)) {
        return context->state ==
                       static_cast<u32>(NestedExecutionState::Quarantined)
                   ? NestedExecutionStatus::QuarantineRequired
                   : NestedExecutionStatus::StateConflict;
    }
    context->pending_exit_reason = reason;
    context->pending_exit_sequence = sequence;
    context->pending_exit_qualification = qualification;
    context->state = static_cast<u32>(NestedExecutionState::ExitPending);
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus ResumeNestedExecution(NestedExecutionContext* context,
                                             u64 expected_generation) {
    if (!IsNestedExecutionContextValid(context)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (!IsGenerationMatch(context, expected_generation)) {
        return NestedExecutionStatus::GenerationMismatch;
    }
    if (context->state !=
        static_cast<u32>(NestedExecutionState::ExitPending)) {
        return context->state ==
                       static_cast<u32>(NestedExecutionState::Quarantined)
                   ? NestedExecutionStatus::QuarantineRequired
                   : NestedExecutionStatus::StateConflict;
    }
    ClearPendingExit(context);
    context->state = static_cast<u32>(NestedExecutionState::Running);
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus QuarantineNestedExecution(
    NestedExecutionContext* context, u64 expected_generation) {
    if (!IsNestedExecutionContextValid(context)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (!IsGenerationMatch(context, expected_generation)) {
        return NestedExecutionStatus::GenerationMismatch;
    }
    const auto state = static_cast<NestedExecutionState>(context->state);
    if (state == NestedExecutionState::Empty ||
        state == NestedExecutionState::Quarantined) {
        return NestedExecutionStatus::StateConflict;
    }
    context->state = static_cast<u32>(NestedExecutionState::Quarantined);
    return NestedExecutionStatus::Success;
}

}  // namespace knhv
