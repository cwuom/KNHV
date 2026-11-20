#include "knhv_nested_execution.h"
#include "nested_internal.h"

namespace knhv {
namespace {

constexpr u32 kFailedEntryReasonBit = 1U << 31;

bool IsFailedEntryReason(u32 reason) {
    return reason == static_cast<u32>(ExitReason::InvalidGuestState) ||
           reason == static_cast<u32>(ExitReason::MsrLoading) ||
           reason == static_cast<u32>(ExitReason::MachineCheck);
}

bool IsSyntheticReflectionAddressMetadataValid(const NestedExitPacketV2& packet,
                                               const NestedExecutionContext& context) {
    constexpr u64 gla_valid = 1ULL << 7U;
    constexpr u64 string_io = 1ULL << 4U;
    const auto reason = static_cast<ExitReason>(packet.basic_reason);
    const bool has_gla = (packet.flags & kNestedExitPacketFlagHasGuestLinear) != 0;
    const bool has_gpa = (packet.flags & kNestedExitPacketFlagHasGuestPhysical) != 0;
    if (reason == ExitReason::EptViolation) {
        return (context.flags & kNestedExecutionFlagEptBound) != 0 && has_gpa &&
               has_gla == ((packet.qualification & gla_valid) != 0);
    }
    return !has_gpa && (!has_gla || (reason == ExitReason::IoInstruction &&
                                    (packet.qualification & string_io) != 0));
}

bool IsVersionedSizeValid(u32 version, u32 size, u32 required) {
    return version == kNestedExecutionContractVersion && size >= required &&
           size <= kNestedExecutionMaxStructSize;
}

bool IsStateValueValid(u32 state) {
    return state <= static_cast<u32>(NestedExecutionState::ReflectedToL1);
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

NestedExecutionStatus FinishPendingExit(NestedExecutionContext* context,
                                         u64 expected_generation,
                                         NestedExecutionState next_state) {
    if (!IsNestedExecutionContextValid(context)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (!IsGenerationMatch(context, expected_generation)) {
        return NestedExecutionStatus::GenerationMismatch;
    }
    const auto state = static_cast<NestedExecutionState>(context->state);
    if (state != NestedExecutionState::ExitPending) {
        return state == NestedExecutionState::Quarantined
                   ? NestedExecutionStatus::QuarantineRequired
                   : NestedExecutionStatus::StateConflict;
    }
    ClearPendingExit(context);
    context->state = static_cast<u32>(next_state);
    return NestedExecutionStatus::Success;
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
    return state == NestedExecutionState::Quarantined ||
           context->pending_exit_sequence == 0;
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
    return FinishPendingExit(context, expected_generation,
                             NestedExecutionState::Running);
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
        state == NestedExecutionState::ReflectedToL1 ||
        state == NestedExecutionState::Quarantined) {
        return NestedExecutionStatus::StateConflict;
    }
    context->state = static_cast<u32>(NestedExecutionState::Quarantined);
    return NestedExecutionStatus::Success;
}

bool NestedExecutionTracker::Initialize(
    const NestedExecutionContext& prepared, u64 l0_generation, u64 vcpu_id,
    u32 physical_bits, u32 linear_bits) {
    return (prepared.flags & kNestedExecutionFlagVpidBound) == 0 &&
           InitializeContext(prepared, l0_generation, vcpu_id, physical_bits, linear_bits);
}

bool NestedExecutionTracker::InitializeContext(
    const NestedExecutionContext& prepared, u64 l0_generation, u64 vcpu_id,
    u32 physical_bits, u32 linear_bits) {
    if (context_.generation != 0 || l0_generation == 0 || vcpu_id == 0 ||
        physical_bits < 12U || physical_bits > 52U ||
        linear_bits < 48U || linear_bits > 63U ||
        !IsNestedExecutionContextValid(&prepared) ||
        prepared.state != static_cast<u32>(NestedExecutionState::Prepared)) {
        return false;
    }
    context_ = prepared;
    l0_generation_ = l0_generation;
    vcpu_id_ = vcpu_id;
    physical_bits_ = physical_bits;
    linear_bits_ = linear_bits;
    return true;
}

bool NestedExecutionTracker::InitializeForSyntheticReflection(
    const NestedExecutionContext& prepared, u64 l0_generation, NestedVcpu& vcpu) {
    const auto* vmcs = nested_internal::CurrentSyntheticReflectionTarget(vcpu);
    if (vmcs == nullptr || prepared.vmcs12_id != vmcs->region_gpa ||
        prepared.generation != vcpu.generation ||
        vcpu.generation == ~static_cast<u32>(0) ||
        !Initialize(prepared, l0_generation, vcpu.admission.generation,
                    vcpu.capabilities.max_physical_address_bits,
                    vcpu.capabilities.linear_address_bits)) {
        return false;
    }
    synthetic_vcpu_ = &vcpu;
    synthetic_vmcs12_ = vmcs;
    return true;
}

NestedExecutionStatus NestedExecutionTracker::Begin() {
    if ((context_.flags & kNestedExecutionFlagVpidBound) != 0) {
        return NestedExecutionStatus::StateConflict;
    }
    return BeginNestedExecution(&context_, context_.generation);
}

NestedExecutionStatus NestedExecutionTracker::Record(
    const NestedExitPacketV2& packet, const ExitPolicy& policy, u64 sequence) {
    if ((context_.flags & kNestedExecutionFlagVpidBound) != 0) {
        return NestedExecutionStatus::StateConflict;
    }
    return RecordExit(packet, policy, sequence);
}

NestedExecutionStatus NestedExecutionTracker::RecordExit(
    const NestedExitPacketV2& packet, const ExitPolicy& policy, u64 sequence) {
    if (!IsNestedExecutionContextValid(&context_) || sequence == 0) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (context_.state == static_cast<u32>(NestedExecutionState::Quarantined)) {
        return NestedExecutionStatus::QuarantineRequired;
    }
    if (context_.state != static_cast<u32>(NestedExecutionState::Running) ||
        sequence <= last_sequence_) {
        return NestedExecutionStatus::StateConflict;
    }
    const bool failed_entry = (packet.flags & kNestedExitPacketFlagEntryFailure) != 0;
    if (failed_entry != IsFailedEntryReason(packet.basic_reason)) {
        return NestedExecutionStatus::InvalidParameter;
    }

    ExitDecision decision = {};
    const auto packet_status = EvaluateNestedExitPacketV2(
        &packet, &policy, physical_bits_, linear_bits_, l0_generation_,
        context_.generation, vcpu_id_, context_.vmcs12_id, context_.vmcs02_id,
        &decision);
    if (packet_status == NestedExitPacketStatus::InvalidParameter) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (packet_status == NestedExitPacketStatus::GenerationMismatch) {
        return NestedExecutionStatus::GenerationMismatch;
    }
    const auto action = static_cast<ExitAction>(decision.action);
    if (failed_entry || packet_status != NestedExitPacketStatus::Success ||
        (packet.flags & kNestedExitPacketFlagHostOwned) != 0 ||
        (action != ExitAction::ResumeGuest && action != ExitAction::ReflectToL1)) {
        const auto status = QuarantineNestedExecution(&context_, context_.generation);
        if (status != NestedExecutionStatus::Success) return status;
        if (failed_entry) {
            // retain the normalized failure reason without creating a resumable exit
            entry_failure_ = {packet.basic_reason | kFailedEntryReasonBit,
                              sequence, packet.qualification};
        }
        last_sequence_ = sequence;
        return NestedExecutionStatus::QuarantineRequired;
    }
    if (synthetic_vcpu_ != nullptr && action == ExitAction::ReflectToL1 &&
        !IsSyntheticReflectionAddressMetadataValid(packet, context_)) {
        return NestedExecutionStatus::InvalidParameter;
    }

    auto next = context_;
    const auto status = RecordNestedExecutionExit(&next, context_.generation,
        packet.basic_reason, sequence, packet.qualification);
    if (status != NestedExecutionStatus::Success) return status;
    if (!ReleaseExecutionUse()) return NestedExecutionStatus::StateConflict;
    context_ = next;
    pending_packet_ = packet;
    pending_packet_.size = sizeof(pending_packet_);
    pending_decision_ = decision;
    last_sequence_ = sequence;
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus NestedExecutionTracker::Resume(u64 sequence) {
    if ((context_.flags & kNestedExecutionFlagVpidBound) != 0) {
        return NestedExecutionStatus::StateConflict;
    }
    return ConsumePendingExit(sequence, ExitAction::ResumeGuest);
}

NestedExecutionStatus NestedExecutionTracker::CompleteReflection(u64 sequence) {
    if (synthetic_vcpu_ != nullptr) return NestedExecutionStatus::StateConflict;
    return ConsumePendingExit(sequence, ExitAction::ReflectToL1);
}

NestedExecutionStatus NestedExecutionTracker::CommitSyntheticReflection(
    NestedVcpu& vcpu, u64 sequence) {
    NestedExecutionContext next = {};
    const auto status = StagePendingExit(sequence, ExitAction::ReflectToL1, next);
    if (status != NestedExecutionStatus::Success) return status;
    if (synthetic_vcpu_ == nullptr) return NestedExecutionStatus::StateConflict;
    if (&vcpu != synthetic_vcpu_ || vcpu.admission.generation != vcpu_id_ ||
        vcpu.generation != context_.generation ||
        vcpu.capabilities.max_physical_address_bits != physical_bits_ ||
        vcpu.capabilities.linear_address_bits != linear_bits_) {
        return NestedExecutionStatus::GenerationMismatch;
    }
    auto* vmcs = nested_internal::CurrentSyntheticReflectionTarget(vcpu);
    const u32 next_generation = vcpu.generation + 1U;
    if (vmcs == nullptr || vmcs != synthetic_vmcs12_ ||
        vmcs->region_gpa != context_.vmcs12_id || next_generation == 0) {
        return NestedExecutionStatus::GenerationMismatch;
    }

    const auto& packet = pending_packet_;
    if ((packet.flags & kNestedExitPacketFlagHasGuestExecutionState) != 0) {
        const bool has_events = (packet.flags & kNestedExitPacketFlagHasGuestEventState) != 0;
        nested_internal::Vmcs12GuestEventFields events{
            packet.interruptibility, packet.pending_debug,
        };
        if (!nested_internal::StoreVmcs12GuestExecutionState(
                *vmcs, packet.guest_rip, packet.guest_rsp, packet.guest_rflags,
                has_events ? &events : nullptr)) {
            return NestedExecutionStatus::InvalidParameter;
        }
    }
    nested_internal::StoreVmcs12ExitFields(*vmcs, {
        packet.basic_reason, packet.instruction_length, packet.qualification,
        packet.guest_linear, packet.guest_physical, packet.vmx_instruction_info,
        packet.interruption_info, packet.interruption_error_code,
        packet.idt_vectoring_info, packet.idt_vectoring_error_code,
    });
    vcpu.generation = next_generation;
    vcpu.l2_running = 0;
    PublishExitConsumption(next);
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus NestedExecutionTracker::StagePendingExit(
    u64 sequence, ExitAction action, NestedExecutionContext& next) const {
    if (context_.state == static_cast<u32>(NestedExecutionState::ExitPending) &&
        (sequence != context_.pending_exit_sequence ||
         pending_decision_.action != static_cast<u32>(action))) {
        return NestedExecutionStatus::StateConflict;
    }
    const auto next_state = action == ExitAction::ReflectToL1
                                ? NestedExecutionState::ReflectedToL1
                                : NestedExecutionState::Running;
    next = context_;
    return FinishPendingExit(&next, context_.generation, next_state);
}

void NestedExecutionTracker::PublishExitConsumption(const NestedExecutionContext& next) {
    context_ = next;
    pending_packet_ = {};
    pending_decision_ = {};
}

NestedExecutionStatus NestedExecutionTracker::ConsumePendingExit(u64 sequence,
                                                                ExitAction action) {
    NestedExecutionContext next = {};
    const auto status = StagePendingExit(sequence, action, next);
    if (status == NestedExecutionStatus::Success) PublishExitConsumption(next);
    return status;
}

}  // namespace knhv
