#include "nested_model_support.h"
#include "nested_internal.h"
#include "knhv_exit.h"

namespace knhv {
namespace {
using namespace nested_internal;
constexpr u32 kExitReasonEntryFailure = 1U << 31U;
constexpr u64 kEntryEventValid = 1ULL << 31U;

// fixtures model an accepted entry; production commits only physical VMCS02 entry
void InitializeModelDecision(NestedAdmissionDecision* decision) {
    *decision = {};
    decision->size = sizeof(*decision);
    decision->version = kNestedLayerContractVersion;
    decision->state = static_cast<u32>(NestedAdmissionState::Invalid);
    decision->reason = static_cast<u32>(NestedAdmissionReason::InvalidParameter);
}

struct Vmcs12ExitFields {
    u32 reason;
    u32 instruction_length;
    u64 qualification;
    u64 guest_linear;
    u64 guest_physical;
    u32 instruction_info;
    u32 interruption_info;
    u32 interruption_error_code;
    u32 idt_vectoring_info;
    u32 idt_vectoring_error_code;
};

void StoreModelExitFields(NestedVmcs12& vmcs, const Vmcs12ExitFields& fields) {
    SetVmcsReadOnly(&vmcs, kVmcsFieldExitReason, fields.reason);
    SetVmcsReadOnly(&vmcs, kVmcsFieldExitQualification, fields.qualification);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitInstructionLength, fields.instruction_length);
    SetVmcsReadOnly(&vmcs, kVmcsFieldGuestLinearAddress, fields.guest_linear);
    SetVmcsReadOnly(&vmcs, kVmcsFieldGuestPhysicalAddress, fields.guest_physical);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitInstructionInfo, fields.instruction_info);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIntrInfo, fields.interruption_info);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIntrErrorCode, fields.interruption_error_code);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIdtVectoringInfo, fields.idt_vectoring_info);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIdtVectoringErrorCode, fields.idt_vectoring_error_code);

    // a failed entry leaves the injection armed for a retry
    if ((fields.reason & kExitReasonEntryFailure) != 0) return;
    const auto* rule = FindFieldRule(kVmcsFieldVmentryIntrInfo);
    if (rule == nullptr) return;
    const u64 info = vmcs.fields[FieldIndex(rule)];
    if ((info & kEntryEventValid) != 0) {
        vmcs.fields[FieldIndex(rule)] = (info & ~kEntryEventValid) &
            (rule->width == 2 ? 0xFFFFULL : rule->width == 4 ? 0xFFFFFFFFULL : ~0ULL);
        vmcs.dirty_groups |= 1ULL << (rule->clean_group & 63U);
    }
}

struct ReflectedExitAddresses {
    u64 linear;
    u64 physical;
};

bool NormalizeReflectedEptAddresses(const NestedVcpu& vcpu,
                                    const NestedExitRecord& record,
                                    ReflectedExitAddresses& addresses) {
    constexpr u32 basic_reason_and_entry_failure = 0x8000FFFFU;
    constexpr u64 gla_valid = 1ULL << 7U;
    const auto reason = static_cast<ExitReason>(
        record.reason & basic_reason_and_entry_failure);
    const bool ept_violation = reason == ExitReason::EptViolation;
    const bool has_gpa = ept_violation || reason == ExitReason::EptMisconfiguration;
    const bool has_gla = ept_violation && (record.qualification & gla_valid) != 0;
    addresses = {has_gla ? record.guest_linear : 0,
                 has_gpa ? record.guest_physical : 0};
    return nested_internal::IsCanonicalAddress(
               addresses.linear, vcpu.capabilities.linear_address_bits) &&
           nested_internal::IsPhysicalAddress(
               addresses.physical, vcpu.capabilities.max_physical_address_bits);
}

}  // namespace

bool BuildSyntheticNestedAdmission(u64 generation,
                                   NestedAdmissionDecision* decision) {
    if (decision == nullptr) return false;
    InitializeModelDecision(decision);
    if (generation == 0) return false;

    NestedLayerOffer offer = {};
    offer.size = sizeof(offer);
    offer.version = kNestedLayerContractVersion;
    offer.layer = 0;
    offer.flags = kNestedLayerEngineReady;
    offer.generation = generation;
    offer.exposed_features = kNestedRuntimeRequiredFeatures;
    offer.exposed_ept_vpid_caps = kNestedRuntimeRequiredEptVpidCaps;
    if (!IsNestedLayerOfferValid(&offer)) return false;

    NestedAdmissionRequest request = {};
    request.size = sizeof(request);
    request.version = kNestedLayerContractVersion;
    request.child_layer = 1;
    request.flags = 0;
    request.expected_generation = generation;
    request.required_features = kNestedRuntimeRequiredFeatures;
    request.required_ept_vpid_caps = kNestedRuntimeRequiredEptVpidCaps;
    if (EvaluateNestedAdmission(&offer, &request, decision) !=
            NestedAdmissionState::Admitted ||
        !IsNestedAdmissionDecisionValid(decision)) {
        InitializeModelDecision(decision);
        return false;
    }
    decision->flags |= kNestedAdmissionDecisionSynthetic;
    return IsNestedAdmissionDecisionValid(decision);
}

NestedResult DispatchNestedInstruction(NestedVcpu* vcpu, const VmxInstruction* instruction) {
    const auto result = nested_internal::DispatchNestedInstructionWithoutEntryCommit(vcpu, instruction);
    if (result.status == HvStatus::Success && result.action == NestedAction::EnterL2) {
        auto* vmcs = nested_internal::CurrentVmcs(vcpu);
        vmcs->state = Vmcs12State::Launched;
        vcpu->l2_running = 1;
    }
    return result;
}

NestedResult ReflectNestedExit(NestedVcpu* vcpu,
                               const NestedExitRecord* exit_record) {
    if (vcpu == nullptr || exit_record == nullptr ||
        exit_record->version != kNestedModelVersion ||
        exit_record->size < sizeof(NestedExitRecord) ||
        exit_record->size > sizeof(NestedExitRecord) + 64U ||
        exit_record->instruction_length > 15U ||
        vcpu->l2_running == 0) {
        return nested_internal::MakeResult(
            HvStatus::InvalidParameter, NestedAction::QuarantineSession, 0U,
            0U, 0, 0);
    }
    if (!IsNestedAdmissionActive(vcpu)) {
        return nested_internal::MakeResult(
            HvStatus::NestedUnavailable, NestedAction::VirtualUnsupported,
            0U, exit_record->instruction_length, 0, 0);
    }
    NestedVmcs12* vmcs = nested_internal::CurrentVmcs(vcpu);
    if (vmcs == nullptr) {
        return nested_internal::MakeResult(
            HvStatus::RecoveryRequired, NestedAction::QuarantineSession, 0U,
            exit_record->instruction_length, 0, 0);
    }
    if (vcpu->generation == ~static_cast<u32>(0)) {
        return nested_internal::GenerationExhausted(
            vcpu, exit_record->instruction_length);
    }
    ReflectedExitAddresses addresses = {};
    if (!NormalizeReflectedEptAddresses(*vcpu, *exit_record, addresses)) {
        return nested_internal::MakeResult(
            HvStatus::InvalidParameter, NestedAction::QuarantineSession, 0U,
            0U, 0, 0);
    }
    StoreModelExitFields(*vmcs, {
        exit_record->reason, exit_record->instruction_length, exit_record->qualification,
        addresses.linear, addresses.physical, 0, 0, 0, 0, 0,
    });
    vcpu->l2_running = 0;
    if (!nested_internal::AdvanceNestedGeneration(vcpu)) {
        return nested_internal::GenerationExhausted(
            vcpu, exit_record->instruction_length);
    }
    return nested_internal::MakeSuccess(NestedAction::ReflectVmexit,
                                        exit_record->instruction_length);
}
}  // namespace knhv
