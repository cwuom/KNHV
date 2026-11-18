#include "knhv_nested_exit.h"

#include "knhv_vpid.h"
#include "knhv_vmx_arch.h"

namespace knhv {
namespace {

bool IsLinearBitsValid(u32 bits) {
    return bits >= 48U && bits <= 63U;
}

bool IsPhysicalBitsValid(u32 bits) {
    return bits >= 12U && bits <= 52U;
}

bool IsCanonical(u64 value, u32 bits) {
    if (!IsLinearBitsValid(bits)) return false;
    const u64 low_mask = (1ULL << bits) - 1ULL;
    const u64 sign_bit = 1ULL << (bits - 1U);
    const u64 upper = value & ~low_mask;
    return (value & sign_bit) == 0 ? upper == 0 : upper == ~low_mask;
}

enum class InterruptionField { Exit, IdtVectoring };

enum class InterruptionType : u32 {
    ExternalInterrupt = 0,
    Nmi = 2,
    HardwareException = 3,
    SoftwareInterrupt = 4,
    PrivilegedSoftwareException = 5,
    SoftwareException = 6,
};

bool IsInterruptionTypeValid(InterruptionType type, u32 vector,
                             InterruptionField field) {
    switch (type) {
        case InterruptionType::ExternalInterrupt: return true;
        case InterruptionType::Nmi: return vector == 2U;
        case InterruptionType::HardwareException: return vector < 32U;
        case InterruptionType::SoftwareInterrupt:
            return field == InterruptionField::IdtVectoring;
        case InterruptionType::PrivilegedSoftwareException: return vector == 1U;
        case InterruptionType::SoftwareException:
            return vector == 3U || vector == 4U;
        default: return false;
    }
}

bool HasArchitecturalErrorCode(u32 vector) {
    // Intel SDM table 7-1 lists #DF, #TS through #PF, #AC and #CP
    return vector == 8U || (vector >= 10U && vector <= 14U) ||
           vector == 17U || vector == 21U;
}

bool IsInterruptionInfoValid(u32 info, u32 error_code, bool present,
                             InterruptionField field) {
    if (!present || info == 0) return info == 0 && error_code == 0;

    constexpr u32 valid = 1U << 31U;
    constexpr u32 error_code_valid = 1U << 11U;
    constexpr u32 nmi_unblocking = 1U << 12U;
    constexpr u32 vector_and_type = 0x7FFU;
    const u32 allowed = valid | error_code_valid | vector_and_type |
        (field == InterruptionField::Exit ? nmi_unblocking : 0U);
    if ((info & valid) == 0 || (info & ~allowed) != 0) return false;

    const auto type = static_cast<InterruptionType>((info >> 8U) & 7U);
    const u32 vector = info & 0xFFU;
    if (!IsInterruptionTypeValid(type, vector, field)) return false;
    if ((info & error_code_valid) == 0) return error_code == 0;
    // IDT vectoring can preserve a VM-entry error code under IA32_VMX_BASIC[56]
    return type == InterruptionType::HardwareException &&
           (field == InterruptionField::IdtVectoring ||
            HasArchitecturalErrorCode(vector));
}

bool IsTailZero(const NestedExitPacketV2& packet) {
    for (const u32 value : packet.reserved_tail) {
        if (value != 0) return false;
    }
    return true;
}

void InitializeDecisionForPacket(const NestedExitPacketV2* packet,
                                 ExitDecision* decision) {
    if (decision == nullptr) return;
    *decision = {};
    decision->size = sizeof(*decision);
    decision->version = kExitContractVersion;
    if (packet != nullptr) {
        decision->reason = packet->basic_reason;
        decision->instruction_length = packet->instruction_length;
        decision->generation = packet->l1_generation;
    }
}

void SetQuarantineDecision(ExitDecision* decision,
                           ExitDecisionStatus status) {
    if (decision == nullptr) return;
    decision->status = static_cast<u32>(status);
    decision->action = static_cast<u32>(ExitAction::QuarantineVcpu);
}

NestedExitPacketStatus MapDecisionStatus(const ExitDecision& decision) {
    const auto status = static_cast<ExitDecisionStatus>(decision.status);
    if (status == ExitDecisionStatus::Success) {
        return NestedExitPacketStatus::Success;
    }
    if (status == ExitDecisionStatus::GenerationMismatch) {
        return NestedExitPacketStatus::GenerationMismatch;
    }
    if (status == ExitDecisionStatus::UnsupportedReason) {
        return NestedExitPacketStatus::UnsupportedReason;
    }
    if (status == ExitDecisionStatus::QuarantineRequired) {
        return NestedExitPacketStatus::QuarantineRequired;
    }
    return NestedExitPacketStatus::InvalidParameter;
}

}  // namespace

bool IsNestedExitPacketV2Valid(const NestedExitPacketV2* packet,
                               u32 physical_address_bits,
                               u32 linear_address_bits) {
    if (packet == nullptr || packet->version != kNestedExitPacketVersion ||
        packet->size < sizeof(NestedExitPacketV2) ||
        packet->size > kNestedExitPacketMaxStructSize ||
        packet->l0_generation == 0 || packet->l1_generation == 0 ||
        packet->vcpu_id == 0 || packet->vmcs12_id == 0 ||
        packet->vmcs02_id == 0 || packet->vmcs12_id == packet->vmcs02_id ||
        packet->basic_reason > 0xFFFFU || packet->instruction_length > 15U ||
        (packet->flags & ~kNestedExitPacketKnownFlagMask) != 0 ||
        packet->reserved_alignment != 0 || packet->reserved != 0 ||
        !IsTailZero(*packet) || !IsPhysicalBitsValid(physical_address_bits) ||
        !IsLinearBitsValid(linear_address_bits) ||
        !IsCanonical(packet->guest_rip, linear_address_bits) ||
        !IsCanonical(packet->guest_rsp, linear_address_bits) ||
        !IsVmcsGuestRflagsEncodingValid(packet->guest_rflags) ||
        packet->eptp_id > 0xFFFU || packet->vpid_id > kVpidMaximum) {
        return false;
    }
    if ((packet->flags & kNestedExitPacketFlagHasGuestLinear) != 0) {
        if (!IsCanonical(packet->guest_linear, linear_address_bits)) {
            return false;
        }
    } else if (packet->guest_linear != 0) {
        return false;
    }
    if ((packet->flags & kNestedExitPacketFlagHasGuestPhysical) != 0) {
        if ((packet->guest_physical >> physical_address_bits) != 0) {
            return false;
        }
    } else if (packet->guest_physical != 0) {
        return false;
    }
    if (!IsInterruptionInfoValid(
            packet->interruption_info, packet->interruption_error_code,
            (packet->flags & kNestedExitPacketFlagHasInterruption) != 0,
            InterruptionField::Exit) ||
        !IsInterruptionInfoValid(
            packet->idt_vectoring_info, packet->idt_vectoring_error_code,
            (packet->flags & kNestedExitPacketFlagHasIdtVectoring) != 0,
            InterruptionField::IdtVectoring)) {
        return false;
    }
    if ((packet->flags & kNestedExitPacketFlagHasGuestEventState) != 0 &&
        ((packet->flags & kNestedExitPacketFlagHasGuestExecutionState) == 0 ||
         !IsSyntheticVmcsGuestEventEncodingValid(
             packet->guest_rflags, packet->interruptibility, packet->pending_debug))) {
        return false;
    }
    if ((packet->flags & (kNestedExitPacketFlagDebugPending |
                          kNestedExitPacketFlagHasGuestEventState)) == 0 &&
        packet->pending_debug != 0) {
        return false;
    }
    if ((packet->flags & kNestedExitPacketFlagHasEptpId) == 0 &&
        packet->eptp_id != 0) {
        return false;
    }
    if ((packet->flags & kNestedExitPacketFlagHasVpidId) == 0 &&
        packet->vpid_id != 0) {
        return false;
    }
    return true;
}

bool InitializeNestedExitPacketV2(
    const ExitRecord* record, u64 l0_generation, u64 vcpu_id, u64 vmcs12_id,
    u64 vmcs02_id, u32 packet_flags, NestedExitPacketV2* packet) {
    if (packet == nullptr) return false;
    *packet = {};
    packet->size = sizeof(*packet);
    packet->version = kNestedExitPacketVersion;
    if (record == nullptr || l0_generation == 0 || vcpu_id == 0 ||
        vmcs12_id == 0 || vmcs02_id == 0 || vmcs12_id == vmcs02_id ||
        (packet_flags & ~kNestedExitPacketKnownFlagMask) != 0 ||
        (packet_flags & (kNestedExitPacketFlagHasGuestExecutionState |
                         kNestedExitPacketFlagHasGuestEventState)) != 0 ||
        !IsExitRecordValid(record, 52U, 48U)) {
        return false;
    }
    packet->l0_generation = l0_generation;
    packet->l1_generation = record->generation;
    packet->vcpu_id = vcpu_id;
    packet->vmcs12_id = vmcs12_id;
    packet->vmcs02_id = vmcs02_id;
    packet->basic_reason = record->reason;
    packet->instruction_length = record->instruction_length;
    packet->qualification = record->qualification;
    packet->guest_linear = record->guest_linear;
    packet->guest_physical = record->guest_physical;
    packet->guest_rip = record->guest_rip;
    packet->guest_rsp = 0;
    packet->guest_rflags = 2ULL;
    packet->flags = packet_flags;
    if (record->guest_linear != 0) {
        packet->flags |= kNestedExitPacketFlagHasGuestLinear;
    }
    if (record->guest_physical != 0) {
        packet->flags |= kNestedExitPacketFlagHasGuestPhysical;
    }
    if ((record->flags & kExitRecordHostOwned) != 0) {
        packet->flags |= kNestedExitPacketFlagHostOwned;
    }
    if ((record->flags & kExitRecordEntryFailure) != 0) {
        packet->flags |= kNestedExitPacketFlagEntryFailure;
    }
    return IsNestedExitPacketV2Valid(packet, 52U, 48U);
}

NestedExitPacketStatus EvaluateNestedExitPacketV2(
    const NestedExitPacketV2* packet, const ExitPolicy* policy,
    u32 physical_address_bits, u32 linear_address_bits,
    u64 expected_l0_generation, u64 expected_l1_generation,
    u64 expected_vcpu_id, u64 expected_vmcs12_id, u64 expected_vmcs02_id,
    ExitDecision* decision) {
    InitializeDecisionForPacket(packet, decision);
    if (!IsNestedExitPacketV2Valid(packet, physical_address_bits,
                                   linear_address_bits) ||
        policy == nullptr || expected_l0_generation == 0 ||
        expected_l1_generation == 0 || expected_vcpu_id == 0 ||
        expected_vmcs12_id == 0 || expected_vmcs02_id == 0) {
        SetQuarantineDecision(decision, ExitDecisionStatus::InvalidParameter);
        return NestedExitPacketStatus::InvalidParameter;
    }
    if (packet->l0_generation != expected_l0_generation ||
        packet->l1_generation != expected_l1_generation ||
        packet->vcpu_id != expected_vcpu_id ||
        packet->vmcs12_id != expected_vmcs12_id ||
        packet->vmcs02_id != expected_vmcs02_id) {
        SetQuarantineDecision(decision, ExitDecisionStatus::GenerationMismatch);
        return NestedExitPacketStatus::GenerationMismatch;
    }
    ExitRecord record = {};
    record.size = sizeof(record);
    record.version = kExitContractVersion;
    record.reason = packet->basic_reason;
    record.instruction_length = packet->instruction_length;
    record.flags = 0;
    if ((packet->flags & kNestedExitPacketFlagHostOwned) != 0) {
        record.flags |= kExitRecordHostOwned;
    }
    if ((packet->flags & kNestedExitPacketFlagEntryFailure) != 0) {
        record.flags |= kExitRecordEntryFailure;
    }
    record.qualification = packet->qualification;
    record.guest_linear = packet->guest_linear;
    record.guest_physical = packet->guest_physical;
    record.guest_rip = packet->guest_rip;
    record.generation = packet->l1_generation;
    if (!EvaluateExit(&record, policy, physical_address_bits,
                      linear_address_bits, decision)) {
        return NestedExitPacketStatus::InvalidParameter;
    }
    return MapDecisionStatus(*decision);
}

}  // namespace knhv
