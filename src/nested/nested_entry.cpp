#include "knhv_nested_entry.h"
#include "nested_internal.h"

namespace knhv {
namespace {

NestedResult RefuseEntry(HvStatus status, u32 length = 0) {
    return nested_internal::MakeResult(status, NestedAction::QuarantineSession, 0, length, 0, 0);
}

bool MatchesAdmission(const NestedAdmissionDecision& left, const NestedAdmissionDecision& right) {
    return left.size == right.size && left.version == right.version && left.state == right.state &&
        left.reason == right.reason && left.child_layer == right.child_layer && left.flags == right.flags &&
        left.generation == right.generation && left.effective_features == right.effective_features &&
        left.effective_ept_vpid_caps == right.effective_ept_vpid_caps &&
        left.reserved[0] == right.reserved[0] && left.reserved[1] == right.reserved[1];
}

bool MatchesFrozenVmcs(const NestedVmcs12& live, const NestedVmcs12& frozen) {
    if (live.region_gpa != frozen.region_gpa || live.revision != frozen.revision ||
        live.state != frozen.state || live.allocated != frozen.allocated ||
        live.active != frozen.active || live.dirty_groups != frozen.dirty_groups) return false;
    for (u32 index = 0; index < kNestedVmcsFields; ++index) {
        if (live.fields[index] != frozen.fields[index]) return false;
    }
    return true;
}

bool MatchesOwner(const NestedEntryCoordinator& owner) {
    const auto* cpu = owner.vcpu;
    return cpu != nullptr && cpu->version == kNestedModelVersion && cpu->size >= sizeof(*cpu) &&
        cpu->generation == owner.generation && cpu->vmxon_active != 0 && cpu->vmxe_enabled != 0 &&
        cpu->vmxon_gpa == owner.vmxon_gpa && cpu->l2_running == 0 &&
        cpu->reserved == kNestedNativeEntryPending &&
        cpu->current_vmcs_gpa == owner.frozen.region_gpa && owner.slot < kNestedVmcsSlots &&
        IsNestedAdmissionActive(cpu) && MatchesAdmission(cpu->admission, owner.admission) &&
        MatchesFrozenVmcs(cpu->vmcs[owner.slot], owner.frozen);
}

bool HasConsistentCompletion(NestedEntryCompletion completion, u32 reason) {
    switch (completion) {
        case NestedEntryCompletion::Cancelled:
        case NestedEntryCompletion::Vmfail:
            return reason == 0;
        case NestedEntryCompletion::FailedEntry:
            return (reason & 0x80000000U) != 0 &&
                ((reason & 0xFFFFU) == 33 || (reason & 0xFFFFU) == 34 || (reason & 0xFFFFU) == 41);
        case NestedEntryCompletion::NormalExit:
            return (reason & 0x80000000U) == 0;
        default:
            return false;
    }
}

}  // namespace

bool BindNestedEntryCoordinator(NestedEntryCoordinator& owner, NestedVcpu& vcpu,
                                u64 epoch, u32 logical_index) {
    if (owner.pending || owner.quarantined || epoch == 0 ||
        logical_index == ~u32{0} || vcpu.version != kNestedModelVersion ||
        vcpu.size < sizeof(vcpu) || vcpu.l2_running != 0 || vcpu.reserved != 0) return false;
    if (owner.vcpu != nullptr && (owner.vcpu != &vcpu || owner.logical_index != logical_index ||
                                  epoch <= owner.epoch)) return false;
    owner.vcpu = &vcpu;
    owner.epoch = epoch;
    owner.logical_index = logical_index;
    return true;
}

NestedResult nested_internal::DispatchNestedPreparedWithOperands(NestedEntryCoordinator& owner,
                                                const VmxInstruction* instruction,
                                                NestedEntryTicket& ticket, NativeOperandContext* operands) {
    if (owner.vcpu == nullptr || owner.epoch == 0 || owner.quarantined) {
        return RefuseEntry(HvStatus::RecoveryRequired);
    }
    if (owner.pending || owner.vcpu->l2_running != 0) return RefuseEntry(HvStatus::Busy);
    const bool entry = instruction != nullptr &&
        (instruction->opcode == VmxOpcode::Vmlaunch || instruction->opcode == VmxOpcode::Vmresume);
    if (entry && owner.sequence == ~u64{0}) {
        owner.quarantined = true;
        return RefuseEntry(HvStatus::RecoveryRequired);
    }
    const auto result = nested_internal::DispatchNestedInstructionWithoutEntryCommit(owner.vcpu, instruction, operands);
    const bool invalidation = instruction != nullptr &&
        (instruction->opcode == VmxOpcode::Invept || instruction->opcode == VmxOpcode::Invvpid);
    if (operands != nullptr && ((entry && operands->validate_entry != nullptr) || invalidation) &&
        result.action == NestedAction::QuarantineSession) owner.quarantined = true;
    if (!entry || result.action != NestedAction::EnterL2) return result;
    auto* vmcs = nested_internal::CurrentVmcs(owner.vcpu);
    if (vmcs == nullptr) {
        owner.quarantined = true;
        return RefuseEntry(HvStatus::RecoveryRequired);
    }
    owner.slot = static_cast<u32>(vmcs - owner.vcpu->vmcs);
    owner.frozen = *vmcs;
    owner.vmxon_gpa = owner.vcpu->vmxon_gpa;
    owner.generation = owner.vcpu->generation;
    owner.admission = owner.vcpu->admission;
    owner.opcode = instruction->opcode;
    ++owner.sequence;
    owner.pending = true;
    owner.vcpu->reserved = kNestedNativeEntryPending;
    ticket.owner = &owner;
    ticket.epoch = owner.epoch;
    ticket.sequence = owner.sequence;
    ticket.logical_index = owner.logical_index;
    return result;
}

bool CompleteNestedEntry(NestedEntryCoordinator& owner, const NestedEntryTicket& ticket,
                         NestedEntryCompletion completion, u32 raw_exit_reason) {
    if (!owner.pending || owner.quarantined || ticket.owner != &owner || ticket.epoch != owner.epoch ||
        ticket.sequence != owner.sequence || ticket.logical_index != owner.logical_index) return false;
    if (!MatchesOwner(owner) || !HasConsistentCompletion(completion, raw_exit_reason)) {
        owner.quarantined = true;
        return false;
    }
    if (completion == NestedEntryCompletion::NormalExit) {
        owner.vcpu->vmcs[owner.slot].state = Vmcs12State::Launched;
        owner.vcpu->l2_running = 1;
    }
    owner.pending = false;
    owner.vcpu->reserved = 0;
    return true;
}

bool ValidatePreparedNestedEntry(const NestedEntryCoordinator& owner, const NestedEntryTicket& ticket) {
    return owner.pending && !owner.quarantined && ticket.owner == &owner && ticket.epoch == owner.epoch &&
        ticket.sequence == owner.sequence && ticket.logical_index == owner.logical_index && MatchesOwner(owner);
}

bool IsNestedEntryQuiescent(const NestedEntryCoordinator& owner) {
    return !owner.pending && !owner.quarantined &&
        (owner.vcpu == nullptr || (owner.vcpu->l2_running == 0 && owner.vcpu->reserved == 0));
}

bool ValidateQuarantinedNestedEntry(const NestedEntryCoordinator& owner, const NestedEntryTicket& ticket) {
    return owner.pending && owner.quarantined && ticket.owner == &owner && ticket.epoch == owner.epoch &&
        ticket.sequence == owner.sequence && ticket.logical_index == owner.logical_index && MatchesOwner(owner);
}

NestedResult DispatchNestedInstructionPrepared(NestedEntryCoordinator& owner,
    const VmxInstruction* instruction, NestedEntryTicket& ticket) {
    return nested_internal::DispatchNestedPreparedWithOperands(owner, instruction, ticket, nullptr);
}

}  // namespace knhv
