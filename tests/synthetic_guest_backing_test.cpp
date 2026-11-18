#include "test_support.h"
#include "guest_operand_probe.h"
#include "synthetic_guest_backing.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>

namespace knhv_tests {
namespace {

constexpr auto kRead = static_cast<knhv::u32>(knhv::NestedMemoryAccess::Read);
constexpr auto kWrite = static_cast<knhv::u32>(knhv::NestedMemoryAccess::Write);
constexpr knhv::HvSessionKey kSession{1, 7, 0};
constexpr knhv::HvSessionKey kOtherSession{2, 9, 0};

void CheckOwnedStorage(TestState& state) {
    auto first = std::make_unique<knhv::SyntheticGuestBacking>();
    auto second = std::make_unique<knhv::SyntheticGuestBacking>();
    auto first_pages = std::make_unique<knhv::SyntheticGuestPages>();
    auto second_pages = std::make_unique<knhv::SyntheticGuestPages>();
    Check(state, "uninitialized synthetic backing cannot expose callbacks",
          knhv::BindSyntheticGuestBacking(*first).read == nullptr);
    Check(state, "guest backing rejects an incomplete session identity",
          !knhv::InitializeSyntheticGuestBacking(*first, *first_pages, {1, 0, 0}, 0, 7U) &&
              !knhv::InitializeSyntheticGuestBacking(*first, *first_pages, {0, 7, 0}, 0, 7U) &&
              !knhv::InitializeSyntheticGuestBacking(*first, *first_pages, {1, 7, 1}, 0, 7U) &&
              first->pages == nullptr);
    Check(state, "guest backing rejects an unallocated slot index",
          !knhv::InitializeSyntheticGuestBacking(*first, *first_pages, kSession,
                                                 knhv::kSyntheticGuestSlots, 7U));
    const bool initialized =
        knhv::InitializeSyntheticGuestBacking(*first, *first_pages, kSession, 0, 7U) &&
        knhv::InitializeSyntheticGuestBacking(*second, *second_pages, kOtherSession, 1, 9U);
    const auto memory = knhv::BindSyntheticGuestBacking(*first);
    const auto other = knhv::BindSyntheticGuestBacking(*second);
    const bool bound = initialized && memory.translate && memory.read && memory.write &&
                       other.read;
    Check(state, "initialized synthetic sessions each bind owned storage", bound);
    if (!bound) return;
    Check(state, "a live guest backing binding cannot be replaced",
          !knhv::InitializeSyntheticGuestBacking(*first, *second_pages, kOtherSession, 1, 15U) &&
              first->pages == first_pages.get() && second->pages == second_pages.get());

    knhv::u64 gpa = ~0ULL;
    const bool translated = memory.translate(memory.context, 8U, &gpa, kRead);
    knhv::u64 region = 0;
    Check(state, "synthetic walker reads the legacy VMCS operand through guest pages",
          translated && gpa == 8U &&
              memory.read(memory.context, gpa, &region, sizeof(region)) &&
              region == 2ULL * knhv::kNestedPageSize);
    knhv::u32 revision = 0;
    Check(state, "distinct operand CR3 roots resolve the same linear address within each slot",
          first->operand_space.cr3 != second->operand_space.cr3 &&
              memory.translate(memory.context, knhv::kNestedPageSize, &gpa, kRead) &&
              memory.read(memory.context, gpa, &revision,
                      sizeof(revision)) && revision == 7U &&
              other.translate(other.context, knhv::kNestedPageSize, &gpa, kRead) &&
              other.read(other.context, gpa, &revision,
                         sizeof(revision)) && revision == 9U);
    const auto saved_link = first_pages->tables[0][0];
    first_pages->tables[0][0] = second->operand_space.cr3 | 3U;
    knhv::GuestLinearTranslation invalid{};
    Check(state, "a paging link into another slot fails without crossing its backing",
          knhv::WalkSyntheticGuestOperand(*first, 0, knhv::GuestAccess::Read,
                                           &invalid).outcome ==
                  knhv::GuestMemoryOutcome::L0Failure && invalid.page_size == 0 &&
              other.translate(other.context, 0, &gpa, kRead) && gpa == 0);
    first_pages->tables[0][0] = saved_link;

    const knhv::u64 last = knhv::kSyntheticGuestDataBytes - 1ULL;
    const std::array<knhv::u8, 2> source{{0xC5U, 0x32U}};
    Check(state, "synthetic data allows the final byte and rejects overrun",
          memory.translate(memory.context, last, &gpa, kWrite) && gpa == last &&
              !memory.write(memory.context, last, source.data(), 2) &&
              memory.write(memory.context, last, source.data(), 1));
    knhv::u8 value = 0;
    Check(state, "synthetic data mutations stay within their session",
          memory.read(memory.context, last, &value, 1) && value == source[0] &&
              other.read(other.context, last, &value, 1) && value == 0);
    Check(state, "synthetic data cannot read or change paging metadata",
          !memory.read(memory.context, knhv::kSyntheticGuestDataBytes, &value, 1) &&
              !memory.write(memory.context, knhv::kSyntheticGuestDataBytes,
                            source.data(), 1));
    Check(state, "synthetic data rejects invalid accesses without translation",
          !memory.read(memory.context, ~0ULL, &value, 1) &&
              !memory.read(memory.context, 0, &value, 0) &&
              !memory.translate(memory.context, 0, &gpa, 0));

    knhv::ResetSyntheticGuestBacking(*first);
    Check(state, "cleared synthetic backing denies further memory access",
          !memory.read(memory.context, 0, &value, 1) &&
              !memory.write(memory.context, 0, source.data(), 1) &&
              !memory.translate(memory.context, 0, &gpa, kRead));
    const auto* cleared = reinterpret_cast<const knhv::u8*>(first_pages.get());
    Check(state, "retiring a session scrubs both its data and its paging pages",
          std::all_of(cleared, cleared + sizeof(*first_pages),
                      [](knhv::u8 value) { return value == 0; }) &&
              other.read(other.context, knhv::kNestedPageSize, &revision,
                         sizeof(revision)) && revision == 9U);
    knhv::ResetSyntheticGuestBacking(*first);
    const bool rebound =
        knhv::InitializeSyntheticGuestBacking(*first, *first_pages, kOtherSession, 0, 11U);
    const auto recycled = knhv::BindSyntheticGuestBacking(*first);
    Check(state, "recycled synthetic storage starts with fresh data",
          rebound && recycled.read && recycled.read(recycled.context, last, &value, 1) &&
              value == 0 &&
              recycled.read(recycled.context, knhv::kNestedPageSize, &revision,
                            sizeof(revision)) && revision == 11U);
}

void CheckOperandFault(TestState& state) {
    auto backing = std::make_unique<knhv::SyntheticGuestBacking>();
    auto pages = std::make_unique<knhv::SyntheticGuestPages>();
    knhv::GuestLinearTranslation translation{};
    const bool initialized =
        knhv::InitializeSyntheticGuestBacking(*backing, *pages, kSession, 0, 1U);
    Check(state, "the operand checks bind a complete guest page slot", initialized);
    if (!initialized) return;
    const auto bound_root = backing->operand_space.cr3;
    backing->operand_space.cr3 = bound_root + knhv::kNestedPageSize;
    translation = {1, knhv::kNestedPageSize};
    const auto wrong_root = knhv::WalkSyntheticGuestOperand(
        *backing, 0, knhv::GuestAccess::Read, &translation);
    Check(state, "a different private root cannot replace the bound operand CR3",
          wrong_root.outcome == knhv::GuestMemoryOutcome::L0Failure &&
              translation.page_size == 0 && translation.guest_physical == 0 &&
              knhv::BindSyntheticGuestBacking(*backing).context == nullptr);
    backing->operand_space.cr3 = bound_root;
    auto result = knhv::WalkSyntheticGuestOperand(
        *backing, knhv::kSyntheticGuestDataBytes, knhv::GuestAccess::Read,
        &translation);
    Check(state, "synthetic unmapped operand preserves the guest fault contract",
          result.outcome == knhv::GuestMemoryOutcome::ArchitecturalFault &&
              result.fault.vector == 14 && result.fault.error_code == 0 &&
              result.fault.linear == knhv::kSyntheticGuestDataBytes &&
              result.fault.updates_cr2 && translation.page_size == 0);

    result = knhv::WalkSyntheticGuestOperand(
        *backing, 0, knhv::GuestAccess::Execute, &translation);
    Check(state, "synthetic data pages are non-executable",
          result.outcome == knhv::GuestMemoryOutcome::ArchitecturalFault &&
              result.fault.error_code == 17U && translation.page_size == 0);

    // exercise the paging checks with read-only data and private table targets
    auto& leaf = pages->tables[knhv::kSyntheticPagingLevels - 1U][0];
    leaf &= ~2ULL;
    result = knhv::WalkSyntheticGuestOperand(
        *backing, 0, knhv::GuestAccess::Write, &translation);
    Check(state, "synthetic walker enforces guest writable permission",
          result.outcome == knhv::GuestMemoryOutcome::ArchitecturalFault &&
              result.fault.error_code == 3U && translation.page_size == 0);
    leaf |= knhv::kSyntheticGuestDataBytes;
    result = knhv::WalkSyntheticGuestOperand(
        *backing, 0, knhv::GuestAccess::Read, &translation);
    Check(state, "synthetic operand cannot resolve to a private table page",
          result.outcome == knhv::GuestMemoryOutcome::L0Failure &&
              !result.fault.updates_cr2 && translation.page_size == 0);
}

void CheckSplitWrites(TestState& state, knhv::SyntheticGuestBacking& backing,
                      knhv::NestedVcpu& vcpu) {
    const auto& memory = vcpu.memory;
    const knhv::u64 destination = knhv::kNestedPageSize - sizeof(knhv::u32);
    const knhv::u64 second_page = 3ULL * knhv::kNestedPageSize;
    const knhv::u32 low_marker = 0xA5A5A5A5U;
    const knhv::u32 high_marker = 0x5A5A5A5AU;
    const auto current_vmcs = vcpu.current_vmcs_gpa;
    const auto instruction_error = vcpu.instruction_error;
    auto& leaf = backing.pages->tables[knhv::kSyntheticPagingLevels - 1U][1];
    const auto writable_leaf = leaf;
    knhv::VmxInstruction instruction = {};
    instruction.version = knhv::kNestedModelVersion;
    instruction.size = sizeof(instruction);
    instruction.instruction_length = 3U;
    instruction.destination = destination;

    const auto has_result = [&](knhv::u32 expected_low, knhv::u32 expected_high) {
        knhv::u32 low = 0;
        knhv::u32 high = 0;
        return memory.read(memory.context, destination, &low, sizeof(low)) &&
               memory.read(memory.context, second_page, &high, sizeof(high)) &&
               low == expected_low && high == expected_high;
    };
    const auto check_rejected = [&](std::string_view name, knhv::u64 denied_leaf) {
        const bool seeded =
            memory.write(memory.context, destination, &low_marker,
                         sizeof(low_marker)) &&
            memory.write(memory.context, second_page, &high_marker,
                         sizeof(high_marker));
        leaf = denied_leaf;
        const auto failed = knhv::DispatchNestedInstruction(&vcpu, &instruction);
        leaf = writable_leaf;
        Check(state, name,
              seeded && failed.status == knhv::HvStatus::VmfailInvalid &&
                  (failed.rflags & 0x41ULL) == 1U &&
                  vcpu.current_vmcs_gpa == current_vmcs &&
                  vcpu.instruction_error == instruction_error &&
                  has_result(low_marker, high_marker));
    };
    instruction.opcode = knhv::VmxOpcode::Vmptrst;
    check_rejected("synthetic VMPTRST leaves both halves intact on readonly page",
                   writable_leaf & ~2ULL);
    Check(state, "synthetic VMPTRST stores across noncontiguous GPA pages",
          knhv::DispatchNestedInstruction(&vcpu, &instruction).status ==
              knhv::HvStatus::Success &&
              has_result(static_cast<knhv::u32>(current_vmcs), 0U));

    instruction.opcode = knhv::VmxOpcode::Vmread;
    instruction.encoding = knhv::kVmcsFieldGuestRip;
    const knhv::u64 guest_rip = 0x00001234ABCD7890ULL;
    Check(state, "synthetic VMREAD can query the current VMCS RIP",
          knhv::WriteNestedVmcsField(&vcpu, instruction.encoding, guest_rip));
    check_rejected("synthetic VMREAD leaves both halves intact on missing page",
                   writable_leaf & ~1ULL);
    check_rejected("synthetic VMREAD leaves both halves intact on private backing",
                   (writable_leaf & ~second_page) |
                       knhv::kSyntheticGuestDataBytes);
    Check(state, "synthetic VMREAD stores both halves of a split result",
          knhv::DispatchNestedInstruction(&vcpu, &instruction).status ==
              knhv::HvStatus::Success &&
              has_result(static_cast<knhv::u32>(guest_rip),
                         static_cast<knhv::u32>(guest_rip >> 32U)));
}

void CheckFailureObservation(TestState& state, knhv::SyntheticGuestBacking& backing,
                             knhv::NestedVcpu& vcpu) {
    using knhv::GuestMemoryOutcome;
    using knhv::SyntheticFailureStage;
    const auto& failure = backing.last_instruction_failure;
    const auto& memory = vcpu.memory;
    const auto current_vmcs = vcpu.current_vmcs_gpa;
    knhv::VmxInstruction instruction = {};
    instruction.version = knhv::kNestedModelVersion;
    instruction.size = sizeof(instruction);
    instruction.instruction_length = 3U;
    instruction.opcode = knhv::VmxOpcode::Vmptrst;
    instruction.destination = knhv::kNestedPageSize - sizeof(knhv::u32);

    auto& leaf = backing.pages->tables[knhv::kSyntheticPagingLevels - 1U][1];
    const auto saved_leaf = leaf;
    leaf = 0;
    auto result = knhv::DispatchSyntheticInstruction(backing, vcpu, kSession, instruction, 41U);
    Check(state, "synthetic dispatch preserves the second-page write fault",
          result.status == knhv::HvStatus::VmfailInvalid &&
              failure.request_id == 41U && failure.address == knhv::kNestedPageSize &&
              failure.stage == SyntheticFailureStage::Translation &&
              failure.access == knhv::NestedMemoryAccess::Write &&
              failure.memory.outcome == GuestMemoryOutcome::ArchitecturalFault &&
              failure.memory.fault.linear == failure.address &&
              failure.memory.fault.vector == 14U &&
              failure.memory.fault.error_code == 2U &&
              failure.memory.fault.has_error_code &&
              failure.memory.fault.updates_cr2);

    leaf = knhv::kSyntheticGuestDataBytes | 3U;
    result = knhv::DispatchSyntheticInstruction(backing, vcpu, kSession, instruction, 42U);
    Check(state, "synthetic dispatch distinguishes a private translation target",
          result.status == knhv::HvStatus::VmfailInvalid &&
              failure.request_id == 42U && failure.address == knhv::kNestedPageSize &&
              failure.stage == SyntheticFailureStage::Translation &&
              failure.memory.outcome == GuestMemoryOutcome::L0Failure &&
              !failure.memory.fault.updates_cr2 && !failure.memory.fault.has_error_code);
    leaf = saved_leaf;

    constexpr knhv::u64 unavailable_region = knhv::kSyntheticGuestDataBytes;
    constexpr knhv::u64 operand_address = 16U;
    const bool seeded = memory.write(memory.context, operand_address,
                                     &unavailable_region, sizeof(unavailable_region));
    instruction.opcode = knhv::VmxOpcode::Vmptrld;
    instruction.linear_operand = operand_address;
    instruction.destination = 0;
    result = knhv::DispatchSyntheticInstruction(backing, vcpu, kSession, instruction, 43U);
    Check(state, "synthetic dispatch distinguishes unavailable physical region",
          seeded && result.status == knhv::HvStatus::VmfailValid &&
              vcpu.current_vmcs_gpa == current_vmcs &&
              failure.request_id == 43U && failure.address == unavailable_region &&
              failure.stage == SyntheticFailureStage::PhysicalAccess &&
              failure.access == knhv::NestedMemoryAccess::Read &&
              failure.memory.outcome == GuestMemoryOutcome::L0Failure &&
              !failure.memory.fault.updates_cr2 && !failure.memory.fault.has_error_code);

    instruction.opcode = knhv::VmxOpcode::Vmread;
    instruction.flags = knhv::kInstructionOperandIsRegister;
    instruction.linear_operand = 0;
    instruction.encoding = knhv::kVmcsFieldGuestRip;
    result = knhv::DispatchSyntheticInstruction(backing, vcpu, kSession, instruction, 44U);
    Check(state, "synthetic dispatch clears a previous observation on the next request",
          result.status == knhv::HvStatus::Success &&
              failure.request_id == 44U && failure.stage == SyntheticFailureStage::None &&
              failure.memory.outcome == GuestMemoryOutcome::Success);

    const auto binding = vcpu.memory;
    vcpu.memory.context = nullptr;
    result = knhv::DispatchSyntheticInstruction(backing, vcpu, kSession, instruction, 45U);
    Check(state, "synthetic dispatch requires the vCPU to use the session backing",
          result.status == knhv::HvStatus::NestedUnavailable &&
              result.action == knhv::NestedAction::VirtualUnsupported &&
              failure.request_id == 44U && vcpu.current_vmcs_gpa == current_vmcs);
    vcpu.memory = binding;
}

void CheckDispatchIdentity(TestState& state, knhv::SyntheticGuestBacking& backing,
                           knhv::NestedVcpu& vcpu) {
    knhv::VmxInstruction instruction = {};
    instruction.version = knhv::kNestedModelVersion;
    instruction.size = sizeof(instruction);
    instruction.instruction_length = 3;
    instruction.opcode = knhv::VmxOpcode::Vmxoff;
    const auto previous_request = backing.last_instruction_failure.request_id;
    const auto generation = vcpu.generation;
    const auto rejects_without_mutation = [&](const knhv::HvSessionKey& key) {
        const auto result = knhv::DispatchSyntheticInstruction(
            backing, vcpu, key, instruction, 46U);
        return result.status == knhv::HvStatus::NestedUnavailable &&
               result.action == knhv::NestedAction::VirtualUnsupported &&
               vcpu.vmxon_active != 0 && vcpu.generation == generation &&
               backing.last_instruction_failure.request_id == previous_request;
    };
    Check(state, "a different session cannot dispatch against the owned backing",
          rejects_without_mutation(kOtherSession));
    Check(state, "a stale session generation cannot dispatch against the current binding",
          rejects_without_mutation({kSession.client_id, kSession.generation - 1U, 0}));
    const auto bound_root = backing.operand_space.cr3;
    backing.operand_space.cr3 += knhv::kNestedPageSize;
    Check(state, "an operand-free instruction still requires the frozen operand CR3",
          rejects_without_mutation(kSession));
    backing.operand_space.cr3 = bound_root;
    const auto saved_write = vcpu.memory.write;
    vcpu.memory.write = nullptr;
    Check(state, "dispatch requires all callbacks from the validated binding",
          rejects_without_mutation(kSession));
    vcpu.memory.write = saved_write;
    const auto admission = vcpu.admission;
    knhv::NestedAdmissionDecision foreign = {};
    const bool switched =
        knhv::BuildSyntheticNestedAdmission(kOtherSession.client_id, &foreign) &&
        knhv::BindNestedAdmission(&vcpu, &foreign);
    Check(state, "an active vCPU must belong to the backing owner",
          switched && rejects_without_mutation(kSession));
    vcpu.admission = admission;
}

void CheckDispatchAfterAdmissionReset(TestState& state,
                                      knhv::SyntheticGuestBacking& backing,
                                      knhv::NestedVcpu& vcpu) {
    knhv::ResetNestedAdmission(&vcpu);
    knhv::VmxInstruction instruction = {};
    instruction.version = knhv::kNestedModelVersion;
    instruction.size = sizeof(instruction);
    instruction.instruction_length = 3;
    instruction.opcode = knhv::VmxOpcode::Vmxon;
    const auto blocked = knhv::DispatchSyntheticInstruction(
        backing, vcpu, kSession, instruction, 70U);
    Check(state, "an inactive session keeps the validated instruction length",
          blocked.status == knhv::HvStatus::NestedUnavailable &&
              blocked.action == knhv::NestedAction::VirtualUnsupported &&
              blocked.instruction_length == instruction.instruction_length &&
              vcpu.vmxon_active == 0);
    instruction.size = 0;
    const auto malformed = knhv::DispatchSyntheticInstruction(
        backing, vcpu, kSession, instruction, 71U);
    Check(state, "an inactive session still reports a malformed instruction",
          malformed.status == knhv::HvStatus::InvalidParameter &&
              vcpu.vmxon_active == 0);
}

void CheckTargetProbe(TestState& state, knhv::SyntheticGuestBacking& backing,
                      knhv::NestedVcpu& vcpu) {
    const auto current_vmcs = vcpu.current_vmcs_gpa;
    constexpr auto guest_bytes = knhv::kSyntheticGuestDataBytes;
    knhv::u64 request_id = 100U;
    const auto send = [&](const knhv::VmxInstruction& instruction,
                          knhv::NestedResult& result) {
        result = knhv::DispatchSyntheticInstruction(backing, vcpu, kSession, instruction,
                                                   request_id++);
        return true;
    };
    const auto passed =
        knhv::probe::CheckGuestOperands(send, guest_bytes, current_vmcs);
    Check(state, "target operand probe accepts the isolated model",
          passed.page_end_roundtrip && passed.split_rejected &&
              passed.page_end_preserved);

    bool changed = false;
    const auto send_with_partial_write = [&](const knhv::VmxInstruction& instruction,
                                             knhv::NestedResult& result) {
        if (!send(instruction, result)) return false;
        if (instruction.opcode == knhv::VmxOpcode::Vmptrst &&
            result.status == knhv::HvStatus::VmfailInvalid) {
            const auto low = static_cast<knhv::u32>(current_vmcs);
            changed = vcpu.memory.write(vcpu.memory.context,
                                        guest_bytes - sizeof(low), &low,
                                        sizeof(low));
        }
        return true;
    };
    const auto failed = knhv::probe::CheckGuestOperands(
        send_with_partial_write, guest_bytes, current_vmcs);
    Check(state, "target operand probe detects a rejected write with a side effect",
          changed && failed.page_end_roundtrip && failed.split_rejected &&
              !failed.page_end_preserved);
}

void CheckLegacyDispatch(TestState& state) {
    auto backing = std::make_unique<knhv::SyntheticGuestBacking>();
    auto pages = std::make_unique<knhv::SyntheticGuestPages>();
    auto vcpu = std::make_unique<knhv::NestedVcpu>();
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    const bool initialized = knhv::InitializeSyntheticGuestBacking(
        *backing, *pages, kSession, 0, capabilities.vmx_revision);
    const auto memory = knhv::BindSyntheticGuestBacking(*backing);
    knhv::InitializeNestedVcpu(vcpu.get(), &capabilities, &memory);
    knhv::NestedAdmissionDecision admission = {};
    const bool admitted = initialized &&
                          knhv::BuildSyntheticNestedAdmission(kSession.client_id, &admission) &&
                          knhv::BindNestedAdmission(vcpu.get(), &admission);
    Check(state, "synthetic backing remains usable under laboratory admission", admitted);
    if (!admitted) return;
    vcpu->vmxe_enabled = 1U;

    const auto invoke = [&](knhv::VmxOpcode opcode, knhv::u64 operand = 0U) {
        knhv::VmxInstruction instruction = {};
        instruction.version = knhv::kNestedModelVersion;
        instruction.size = sizeof(instruction);
        instruction.opcode = opcode;
        instruction.instruction_length = 3U;
        instruction.linear_operand = operand;
        return knhv::DispatchNestedInstruction(vcpu.get(), &instruction);
    };
    Check(state, "synthetic VMXON reads the initialized region",
          invoke(knhv::VmxOpcode::Vmxon).status == knhv::HvStatus::Success);
    Check(state, "synthetic VMCLEAR and VMPTRLD preserve the probe operand layout",
          invoke(knhv::VmxOpcode::Vmclear, 8U).status == knhv::HvStatus::Success &&
              invoke(knhv::VmxOpcode::Vmptrld, 8U).status == knhv::HvStatus::Success &&
              vcpu->current_vmcs_gpa == 2ULL * knhv::kNestedPageSize);
    const auto failed = invoke(knhv::VmxOpcode::Vmptrld,
                               knhv::kSyntheticGuestDataBytes);
    Check(state, "rejected synthetic operand leaves the current VMCS intact",
          failed.status == knhv::HvStatus::VmfailValid &&
              failed.instruction_error == 9U &&
              vcpu->current_vmcs_gpa == 2ULL * knhv::kNestedPageSize);

    // separate the two GPA pages so contiguous reads cannot pass
    const knhv::u64 split_operand = knhv::kNestedPageSize - sizeof(knhv::u32);
    const knhv::u32 region_low = 2U * knhv::kNestedPageSize;
    const knhv::u32 region_high = 0;
    const knhv::u64 second_page = 3ULL * knhv::kNestedPageSize;
    pages->tables[knhv::kSyntheticPagingLevels - 1U][1] |=
        2ULL * knhv::kNestedPageSize;
    Check(state, "synthetic VMPTRLD translates both halves of a split operand",
          memory.write(memory.context, split_operand, &region_low,
                       sizeof(region_low)) &&
              memory.write(memory.context, second_page, &region_high,
                           sizeof(region_high)) &&
              invoke(knhv::VmxOpcode::Vmptrld, split_operand).status ==
                  knhv::HvStatus::Success &&
              vcpu->current_vmcs_gpa == region_low);
    CheckSplitWrites(state, *backing, *vcpu);
    CheckFailureObservation(state, *backing, *vcpu);
    CheckDispatchIdentity(state, *backing, *vcpu);
    CheckTargetProbe(state, *backing, *vcpu);
    Check(state, "synthetic VMXOFF still completes after an operand failure",
          invoke(knhv::VmxOpcode::Vmxoff).status == knhv::HvStatus::Success &&
              vcpu->vmxon_active == 0);
    CheckDispatchAfterAdmissionReset(state, *backing, *vcpu);
}

}  // namespace

void RunSyntheticGuestBackingContract(TestState& state) {
    CheckOwnedStorage(state);
    CheckOperandFault(state);
    CheckLegacyDispatch(state);
}

}  // namespace knhv_tests
