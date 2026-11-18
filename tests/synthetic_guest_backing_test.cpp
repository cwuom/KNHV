#include "test_support.h"
#include "synthetic_guest_backing.h"

#include <array>
#include <cstring>
#include <memory>

namespace knhv_tests {
namespace {

constexpr auto kRead = static_cast<knhv::u32>(knhv::NestedMemoryAccess::Read);
constexpr auto kWrite = static_cast<knhv::u32>(knhv::NestedMemoryAccess::Write);

void CheckOwnedStorage(TestState& state) {
    auto first = std::make_unique<knhv::SyntheticGuestBacking>();
    auto second = std::make_unique<knhv::SyntheticGuestBacking>();
    Check(state, "uninitialized synthetic backing cannot expose callbacks",
          knhv::BindSyntheticGuestBacking(*first).read == nullptr);
    knhv::InitializeSyntheticGuestBacking(*first, 7U);
    knhv::InitializeSyntheticGuestBacking(*second, 9U);
    const auto memory = knhv::BindSyntheticGuestBacking(*first);
    const auto other = knhv::BindSyntheticGuestBacking(*second);
    const bool bound = memory.translate && memory.read && memory.write &&
                       other.read;
    Check(state, "initialized synthetic sessions each bind owned storage", bound);
    if (!bound) return;

    knhv::u64 gpa = ~0ULL;
    const bool translated = memory.translate(memory.context, 8U, &gpa, kRead);
    knhv::u64 region = 0;
    Check(state, "synthetic walker reads the legacy VMCS operand through guest pages",
          translated && gpa == 8U &&
              memory.read(memory.context, gpa, &region, sizeof(region)) &&
              region == 2ULL * knhv::kNestedPageSize);
    knhv::u32 revision = 0;
    Check(state, "synthetic VMX regions remain directly readable as data",
          memory.read(memory.context, knhv::kNestedPageSize, &revision,
                      sizeof(revision)) && revision == 7U &&
              other.read(other.context, knhv::kNestedPageSize, &revision,
                         sizeof(revision)) && revision == 9U);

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

    // the control device clears the session only after serializing access
    std::memset(first.get(), 0, sizeof(*first));
    Check(state, "cleared synthetic backing denies further memory access",
          !memory.read(memory.context, 0, &value, 1) &&
              !memory.write(memory.context, 0, source.data(), 1) &&
              !memory.translate(memory.context, 0, &gpa, kRead));

    knhv::InitializeSyntheticGuestBacking(*first, 11U);
    const auto recycled = knhv::BindSyntheticGuestBacking(*first);
    Check(state, "recycled synthetic storage starts with fresh data",
          recycled.read && recycled.read(recycled.context, last, &value, 1) &&
              value == 0 &&
              recycled.read(recycled.context, knhv::kNestedPageSize, &revision,
                            sizeof(revision)) && revision == 11U);
}

void CheckOperandFault(TestState& state) {
    auto backing = std::make_unique<knhv::SyntheticGuestBacking>();
    knhv::GuestLinearTranslation translation{};
    knhv::InitializeSyntheticGuestBacking(*backing, 1U);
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
    auto& leaf = backing->tables[knhv::kSyntheticPagingLevels - 1U][0];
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

void CheckLegacyDispatch(TestState& state) {
    auto backing = std::make_unique<knhv::SyntheticGuestBacking>();
    auto vcpu = std::make_unique<knhv::NestedVcpu>();
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    knhv::InitializeSyntheticGuestBacking(*backing, capabilities.vmx_revision);
    const auto memory = knhv::BindSyntheticGuestBacking(*backing);
    knhv::InitializeNestedVcpu(vcpu.get(), &capabilities, &memory);
    knhv::NestedAdmissionDecision admission = {};
    const bool admitted = knhv::BuildSyntheticNestedAdmission(1U, &admission) &&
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
    backing->tables[knhv::kSyntheticPagingLevels - 1U][1] |=
        2ULL * knhv::kNestedPageSize;
    Check(state, "synthetic VMPTRLD translates both halves of a split operand",
          memory.write(memory.context, split_operand, &region_low,
                       sizeof(region_low)) &&
              memory.write(memory.context, second_page, &region_high,
                           sizeof(region_high)) &&
              invoke(knhv::VmxOpcode::Vmptrld, split_operand).status ==
                  knhv::HvStatus::Success &&
              vcpu->current_vmcs_gpa == region_low);
    Check(state, "synthetic VMXOFF still completes after an operand failure",
          invoke(knhv::VmxOpcode::Vmxoff).status == knhv::HvStatus::Success &&
              vcpu->vmxon_active == 0);
}

}  // namespace

void RunSyntheticGuestBackingContract(TestState& state) {
    CheckOwnedStorage(state);
    CheckOperandFault(state);
    CheckLegacyDispatch(state);
}

}  // namespace knhv_tests
