#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_nested_entry.h"
#include "../src/nested/nested_internal.h"

namespace knhv_tests {
namespace {

using namespace knhv;

struct OperandFixture {
    NestedFixture model;
    NestedEntryCoordinator owner;
    NestedEntryTicket ticket;
    nested_internal::NativeOperandContext operands;
    u32 reads = 0;
    u32 writes = 0;
    u32 regions = 0;
    bool fail_read = true;
    u64 read_value = 0x5678;

    OperandFixture() {
        model.Start();
        model.WriteField(kVmcsFieldGuestRip, 0xABC);
        model.ReadField(0xFFFFFFFFU);
        BindNestedEntryCoordinator(owner, model.cpu, 1, 0);
        operands = {this, Read, Write, Region, false};
    }
    static bool Read(void* context, u64, void* output, u32 length) {
        auto& fixture = *static_cast<OperandFixture*>(context);
        ++fixture.reads;
        if (fixture.fail_read) return false;
        if (length != sizeof(u64) && length != 2 * sizeof(u64)) return false;
        const u64 words[] = {fixture.read_value, 0};
        std::memcpy(output, words, length);
        return true;
    }
    static bool Write(void* context, u64, u64) {
        ++static_cast<OperandFixture*>(context)->writes;
        return false;
    }
    static bool Region(void* context, u64, u32*) {
        ++static_cast<OperandFixture*>(context)->regions;
        return false;
    }
    NestedResult Run(VmxInstruction instruction) {
        operands.failed = false;
        return nested_internal::DispatchNestedPreparedWithOperands(owner, &instruction, ticket, &operands);
    }
    bool ErrorPreserved() const {
        u64 error = 0;
        return model.cpu.instruction_error == 12 &&
            ReadNestedVmcsField(&model.cpu, kVmcsFieldInstructionError, &error) && error == 12;
    }
};

void CheckFieldPriority(TestState& state) {
    OperandFixture read;
    auto instruction = NestedFixture::Instruction(VmxOpcode::Vmread);
    instruction.encoding = 0xFFFFFFFFU;
    instruction.destination = 0x0000800000000000ULL;
    const auto unsupported = read.Run(instruction);
    Check(state, "native VMREAD rejects unsupported fields before evaluating the destination",
          unsupported.status == HvStatus::VmfailValid && read.writes == 0 && !read.operands.failed);
    instruction.encoding = kVmcsFieldGuestRip;
    const auto destination_fault = read.Run(instruction);
    Check(state, "native VMREAD memory faults do not commit VM-instruction errors or status flags",
          destination_fault.status == HvStatus::Busy && destination_fault.rflags == 0 &&
              read.writes == 1 && read.operands.failed && read.ErrorPreserved());
    OperandFixture write;
    instruction = NestedFixture::Instruction(VmxOpcode::Vmwrite);
    instruction.flags = kInstructionSourceIsMemory;
    instruction.encoding = 0xFFFFFFFFU;
    instruction.linear_operand = 0x0000800000000000ULL;
    const auto source_fault = write.Run(instruction);
    Check(state, "native VMWRITE evaluates its source before checking the field encoding",
          source_fault.status == HvStatus::Busy && write.reads == 1 && write.operands.failed && write.ErrorPreserved());
    OperandFixture readonly;
    instruction.encoding = kVmcsFieldExitReason;
    const auto readonly_fault = readonly.Run(instruction);
    Check(state, "native VMWRITE source faults precede readonly component failures",
          readonly_fault.status == HvStatus::Busy && readonly.reads == 1 && readonly.operands.failed && readonly.ErrorPreserved());
    OperandFixture no_current;
    no_current.model.Point(VmxOpcode::Vmclear, NestedFixture::kVmcsAOperand);
    const auto no_vmcs = no_current.Run(instruction);
    Check(state, "native VMWRITE without a current VMCS never evaluates the source",
          no_vmcs.status == HvStatus::VmfailInvalid && no_current.reads == 0 && !no_current.operands.failed);
}

void CheckInvalidationPriority(TestState& state) {
    for (const auto opcode : {VmxOpcode::Invept, VmxOpcode::Invvpid}) {
        OperandFixture fixture;
        auto instruction = NestedFixture::Instruction(opcode);
        instruction.descriptor_type = 99;
        instruction.linear_operand = 0x0000800000000000ULL;
        const auto unsupported = fixture.Run(instruction);
        Check(state, "native invalidation rejects an unsupported type before reading its descriptor",
              unsupported.status == HvStatus::VmfailValid && fixture.reads == 0 && !fixture.operands.failed);
        instruction.descriptor_type = 1;
        const auto fault = fixture.Run(instruction);
        Check(state, "supported native invalidation types evaluate the descriptor lazily",
              fault.status == HvStatus::Busy && fixture.reads == 1 && fixture.operands.failed);
    }
    for (const auto opcode : {VmxOpcode::Invept, VmxOpcode::Invvpid}) {
        OperandFixture fixture;
        fixture.fail_read = false;
        fixture.read_value = opcode == VmxOpcode::Invept ? 0x501E : 1;
        const auto generation = fixture.model.cpu.generation;
        auto instruction = NestedFixture::Instruction(opcode);
        instruction.descriptor_type = 1;
        instruction.linear_operand = 0x123;
        const auto result = fixture.Run(instruction);
        Check(state, "native invalidation cannot report success when its execution backend is missing",
            result.status != HvStatus::Success && fixture.operands.failed && fixture.ErrorPreserved() &&
            fixture.model.cpu.generation == generation && fixture.reads == 1);
    }
}

void CheckPointerPriority(TestState& state) {
    OperandFixture active;
    auto instruction = NestedFixture::Instruction(VmxOpcode::Vmxon);
    instruction.linear_operand = 0x0000800000000000ULL;
    const auto already = active.Run(instruction);
    Check(state, "native VMXON already in VMX operation does not evaluate the operand",
          already.status == HvStatus::VmfailValid && active.reads == 0 && !active.operands.failed);
    OperandFixture pointer;
    instruction.opcode = VmxOpcode::Vmptrld;
    const u64 previous = pointer.model.cpu.current_vmcs_gpa;
    const auto fault = pointer.Run(instruction);
    Check(state, "native pointer operand faults preserve the current VMCS and error fields",
          fault.status == HvStatus::Busy && pointer.reads == 1 && pointer.regions == 0 &&
              pointer.operands.failed && pointer.model.cpu.current_vmcs_gpa == previous && pointer.ErrorPreserved());
    OperandFixture store;
    instruction = NestedFixture::Instruction(VmxOpcode::Vmptrst);
    instruction.destination = 0x0000800000000000ULL;
    const auto destination = store.Run(instruction);
    Check(state, "native VMPTRST passes noncanonical destinations to typed operand evaluation",
          destination.status == HvStatus::Busy && store.writes == 1 && store.operands.failed && store.ErrorPreserved());
}

void CheckPointerFaultsAndSuccess(TestState& state) {
    for (const auto opcode : {VmxOpcode::Vmxon, VmxOpcode::Vmclear}) {
        OperandFixture fixture;
        if (opcode == VmxOpcode::Vmxon) fixture.model.Run(VmxOpcode::Vmxoff);
        const auto current = fixture.model.cpu.current_vmcs_gpa;
        const auto generation = fixture.model.cpu.generation;
        const auto active = fixture.model.cpu.vmxon_active;
        auto instruction = NestedFixture::Instruction(opcode);
        instruction.linear_operand = 0x123;
        const auto fault = fixture.Run(instruction);
        Check(state, "native VMXON and VMCLEAR operand faults preserve model ownership",
              fault.status == HvStatus::Busy && fixture.reads == 1 && fixture.regions == 0 &&
                  fixture.model.cpu.current_vmcs_gpa == current && fixture.model.cpu.generation == generation &&
                  fixture.model.cpu.vmxon_active == active && fixture.model.cpu.instruction_error == 12);
    }
    OperandFixture region;
    region.fail_read = false; region.read_value = NestedFixture::kVmcsA;
    auto instruction = NestedFixture::Instruction(VmxOpcode::Vmptrld);
    instruction.linear_operand = 0x123;
    const auto failed = region.Run(instruction);
    Check(state, "native physical-region backend failure cannot overwrite VMCS error fields",
          failed.status == HvStatus::Busy && region.regions == 1 && region.operands.failed && region.ErrorPreserved());
    OperandFixture written;
    written.fail_read = false;
    instruction = NestedFixture::Instruction(VmxOpcode::Vmwrite);
    instruction.flags = kInstructionSourceIsMemory;
    instruction.encoding = kVmcsFieldGuestRip;
    const auto success = written.Run(instruction);
    u64 actual = 0;
    Check(state, "successful native memory-source VMWRITE commits the supplied value",
          success.status == HvStatus::Success && written.reads == 1 && !written.operands.failed &&
              ReadNestedVmcsField(&written.model.cpu, kVmcsFieldGuestRip, &actual) && actual == written.read_value);
    OperandFixture invalidated;
    invalidated.fail_read = false; invalidated.read_value = 0;
    instruction = NestedFixture::Instruction(VmxOpcode::Invept);
    instruction.descriptor_type = kNestedInveptAllContexts;
    instruction.linear_operand = 0xFF9;
    invalidated.operands.invalidate = [](void*, const NativeInvalidationRequest&) { return NativeInvalidationDisposition::Completed; };
    const auto invept = invalidated.Run(instruction);
    Check(state, "native all-context INVEPT still reads an unaligned descriptor",
          invept.status == HvStatus::Success && invalidated.reads == 1 && !invalidated.operands.failed);
}

}  // namespace

void RunNativeOperandDispatchContract(TestState& state) {
    CheckFieldPriority(state);
    CheckInvalidationPriority(state);
    CheckPointerPriority(state);
    CheckPointerFaultsAndSuccess(state);
}

}  // namespace knhv_tests
