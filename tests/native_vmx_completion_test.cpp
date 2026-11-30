#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_native_vmx_completion.h"

#include <map>

namespace knhv_tests {
namespace {

using namespace knhv;

NativeVmxCompletionInput Input() {
    NativeVmxCompletionInput input{};
    input.rip = 0xFFFF800000001000ULL;
    input.rsp = 0xAABBCCDDEEFF0011ULL;
    input.rflags = 2 | (1U << 16) | 0x8D5;
    input.blocking = 10;
    input.pending_debug = 0x1001;
    input.efer = 0x500;
    input.cs_access = 0xA09B;
    input.status_flags = kRflagsZero;
    input.instruction_length = 3;
    return input;
}

struct Ops {
    std::map<u32, u64> fields;
    u32 currents = 0, writes = 0, reads = 0, fail_current = 0, fail_write = 0, fail_read = 0;
    u64 current = 0x1000;
    bool mismatch = false, context_ready = false, fail_context = false, wrong_final = false;
    NativeVmxCompletionPlan context{};

    bool ReadCurrent(u64& frame) {
        ++currents;
        frame = wrong_final && currents == 2 ? 0x2000 : current;
        return currents != fail_current;
    }
    bool WriteField(u32 field, u64 value) {
        if (++writes == fail_write) return false;
        fields[field] = value;
        return true;
    }
    bool ReadField(u32 field, u64& value) {
        if (++reads == fail_read) return false;
        value = fields[field] ^ (mismatch ? 1U : 0U);
        return true;
    }
    bool CommitContext(const NativeVmxCompletionPlan& plan) {
        if (fail_context) return false;
        context_ready = writes == 5 && reads == 5 && currents == 2;
        context = plan;
        return context_ready;
    }
};

void CheckRetirement(TestState& state) {
    NativeVmxCompletionPlan plan{};
    const auto input = Input();
    Check(state, "native VMfail retires once clearing RF and MOVSS while preserving NMI and unrelated flags",
        BuildNativeVmxCompletion(input, plan) && plan.valid && plan.rip == input.rip + 3 &&
        plan.rflags == (MergeVmxStatusFlags(input.rflags, kRflagsZero) & ~(1ULL << 16)) &&
        plan.blocking == 8 && plan.pending_debug == input.pending_debug);
    bool statuses = true;
    for (const u64 status : {0ULL, kRflagsCarry, kRflagsZero}) {
        auto value = input;
        value.status_flags = status;
        statuses &= BuildNativeVmxCompletion(value, plan) && (plan.rflags & 0x8D5) == status;
    }
    Check(state, "native completed VMX success valid failure and invalid failure publish only their status bits", statuses);
    auto ordinary = input;
    ordinary.update_vmx_status = false;
    Check(state, "native ordinary MSR completion preserves arithmetic status flags instead of applying VMX status",
        BuildNativeVmxCompletion(ordinary, plan) && plan.rflags == (ordinary.rflags & ~(1ULL << 16)));
    bool stepping = true;
    for (const bool btf : {false, true}) {
        auto value = input;
        value.rflags |= 1U << 8;
        value.pending_debug = 0;
        value.debugctl = btf ? 2 : 0;
        stepping &= BuildNativeVmxCompletion(value, plan) && plan.pending_debug == (btf ? 0ULL : 0x4000ULL);
    }
    Check(state, "native early VMfail supports BS-only single stepping and honors branch tracing", stepping);
    auto legacy = input;
    legacy.cs_access &= ~(1U << 13);
    legacy.rip = 0xFFFFFFFE;
    Check(state, "native legacy VMX completion advances EIP at 32 bits independently of CS D",
        BuildNativeVmxCompletion(legacy, plan) && plan.rip == 1);
    auto wider = input;
    wider.linear_bits = 57;
    wider.rip = 0xFF00000000001000ULL;
    Check(state, "native VMX completion uses the sealed linear width for a canonical 57 bit continuation",
        BuildNativeVmxCompletion(wider, plan) && plan.rip == wider.rip + 3);
    auto address_limit = input;
    address_limit.rip = 0x00007FFFFFFFFFFDULL;
    Check(state, "native completed VMX preserves a next fetch fault rather than halting L0 at the canonical boundary",
        BuildNativeVmxCompletion(address_limit, plan) && plan.rip == 0x0000800000000000ULL);
    address_limit.rip = 0xFFFFFFFFFFFFFFFDULL;
    Check(state, "native sequential VMX completion wraps the 64 bit instruction pointer at the address limit",
        BuildNativeVmxCompletion(address_limit, plan) && plan.rip == 0);
    auto sti = input;
    sti.blocking = kVmcsGuestBlockBySti | kVmcsGuestBlockByNmi;
    Check(state, "native successful VMX completion clears STI blocking and preserves pending data breakpoints",
        BuildNativeVmxCompletion(sti, plan) && plan.blocking == kVmcsGuestBlockByNmi &&
        plan.pending_debug == input.pending_debug);
    bool invalid = true;
    for (u32 boundary = 0; boundary < 6; ++boundary) {
        auto value = input;
        if (boundary == 0) value.instruction_length = 0;
        if (boundary == 1) value.instruction_length = 16;
        if (boundary == 2) value.status_flags = kRflagsCarry | kRflagsZero;
        if (boundary == 3) value.rip = 0x0000800000000000ULL;
        if (boundary == 4) value.status_flags = 2;
        if (boundary == 5) value.linear_bits = 0;
        invalid &= !BuildNativeVmxCompletion(value, plan) && !plan.valid;
    }
    Check(state, "native invalid completion length flags or canonical continuation never produces an entry plan", invalid);
}

void CheckCommit(TestState& state) {
    NativeVmxCompletionPlan plan{};
    const bool prepared = BuildNativeVmxCompletion(Input(), plan);
    Ops ops;
    Check(state, "native VMX completion verifies current01 and all five fields before publishing its context",
        prepared && CommitNativeVmxCompletion(ops, 0x1000, plan) && ops.context_ready &&
        ops.context.rip == plan.rip && ops.fields[kVmcsFieldGuestInterruptibilityInfo] == 8);
    Check(state, "native VMREAD to RSP publishes the destination through the physical guest stack pointer",
        prepared && ops.context_ready && plan.rsp == Input().rsp &&
        ops.fields[kVmcsFieldGuestRsp] == Input().rsp && ops.context.rsp == Input().rsp);
    bool isolated = true;
    for (u32 boundary = 0; boundary < 17; ++boundary) {
        Ops failed;
        if (boundary < 2) failed.fail_current = boundary + 1;
        if (boundary >= 2 && boundary <= 5) failed.fail_write = boundary - 1;
        if (boundary >= 6 && boundary <= 9) failed.fail_read = boundary - 5;
        if (boundary == 10) failed.mismatch = true;
        if (boundary == 11) failed.current = 0x2000;
        if (boundary == 12) failed.wrong_final = true;
        if (boundary == 13) failed.fail_context = true;
        auto candidate = plan;
        if (boundary == 14) candidate.valid = false;
        if (boundary == 15) failed.fail_write = 5;
        if (boundary == 16) failed.fail_read = 5;
        isolated &= !CommitNativeVmxCompletion(failed, 0x1000, candidate) && !failed.context_ready;
    }
    Check(state, "native partial completion or lost VMCS01 ownership cannot publish a resumable context", isolated);
    NativeVmxCompletionInput second = Input();
    second.blocking = ops.fields[kVmcsFieldGuestInterruptibilityInfo];
    second.rip = ops.context.rip;
    Check(state, "native a completed MOVSS VMfail does not carry blocking into the next VMX instruction",
        ops.context_ready && BuildNativeVmxCompletion(second, plan) && second.blocking == 8 &&
        plan.rip == second.rip + second.instruction_length);
}

void CheckVmreadRsp(TestState& state) {
    NestedFixture model;
    constexpr u64 destination = 0xAABBCCDDEEFF0011ULL;
    const bool ready = model.Start() && model.EntryState() &&
        model.WriteField(kVmcsFieldHostRsp, destination).status == HvStatus::Success;
    u64 child_stack = 0;
    ReadNestedVmcsField(&model.cpu, kVmcsFieldGuestRsp, &child_stack);
    const auto read = model.ReadField(kVmcsFieldHostRsp);
    auto input = Input();
    input.rsp = read.value;
    NativeVmxCompletionPlan plan{};
    Ops ops;
    ops.fields[kVmcsFieldGuestRsp] = 0xFFFF800000008000ULL;
    const bool completed = read.status == HvStatus::Success && BuildNativeVmxCompletion(input, plan) &&
        CommitNativeVmxCompletion(ops, 0x1000, plan);
    u64 after = 0;
    ReadNestedVmcsField(&model.cpu, kVmcsFieldGuestRsp, &after);
    Check(state, "native a VMREAD result used as L1 RSP updates only the physical L1 stack and preserves L2 stack",
        ready && completed && ops.fields[kVmcsFieldGuestRsp] == destination &&
        ops.context.rsp == destination && child_stack == after);
}

}  // namespace

void RunNativeVmxCompletionContract(const fs::path& root, TestState& state) {
    CheckRetirement(state);
    CheckCommit(state);
    CheckVmreadRsp(state);
    const auto backend = ReadText(root / "src/vmx/native_vmx_completion.cpp", state);
    const auto header = ReadText(root / "src/include/knhv_native_vmx_completion.h", state);
    const auto collector = ReadText(root / "src/include/knhv_native_retirement.h", state);
    const auto entry = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    const auto binding = ReadText(root / "src/vmx/native_operand_binding.cpp", state);
    const auto exit = ReadText(root / "src/vmx/vmx_exit.cpp", state);
    Check(state, "native VMX completion binds verified flags stack and context writes to the physical VMCS01",
        Contains(backend, "knhv::CaptureAndCommitNativeCompletion(ops, vcpu.VmcsPhys, input)") &&
        Contains(collector, "BuildNativeVmxCompletion(input, plan) && CommitNativeVmxCompletion(ops, vmcs01, plan)") &&
        Contains(backend, "VmWriteChecked(field, value)") && Contains(backend, "context.Rflags = plan.rflags") &&
        Contains(backend, "context.HaltVm = 1") && Contains(header, "{kVmcsFieldGuestRflags, plan.rflags}") &&
        Contains(header, "{kVmcsFieldGuestRsp, plan.rsp}") &&
        Contains(header, "ops.ReadField(field.field, value) || value != field.value"));
    Check(state, "native L1 blocking capture proves actual VMCS01 ownership before reading its physical guest state",
        ContainsInOrder(entry, {"bool ReadNativeEntryInterruptibility(", "ReadNativeRoot01Current(",
            "HvVmReadChecked(knhv::kVmcsFieldGuestInterruptibilityInfo"}) &&
        Contains(binding, "memory.callbacks.read_entry_interruptibility = ReadNativeEntryInterruptibility;"));
    Check(state, "native completed VMX instructions suppress a second generic RIP advance",
        ContainsInOrder(exit, {"completedNestedVmx = HandleNativeNestedVmexit(", "AdvanceRip = false;"}) &&
        Contains(exit, "else if (AdvanceRip || completedNestedVmx)"));
}

}  // namespace knhv_tests
