#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_nested_entry.h"
#include "knhv_native_invalidation.h"
#include "knhv_native_retirement.h"
#include "../src/nested/nested_internal.h"
#include <array>
#include <map>

extern "C" knhv::u64 HvTestInveptChecked(knhv::u64 type, const knhv::u64* descriptor, knhv::u64 flags, knhv::u64* observed);

namespace knhv_tests {
namespace {
using namespace knhv;
using Disposition = NativeInvalidationDisposition;
struct Fixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    NativeVmEntryControl control{};
    NativeInvalidationInput input{};
    NativeInvalidationResult receipt{};
    nested_internal::NativeOperandContext operands{};
    std::map<u32, u64> fields{{kVmcsFieldPrimaryControls, 1ULL << 31}, {kVmcsFieldSecondaryControls, 1U << 20},
        {kVmcsFieldGuestRip, 0x1000}, {kVmcsFieldGuestRsp, 0x9000}, {kVmcsFieldGuestRflags, 0x10303},
        {kVmcsFieldGuestInterruptibilityInfo, 9}, {kVmcsFieldGuestPendingDebugExceptions, 0x1000},
        {kVmcsFieldGuestEfer, 0xD01}, {kVmcsFieldGuestCsArBytes, 0xA09B}};
    std::array<u64, 3> observed{};
    u64 current = 0x2000, physical_flags = 0, pending = 1;
    u32 calls = 0, fail_at = 0, descriptor_reads = 0, hardware_calls = 0, retired = 0, writes = 0;
    u32 cpu = 3;
    bool ready = false, fail_operand = false, change_cpu_after = false;
    Fixture() {
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, cpu) &&
            InitializeNativeVmEntryControl(control, 0x8000, current);
        model.ReadField(0xFFFFFFFFU);
        input.binding = {0x8000, 0x4000, current, 13, 7, 0, model.cpu.vmxon_gpa, model.cpu.current_vmcs_gpa, cpu, model.cpu.generation};
        input.request = {VmxOpcode::Invept, 1, 0x501E, 0};
        input.ept_vpid_cap = kVmxEptVpidCapInvept | kVmxEptVpidCapInveptSingleContext | kVmxEptVpidCapInveptAllContext |
            kVmxEptVpidCapEptFourLevel | kVmxEptVpidCapEptFiveLevel | kVmxEptVpidCapEptWriteBack | kVmxEptVpidCapEptUncacheable |
            kVmxEptVpidCapEptAccessDirty | kVmxEptVpidCapSupervisorShadowStack | kVmxEptVpidCapFullInvvpid;
        input.physical_bits = 48; input.linear_bits = 48;
        operands = {this, ReadOperand, nullptr, nullptr, false};
        operands.invalidate = Invalidate;
    }
    bool Touch() { return ++calls != fail_at; }
    bool Identity(const NativeInvalidationBinding& b) {
        return Touch() && ready && b.owner == 0x8000 && b.frame == 0x4000 && b.vmcs01 == 0x2000 &&
            b.capability_generation == 13 && b.epoch == owner.epoch && b.sequence == owner.sequence && b.cpu == cpu &&
            b.model_generation == model.cpu.generation && b.vmxon == model.cpu.vmxon_gpa && b.current_vmcs12 == model.cpu.current_vmcs_gpa &&
            IsNestedEntryQuiescent(owner) && control.phase == NativeVmEntryPhase::Root01 && control.sequence == b.sequence &&
            IsNativeVmEntryControlValid(control, b.owner, b.vmcs01);
    }
    bool ReadCurrent(u64& value) { value = current; return Touch(); }
    bool ReadField(u32 field, u64& value) {
        const auto found = fields.find(field);
        if (found == fields.end()) return false;
        value = found->second; return Touch();
    }
    bool WriteField(u32 field, u64 value) { ++writes; fields[field] = value; return Touch(); }
    bool Invept(u32 type, const u64* descriptor) {
        ++hardware_calls;
        if (!Touch()) return false;
        const u64 status = HvTestInveptChecked(type, descriptor, physical_flags, observed.data());
        if (change_cpu_after) ++cpu;
        return status == 0;
    }
    bool CommitContext(const NativeVmxCompletionPlan&) { ++retired; return Touch(); }
    static bool ReadOperand(void* context, u64 linear, void* output, u32 length) {
        auto& f = *static_cast<Fixture*>(context);
        ++f.descriptor_reads;
        if (f.fail_operand || linear != 0xFF9 || length != 16) return false;
        const u64 words[]{f.input.request.first, f.input.request.second};
        std::memcpy(output, words, sizeof(words));
        return true;
    }
    static Disposition Invalidate(void* context, const NativeInvalidationRequest& request) {
        auto& f = *static_cast<Fixture*>(context);
        auto source = f.input;
        source.request = request;
        return ExecuteNativeInvalidation(f, source, f.receipt);
    }
    NestedResult Run() {
        auto instruction = NestedFixture::Instruction(input.request.opcode);
        instruction.descriptor_type = input.request.type;
        instruction.linear_operand = 0xFF9;
        return nested_internal::DispatchNestedPreparedWithOperands(owner, &instruction, ticket, &operands);
    }
    bool Retire(const NestedResult& result) {
        if (operands.failed || result.action != NestedAction::ResumeL1 ||
            (result.status != HvStatus::Success && result.status != HvStatus::VmfailValid && result.status != HvStatus::VmfailInvalid)) return false;
        NativeVmxCompletionInput completion{};
        completion.rip = fields[kVmcsFieldGuestRip]; completion.rsp = fields[kVmcsFieldGuestRsp];
        completion.rflags = fields[kVmcsFieldGuestRflags]; completion.instruction_length = 3;
        completion.status_flags = result.rflags;
        return CaptureAndCommitNativeCompletion(*this, input.binding.vmcs01, completion);
    }
    bool Error(u32 expected) const {
        u64 value = 0;
        return model.cpu.instruction_error == expected && ReadNestedVmcsField(&model.cpu, kVmcsFieldInstructionError, &value) && value == expected;
    }
};

void CheckExecution(TestState& test) {
    for (const u32 type : {1U, 2U}) {
        Fixture f;
        f.input.request.type = type;
        if (type == 2) f.input.request.first = ~u64{0};
        const auto generation = f.model.cpu.generation;
        const auto result = f.Run();
        Check(test, "native INVEPT executes the validated local type and owned descriptor before one complete VMX retirement",
            f.ready && result.status == HvStatus::Success && f.receipt.disposition == Disposition::Completed &&
            f.receipt.executed && f.hardware_calls == 1 && f.observed[0] == type && f.observed[1] == (type == 1 ? 0x501E : 0) &&
            f.observed[2] == 0 && f.descriptor_reads == 1 && f.retired == 0 && f.Retire(result) && f.retired == 1 &&
            f.fields[kVmcsFieldGuestRip] == 0x1003 && f.fields[kVmcsFieldGuestRsp] == 0x9000 && f.writes == 5 &&
            f.fields[kVmcsFieldGuestInterruptibilityInfo] == 8 && (f.fields[kVmcsFieldGuestPendingDebugExceptions] & 0x4000) != 0 &&
            f.model.cpu.generation == generation && !f.owner.quarantined && f.pending == 1 && f.Error(12));
    }
    for (u32 type = 0; type <= 3; ++type) {
        Fixture f;
        f.input.request = {VmxOpcode::Invvpid, type, type == 2 ? 0U : 17U, type == 0 ? 0xFFFF800000001000ULL : ~u64{0}};
        const auto result = f.Run();
        Check(test, "all virtual INVVPID types use the checked untagged policy without passing guest VPIDs to hardware",
            f.ready && result.status == HvStatus::Success && f.receipt.untagged && !f.receipt.attempted && f.hardware_calls == 0 &&
            NativePhysicalSecondaryControls(kNativePhysicalVpidMask) == 0 && f.Retire(result) && f.retired == 1 && f.descriptor_reads == 1);
    }
    for (const auto opcode : {VmxOpcode::Invept, VmxOpcode::Invvpid}) {
        Fixture f;
        f.model.Point(VmxOpcode::Vmclear, NestedFixture::kVmcsAOperand);
        f.input.binding.model_generation = f.model.cpu.generation;
        f.input.binding.current_vmcs12 = f.model.cpu.current_vmcs_gpa;
        f.input.request = {opcode, 1, opcode == VmxOpcode::Invept ? 0x501EULL : 17ULL, 0};
        const auto result = f.Run();
        Check(test, "a valid invalidation succeeds after VMXON even without a current virtual VMCS",
            result.status == HvStatus::Success && f.receipt.disposition == Disposition::Completed && f.Retire(result));
    }
    Fixture repeated;
    const auto first = repeated.Run();
    bool ready = first.status == HvStatus::Success && repeated.Retire(first);
    repeated.receipt = {};
    const auto second = repeated.Run();
    Check(test, "a fresh per-instruction receipt permits the next INVEPT and retires each instruction exactly once",
        ready && second.status == HvStatus::Success && repeated.Retire(second) && repeated.retired == 2 &&
        repeated.hardware_calls == 2 && repeated.fields[kVmcsFieldGuestRip] == 0x1006);
    const auto stale = repeated.Run();
    Check(test, "an old successful invalidation receipt cannot authorize another execution or retirement",
        stale.status == HvStatus::RecoveryRequired && repeated.owner.quarantined && repeated.hardware_calls == 2 &&
        !repeated.Retire(stale) && repeated.retired == 2);
}

void CheckCapabilities(TestState& test) {
    for (const u64 option : {kVmxEptVpidCapEptFourLevel, kVmxEptVpidCapEptFiveLevel, kVmxEptVpidCapEptWriteBack,
        kVmxEptVpidCapEptUncacheable, kVmxEptVpidCapEptAccessDirty, kVmxEptVpidCapSupervisorShadowStack}) {
        for (const bool enabled : {false, true}) {
            Fixture f;
            if (option == kVmxEptVpidCapEptFiveLevel) f.input.request.first = 0x5026;
            if (option == kVmxEptVpidCapEptUncacheable) f.input.request.first = 0x5018;
            if (option == kVmxEptVpidCapEptAccessDirty) f.input.request.first |= 0x40;
            if (option == kVmxEptVpidCapSupervisorShadowStack) f.input.request.first |= 0x80;
            if (!enabled) f.input.ept_vpid_cap &= ~option;
            const auto result = f.Run();
            Check(test, "INVEPT EPTP validation follows the sealed CPU walk memory AD and supervisor-shadow-stack capabilities",
                f.ready && result.status == (enabled ? HvStatus::Success : HvStatus::VmfailValid) &&
                f.hardware_calls == (enabled ? 1U : 0U) && !f.operands.failed && f.Retire(result) &&
                f.Error(enabled ? 12 : 28));
        }
    }
    for (const u64 pointer : {0x1EULL, 0xFF000000501EULL}) {
        Fixture f;
        f.input.request.first = pointer;
        const auto result = f.Run();
        Check(test, "INVEPT accepts any supported physical EPT root including zero without reading or requiring the current EPT",
            f.ready && result.status == HvStatus::Success && f.hardware_calls == 1 && f.observed[1] == pointer);
    }
    for (const u64 pointer : {0x100000000501EULL, 0x511EULL, 0x501FULL}) {
        Fixture f;
        f.input.request.first = pointer;
        const auto result = f.Run();
        Check(test, "invalid physical width reserved EPTP bits or memory type return guest error28 before execution",
            f.ready && result.status == HvStatus::VmfailValid && f.hardware_calls == 0 && !f.operands.failed && f.Error(28));
    }
}

void CheckFailureAtomicity(TestState& test) {
    Fixture baseline;
    const bool ready = baseline.Run().status == HvStatus::Success;
    const u32 count = baseline.calls;
    for (u32 failure = 1; failure <= count; ++failure) {
        Fixture f;
        f.fail_at = failure;
        const auto generation = f.model.cpu.generation;
        const auto result = f.Run();
        Check(test, "every invalidation identity current controls execute and final check failure prevents retirement and preserves VMerror",
            ready && result.status == HvStatus::RecoveryRequired && f.owner.quarantined && f.operands.failed &&
            !f.Retire(result) && f.retired == 0 && f.fields[kVmcsFieldGuestRip] == 0x1000 && f.writes == 0 &&
            f.model.cpu.generation == generation && f.Error(12), std::to_string(failure));
    }
    for (const u64 flags : {1ULL, 0x40ULL, 0x41ULL}) {
        Fixture f;
        f.physical_flags = flags;
        const auto result = f.Run();
        Check(test, "physical INVEPT CF or ZF is a backend failure and never a fabricated guest VMfail",
            result.action == NestedAction::QuarantineSession && f.receipt.attempted && !f.receipt.executed && f.owner.quarantined &&
            f.Error(12) && !f.Retire(result) && f.retired == 0);
    }
    Fixture changed;
    changed.change_cpu_after = true;
    const auto result = changed.Run();
    Check(test, "a successful hardware invalidation cannot authorize retirement after the source CPU changes",
        result.status == HvStatus::RecoveryRequired && changed.receipt.executed && changed.owner.quarantined && changed.retired == 0);
}

void CheckSourceAndPriority(TestState& test) {
    for (u32 fault = 0; fault < 14; ++fault) {
        Fixture f;
        if (fault == 0) f.input.binding.epoch = 0;
        if (fault == 1) ++f.input.binding.capability_generation;
        if (fault == 2) ++f.input.binding.model_generation;
        if (fault == 3) ++f.input.binding.sequence;
        if (fault == 4) ++f.input.binding.cpu;
        if (fault == 5) ++f.input.binding.frame;
        if (fault == 6) f.current = 0x3000;
        if (fault == 7) f.control.phase = NativeVmEntryPhase::Pending02;
        if (fault == 8) f.fields[kVmcsFieldSecondaryControls] |= kNativePhysicalVpidMask;
        if (fault == 9) f.fields[kVmcsFieldSecondaryControls] |= 2;
        if (fault == 10) ++f.input.binding.vmxon;
        if (fault == 11) ++f.input.binding.current_vmcs12;
        if (fault == 12) f.fields[kVmcsFieldPrimaryControls] |= 1ULL << 32;
        if (fault == 13) f.input.linear_bits = 0;
        const auto result = f.Run();
        Check(test, "cross-owner stale identities and tagged or translated root controls cannot reuse an untagged invalidation proof",
            result.status == HvStatus::RecoveryRequired && f.owner.quarantined && f.hardware_calls == 0 && f.Error(12), std::to_string(fault));
    }
    for (const auto opcode : {VmxOpcode::Invept, VmxOpcode::Invvpid}) {
        Fixture f;
        f.input.request.opcode = opcode;
        f.input.request.type = 0xFFFFFFFF;
        f.fail_operand = true;
        const auto result = f.Run();
        Check(test, "an unsupported full-width invalidation type fails before any descriptor read or backend call",
            result.status == HvStatus::VmfailValid && f.descriptor_reads == 0 && f.hardware_calls == 0 && !f.owner.quarantined);
    }
    Fixture operand;
    operand.input.request.type = 2; operand.fail_operand = true;
    const auto fault = operand.Run();
    Check(test, "even all-context invalidation must complete its typed descriptor read before any execution",
        fault.status == HvStatus::Busy && operand.operands.failed && !operand.owner.quarantined &&
        operand.hardware_calls == 0 && operand.descriptor_reads == 1 && operand.Error(12));
    Fixture no_current;
    no_current.model.Point(VmxOpcode::Vmclear, NestedFixture::kVmcsAOperand);
    no_current.input.binding.model_generation = no_current.model.cpu.generation;
    no_current.input.binding.current_vmcs12 = no_current.model.cpu.current_vmcs_gpa;
    no_current.input.ept_vpid_cap &= ~kVmxEptVpidCapEptWriteBack;
    const auto invalid = no_current.Run();
    Check(test, "CPU-invalid EPTP with no current virtual VMCS returns VMfailInvalid without invoking hardware",
        invalid.status == HvStatus::VmfailInvalid && invalid.rflags == kRflagsCarry && no_current.hardware_calls == 0 && !no_current.owner.quarantined);
}

void CheckAsmAndWiring(const fs::path& root, TestState& test) {
    for (const u64 type : {1ULL, 2ULL}) {
        for (const u64 flags : {0ULL, 1ULL, 0x40ULL, 0x41ULL}) {
            const u64 descriptor[]{0x1234501E, 0};
            std::array<u64, 3> actual{};
            Check(test, "the shared INVEPT assembly tail preserves exact CF and ZF and forwards both descriptor words",
                HvTestInveptChecked(type, descriptor, flags, actual.data()) == flags && actual[0] == type &&
                actual[1] == descriptor[0] && actual[2] == descriptor[1]);
        }
    }
    const auto backend = ReadText(root / "src/vmx/native_invalidation.cpp", test);
    const auto binding = ReadText(root / "src/vmx/native_operand_binding.cpp", test);
    const auto assembly = ReadText(root / "src/asm/native_l2_entry.asm", test);
    const auto macro = ReadText(root / "src/asm/native_invalidation.inc", test);
    const auto builder = ReadText(root / "src/nested/native_vmcs02.cpp", test);
    Check(test, "native operand setup installs the real checked invalidation callback",
        Contains(binding, "memory.callbacks.invalidate = InvalidateNativeTranslations") && Contains(backend, "ExecuteNativeInvalidation") &&
        Contains(backend, "HvInvept(type, descriptor)"));
    Check(test, "both real INVEPT entry points execute the same checked assembly protocol",
        Contains(assembly, "include native_invalidation.inc") && Contains(assembly, "HvInvept proc") &&
        Contains(assembly, "HvInveptSingleContext proc") && Contains(macro, "invept rcx, oword ptr [rdx]"));
    Check(test, "VMCS02 programming and the invalidation executor share the physical VPID suppression policy",
        Contains(builder, "NativePhysicalSecondaryControls(secondary)"));
}
}  // namespace
void RunNativeInvalidationContract(const fs::path& root, TestState& test) {
    CheckExecution(test); CheckCapabilities(test); CheckFailureAtomicity(test);
    CheckSourceAndPriority(test); CheckAsmAndWiring(root, test);
}
}  // namespace knhv_tests
