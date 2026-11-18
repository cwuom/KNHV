#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_exit.h"
#include "knhv_vmx_arch.h"

namespace knhv_tests {
namespace {

void CheckVmclearPersistence(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start() && fixture.EntryState();
    const auto clear = fixture.Point(knhv::VmxOpcode::Vmclear,
                                     NestedFixture::kVmcsAOperand);
    const auto load = fixture.Point(knhv::VmxOpcode::Vmptrld,
                                    NestedFixture::kVmcsAOperand);
    Check(state, "VMCLEAR preserves guest, host and control fields",
          prepared && clear.status == knhv::HvStatus::Success &&
              load.status == knhv::HvStatus::Success &&
              fixture.ReadField(knhv::kVmcsFieldGuestRip).value == 0x1000 &&
              fixture.ReadField(knhv::kVmcsFieldHostRip).value == 0x7000 &&
              fixture.ReadField(knhv::kVmcsFieldSecondaryControls).value == 2);
    const auto launch = fixture.Run(knhv::VmxOpcode::Vmlaunch);
    Check(state, "a cleared VMCS can launch using its retained configuration",
          launch.action == knhv::NestedAction::EnterL2);
}

void CheckManagementPrivilege(TestState& state) {
    struct Sample {
        knhv::VmxManagementContext context;
        bool vmxon;
        knhv::VmxManagementPermission expected;
    };
    using Permission = knhv::VmxManagementPermission;
    const Sample samples[] = {
        {{0, false, false}, true, Permission::UndefinedInstruction},
        {{3, false, false}, true, Permission::UndefinedInstruction},
        {{3, false, true}, true, Permission::GeneralProtection},
        {{0, false, true}, true, Permission::Allowed},
        {{3, false, true}, false, Permission::UndefinedInstruction},
        {{0, false, true}, false, Permission::UndefinedInstruction},
        {{3, true, true}, false, Permission::GeneralProtection},
        {{0, true, true}, false, Permission::Allowed},
    };
    for (const auto& sample : samples) {
        Check(state, "VMX management preserves mode-before-CPL fault priority",
              knhv::CheckVmxManagementPermission(sample.context,
                                                  sample.vmxon) ==
                  sample.expected);
    }
    Check(state, "VMX permission checks use the guest CR4 read shadow",
          knhv::ResolveVirtualCr4(0x2020, 0x2000, 0) == 0x20 &&
              knhv::ResolveVirtualCr4(0x20, 0x2000, 0x2000) == 0x2020 &&
              knhv::ResolveVirtualCr4(0x20, 0, ~0ULL) == 0x20);
    Check(state, "virtual VMX root cannot clear CR4.VMXE before VMXOFF",
          !knhv::IsVirtualCr4WriteAllowed(true, 0x20) &&
              knhv::IsVirtualCr4WriteAllowed(true, 0x2020) &&
              knhv::IsVirtualCr4WriteAllowed(false, 0x20));
}

void CheckStatusFlags(TestState& state) {
    constexpr std::uint64_t previous = 0xAD7;
    Check(state, "VMsucceed clears all six VMX status flags",
          knhv::MergeVmxStatusFlags(previous, 0) == 0x202);
    Check(state, "VMfailInvalid preserves IF while setting only CF",
          knhv::MergeVmxStatusFlags(previous, 1) == 0x203);
    Check(state, "VMfailValid preserves IF while setting only ZF",
          knhv::MergeVmxStatusFlags(previous, 0x40) == 0x242);
}

void CheckVmcsSwitching(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start() && fixture.EntryState();
    const auto launch = fixture.Run(knhv::VmxOpcode::Vmlaunch);
    const bool exited = fixture.Exit();
    const auto load_b = fixture.Point(knhv::VmxOpcode::Vmptrld,
                                      NestedFixture::kVmcsBOperand);
    const auto load_a = fixture.Point(knhv::VmxOpcode::Vmptrld,
                                      NestedFixture::kVmcsAOperand);
    const auto resume = fixture.Run(knhv::VmxOpcode::Vmresume);
    Check(state, "VMPTRLD preserves a launched VMCS across an A-B-A switch",
          prepared && launch.action == knhv::NestedAction::EnterL2 && exited &&
              load_b.status == knhv::HvStatus::Success &&
              load_a.status == knhv::HvStatus::Success &&
              resume.action == knhv::NestedAction::EnterL2);

    NestedFixture active;
    const bool active_started = active.Start();
    const auto active_b = active.Point(knhv::VmxOpcode::Vmptrld,
                                       NestedFixture::kVmcsBOperand);
    const auto active_a = active.Point(knhv::VmxOpcode::Vmptrld,
                                       NestedFixture::kVmcsAOperand);
    Check(state, "multiple active VMCS regions can share one current pointer",
          active_started && active_b.status == knhv::HvStatus::Success &&
              active_a.status == knhv::HvStatus::Success &&
              active.cpu.current_vmcs_gpa == NestedFixture::kVmcsA);
}

void CheckInstructionErrorPersistence(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start();
    const auto unsupported = fixture.WriteField(0x7FFF, 1);
    const auto first_error = fixture.ReadField(knhv::kVmcsFieldInstructionError);
    const auto successful = fixture.WriteField(knhv::kVmcsFieldGuestRip, 0x1200);
    const auto retained = fixture.ReadField(knhv::kVmcsFieldInstructionError);
    Check(state, "successful VMREAD and VMWRITE preserve the last instruction error",
          prepared && unsupported.instruction_error == 12 &&
              first_error.value == 12 &&
              successful.status == knhv::HvStatus::Success && retained.value == 12);
    const auto unknown = fixture.ReadField(0x7FFF);
    Check(state, "unsupported VMREAD uses VMfailValid with a current VMCS",
          unknown.status == knhv::HvStatus::VmfailValid &&
              unknown.instruction_error == 12 && unknown.rflags == 0x40);
}

void CheckVmfailContext(TestState& state) {
    NestedFixture fixture;
    const auto first = fixture.Point(knhv::VmxOpcode::Vmxon,
                                      NestedFixture::kVmxonOperand);
    const auto no_current = fixture.Point(knhv::VmxOpcode::Vmxon,
                                           NestedFixture::kVmxonOperand);
    Check(state, "repeated VMXON without a current VMCS returns VMfailInvalid",
          first.status == knhv::HvStatus::Success &&
              no_current.status == knhv::HvStatus::VmfailInvalid &&
              no_current.rflags == 1 && no_current.instruction_error == 0);
    fixture.Point(knhv::VmxOpcode::Vmptrld, NestedFixture::kVmcsAOperand);
    const auto current = fixture.Point(knhv::VmxOpcode::Vmxon,
                                        NestedFixture::kVmxonOperand);
    Check(state, "repeated VMXON with a current VMCS reports error 15",
          current.status == knhv::HvStatus::VmfailValid &&
              current.instruction_error == 15 && current.rflags == 0x40);
    const std::uint32_t bad_revision = 2;
    std::memcpy(fixture.bytes.data() + NestedFixture::kVmcsB,
                &bad_revision, sizeof(bad_revision));
    const auto revision = fixture.Point(knhv::VmxOpcode::Vmptrld,
                                         NestedFixture::kVmcsBOperand);
    Check(state, "VMPTRLD reports revision error 11 without changing current",
          revision.status == knhv::HvStatus::VmfailValid &&
              revision.instruction_error == 11 &&
              fixture.cpu.current_vmcs_gpa == NestedFixture::kVmcsA);
}

void CheckInvalidationErrors(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start();
    for (const auto opcode : {knhv::VmxOpcode::Invept,
                               knhv::VmxOpcode::Invvpid}) {
        auto instruction = NestedFixture::Instruction(opcode);
        instruction.flags = knhv::kDescriptorIsInline;
        instruction.descriptor_type = 99;
        const auto result = knhv::DispatchNestedInstruction(&fixture.cpu,
                                                            &instruction);
        Check(state, opcode == knhv::VmxOpcode::Invept
                         ? "INVEPT invalid operands report error 28"
                         : "INVVPID invalid operands report error 28",
              prepared && result.status == knhv::HvStatus::VmfailValid &&
                  result.instruction_error == 28);
    }
}

void CheckVmxonPointerPriority(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start();
    const std::uint32_t bad_revision = 2;
    std::memcpy(fixture.bytes.data() + 0x2000,
                &bad_revision, sizeof(bad_revision));
    const auto revision = fixture.Point(knhv::VmxOpcode::Vmptrld,
                                         NestedFixture::kVmxonOperand);
    Check(state, "VMPTRLD checks the VMXON pointer before its revision",
          prepared && revision.status == knhv::HvStatus::VmfailValid &&
              revision.instruction_error == 10 &&
              fixture.cpu.current_vmcs_gpa == NestedFixture::kVmcsA);
    fixture.inaccessible_page = 0x2000;
    const auto load = fixture.Point(knhv::VmxOpcode::Vmptrld,
                                     NestedFixture::kVmxonOperand);
    const auto clear = fixture.Point(knhv::VmxOpcode::Vmclear,
                                      NestedFixture::kVmxonOperand);
    Check(state, "VMXON pointer rejection does not access the VMXON region",
          load.status == knhv::HvStatus::VmfailValid &&
              load.instruction_error == 10 &&
              clear.status == knhv::HvStatus::VmfailValid &&
              clear.instruction_error == 3 && fixture.cpu.vmxon_active != 0 &&
              fixture.cpu.current_vmcs_gpa == NestedFixture::kVmcsA);
}

void CheckEntryFailureKinds(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start() && fixture.EntryState();
    fixture.WriteField(knhv::kVmcsFieldHostRip, 0x0000800000000000ULL);
    const auto host = fixture.Run(knhv::VmxOpcode::Vmlaunch);
    Check(state, "invalid L1 host state reports VM-entry error 8",
          prepared && host.status == knhv::HvStatus::VmfailValid &&
              host.instruction_error == 8 && fixture.cpu.l2_running == 0);

    fixture.WriteField(knhv::kVmcsFieldHostRip, 0x7000);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0);
    const auto guest = fixture.Run(knhv::VmxOpcode::Vmlaunch);
    Check(state, "invalid guest state produces a failed-entry exit instead of VMfail",
          guest.status == knhv::HvStatus::Success &&
              guest.action == knhv::NestedAction::ReflectVmexit &&
              guest.instruction_length == 0 && guest.value == 0x7000 &&
              fixture.ReadField(knhv::kVmcsFieldExitReason).value == 0x80000021 &&
              fixture.cpu.l2_running == 0);
    Check(state, "failed-entry preserves VM-instruction error and guest state",
          fixture.ReadField(knhv::kVmcsFieldInstructionError).value == 8 &&
              fixture.ReadField(knhv::kVmcsFieldGuestRip).value == 0x1000);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 2);
    Check(state, "VMLAUNCH can retry after correcting invalid guest state",
          fixture.Run(knhv::VmxOpcode::Vmlaunch).action ==
              knhv::NestedAction::EnterL2);
}

void CheckHighHalfFields(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start();
    const auto written = fixture.WriteField(knhv::kVmcsFieldTscOffset,
                                             0x1122334455667788ULL);
    const auto high = fixture.ReadField(knhv::kVmcsFieldTscOffset + 1);
    Check(state, "VMREAD high access returns the upper half of a 64-bit field",
          prepared && written.status == knhv::HvStatus::Success &&
              high.status == knhv::HvStatus::Success && high.value == 0x11223344);
    const auto high_write = fixture.WriteField(knhv::kVmcsFieldTscOffset + 1,
                                                0xABCDEF00FFFEEEDDULL);
    Check(state, "VMWRITE high access preserves the low half and truncates its source",
          high_write.status == knhv::HvStatus::Success &&
              fixture.ReadField(knhv::kVmcsFieldTscOffset).value ==
                  0xFFFEEEDD55667788ULL);
    const auto natural_high = fixture.ReadField(knhv::kVmcsFieldGuestRip + 1);
    Check(state, "natural-width fields have no high-access encoding",
          natural_high.status == knhv::HvStatus::VmfailValid &&
              natural_high.instruction_error == 12);
}

void CheckOutsideVmxOperation(TestState& state) {
    NestedFixture fixture;
    for (const auto opcode : {knhv::VmxOpcode::Vmread,
                               knhv::VmxOpcode::Vmxoff}) {
        const auto result = fixture.Run(opcode);
        Check(state, "VMX instructions outside VMX operation inject UD",
              result.action == knhv::NestedAction::InjectUndefinedInstruction &&
                  fixture.cpu.vmxon_active == 0);
    }
    fixture.cpu.vmxe_enabled = 0;
    const auto vmxon = fixture.Point(knhv::VmxOpcode::Vmxon,
                                      NestedFixture::kVmxonOperand);
    Check(state, "VMXON with CR4.VMXE clear injects UD without a transition",
          vmxon.action == knhv::NestedAction::InjectUndefinedInstruction &&
              fixture.cpu.vmxon_active == 0 && fixture.cpu.generation == 1);
}

void CheckUnimplementedMsrTransfer(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start() && fixture.EntryState();
    fixture.WriteField(0x7FFF, 1);
    const auto count = fixture.WriteField(knhv::kVmcsFieldVmentryMsrLoadCount, 2);
    Check(state, "VMCS12 exposes the architectural VM-entry MSR count field",
          prepared && count.status == knhv::HvStatus::Success &&
              fixture.ReadField(knhv::kVmcsFieldVmentryMsrLoadCount).value == 2);
    const auto entry = fixture.Run(knhv::VmxOpcode::Vmlaunch);
    Check(state, "the model cannot silently enter with an unimplemented MSR transfer",
          entry.status == knhv::HvStatus::NestedUnavailable &&
              entry.action == knhv::NestedAction::VirtualUnsupported &&
              fixture.cpu.l2_running == 0 &&
              fixture.ReadField(knhv::kVmcsFieldInstructionError).value == 12);
}

void CheckEntryInjectionFields(TestState& state) {
    constexpr auto valid = 1U << 31U;
    constexpr auto deliver_error = 1U << 11U;
    constexpr auto nested_exception = 1U << 13U;
    constexpr auto monitor_trap = 1U << 27U;
    constexpr auto page_fault = valid | 0x30EU;
    constexpr auto software_interrupt = valid | 0x480U;
    struct InjectionCase {
        const char* name;
        knhv::u32 info;
        knhv::u32 error_code;
        knhv::u32 length;
        bool mtf_supported;
        bool accepted;
    };
    const InjectionCase cases[] = {
        {"an invalid event ignores its unused fields", 0x7FFFFFFFU, ~0U, ~0U, false, true},
        {"external interrupts ignore unused error and length fields", valid | 0x40U,
         ~0U, ~0U, false, true},
        {"external interrupts cannot deliver an error code", valid | deliver_error | 0x40U,
         0, 0, false, false},
        {"an injected page fault requires an error code", page_fault, 0, 0, false, false},
        {"an injected page fault carries a 16-bit error code", page_fault | deliver_error,
         0xFFFF, 0, false, true},
        {"an injected error code must fit in 16 bits", page_fault | deliver_error,
         0x10000, 0, false, false},
        {"an injected undefined instruction has no error code", valid | 0x306U | deliver_error,
         0, 0, false, false},
        {"the legacy profile has no nested-exception bit", page_fault | deliver_error | nested_exception,
         0, 0, false, false},
        {"software interrupts require a nonzero length", software_interrupt, 0, 0, false, false},
        {"software interrupts allow a one-byte length", software_interrupt, 0, 1, false, true},
        {"software interrupts allow a 15-byte length", software_interrupt, 0, 15, false, true},
        {"software interrupts reject a 16-byte length", software_interrupt, 0, 16, false, false},
        {"privileged software exceptions also require length", valid | 0x501U, 0, 0, false, false},
        {"software exceptions allow an explicit instruction length", valid | 0x603U, 0, 1, false, true},
        {"MTF injection requires support for the MTF control", valid | 0x700U, 0, 0, false, false},
        {"MTF injection allows vector zero when supported", valid | 0x700U, 0, 0, true, true},
        {"the legacy profile rejects FRED event vectors", valid | 0x701U, 0, 1, true, false},
    };
    for (const auto& test : cases) {
        NestedFixture fixture;
        if (test.mtf_supported) fixture.cpu.capabilities.primary_allowed1 |= monitor_trap;
        const bool ready = fixture.Start() && fixture.EntryState() &&
            fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0x202).status == knhv::HvStatus::Success &&
            fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, test.info).status == knhv::HvStatus::Success &&
            fixture.WriteField(knhv::kVmcsFieldVmentryExceptionErrorCode, test.error_code).status ==
                knhv::HvStatus::Success &&
            fixture.WriteField(knhv::kVmcsFieldVmentryInstructionLength, test.length).status ==
                knhv::HvStatus::Success;
        const auto result = fixture.Run(knhv::VmxOpcode::Vmlaunch);
        const bool matched = test.accepted
            ? result.action == knhv::NestedAction::EnterL2 && fixture.cpu.l2_running != 0
            : result.status == knhv::HvStatus::VmfailValid && result.instruction_error == 7 &&
                fixture.cpu.l2_running == 0 &&
                fixture.ReadField(knhv::kVmcsFieldVmentryIntrInfo).value == test.info;
        Check(state, test.name, ready && matched);
        if (!test.accepted) {
            fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, 0);
            Check(state, "corrected event controls permit retrying VMLAUNCH",
                  fixture.Run(knhv::VmxOpcode::Vmlaunch).action == knhv::NestedAction::EnterL2);
        }
    }
}

void CheckFailedResumePreservesExitState(TestState& state) {
    NestedFixture fixture;
    const bool prepared = fixture.Start() && fixture.EntryState() &&
        fixture.Run(knhv::VmxOpcode::Vmlaunch).action ==
            knhv::NestedAction::EnterL2 && fixture.Exit();
    fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, 0x80000306);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0);
    const auto failed = fixture.Run(knhv::VmxOpcode::Vmresume);
    Check(state, "failed VMRESUME preserves prior exit length and entry event",
          prepared && failed.action == knhv::NestedAction::ReflectVmexit &&
              fixture.ReadField(0x440C).value == 2 &&
              fixture.ReadField(knhv::kVmcsFieldVmentryIntrInfo).value ==
                  0x80000306);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 2U | (1U << 15U));
    Check(state, "VMRESUME rejects reserved bits in guest RFLAGS",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::ReflectVmexit &&
              fixture.cpu.l2_running == 0);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 2);
    Check(state, "failed VMRESUME retains the launched state for a valid retry",
          fixture.Run(knhv::VmxOpcode::Vmresume).action ==
              knhv::NestedAction::EnterL2);
}

knhv::NestedExitRecord MakeEptAddressExit() {
    knhv::NestedExitRecord record = {};
    record.version = knhv::kNestedModelVersion;
    record.size = sizeof(record);
    record.reason = static_cast<knhv::u32>(knhv::ExitReason::EptViolation);
    record.qualification = 1U | (1U << 7U) | (1U << 8U);
    record.guest_linear = 0xFFFF80000000ABCDULL;
    record.guest_physical = 0x123456789ABCULL;
    return record;
}

void CheckEptExitAddresses(TestState& state) {
    using knhv::HvStatus;
    using knhv::NestedAction;
    using knhv::VmxOpcode;
    constexpr auto gla = knhv::kVmcsFieldGuestLinearAddress;
    constexpr auto gpa = knhv::kVmcsFieldGuestPhysicalAddress;
    NestedFixture fixture;
    const bool launched = fixture.Start() && fixture.EntryState() &&
        fixture.Run(VmxOpcode::Vmlaunch).action == NestedAction::EnterL2;
    auto record = MakeEptAddressExit();
    const auto reflected = knhv::ReflectNestedExit(&fixture.cpu, &record);
    const auto linear = fixture.ReadField(gla);
    const auto physical = fixture.ReadField(gpa);
    Check(state, "EPT violation exposes the full guest addresses through VMREAD",
          launched && reflected.action == NestedAction::ReflectVmexit &&
              linear.status == HvStatus::Success && linear.value == record.guest_linear &&
              physical.status == HvStatus::Success && physical.value == record.guest_physical);
    const auto high = fixture.ReadField(gpa + 1U);
    const auto write = fixture.WriteField(gpa, 0);
    Check(state, "EPT guest physical address has a read-only high access",
          high.status == HvStatus::Success && high.value == (record.guest_physical >> 32U) &&
              write.status == HvStatus::VmfailValid && write.instruction_error == 13U);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0);
    Check(state, "failed VMRESUME preserves the previous EPT exit addresses",
          fixture.Run(VmxOpcode::Vmresume).action == NestedAction::ReflectVmexit &&
              fixture.ReadField(gla).value == record.guest_linear &&
              fixture.ReadField(gpa).value == record.guest_physical);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 2);

    record.guest_physical = 0;
    record.qualification = 1U;
    Check(state, "EPT exit without a defined GLA preserves GPA zero and clears stale GLA",
          fixture.Run(VmxOpcode::Vmresume).action == NestedAction::EnterL2 &&
              knhv::ReflectNestedExit(&fixture.cpu, &record).status == HvStatus::Success &&
              fixture.ReadField(gla).value == 0 && fixture.ReadField(gpa).value == 0);

    record.reason = static_cast<knhv::u32>(knhv::ExitReason::EptMisconfiguration);
    record.guest_physical = 0x7654;
    record.qualification = 0;
    Check(state, "EPT misconfiguration reports the GPA in the software profile",
          fixture.Run(VmxOpcode::Vmresume).action == NestedAction::EnterL2 &&
              knhv::ReflectNestedExit(&fixture.cpu, &record).status == HvStatus::Success &&
              fixture.ReadField(gpa).value == record.guest_physical &&
              fixture.ReadField(gla).value == 0);
    Check(state, "ordinary exit does not leave an EPT address from a previous exit",
          fixture.Run(VmxOpcode::Vmresume).action == NestedAction::EnterL2 && fixture.Exit() &&
              fixture.ReadField(gpa).value == 0 && fixture.ReadField(gla).value == 0);
}

void CheckRejectedEptExitAddresses(TestState& state) {
    using knhv::HvStatus;
    using knhv::NestedAction;
    using knhv::VmxOpcode;
    NestedFixture fixture;
    const bool running = fixture.Start() && fixture.EntryState() &&
        fixture.Run(VmxOpcode::Vmlaunch).action == NestedAction::EnterL2;
    const auto generation = fixture.cpu.generation;
    const auto valid = MakeEptAddressExit();
    auto oversized = valid;
    oversized.guest_physical = 1ULL << fixture.cpu.capabilities.max_physical_address_bits;
    auto noncanonical = valid;
    noncanonical.guest_linear = 0x0000800000000000ULL;
    Check(state, "malformed defined EPT exit addresses do not commit any fields",
          running &&
              knhv::ReflectNestedExit(&fixture.cpu, &oversized).status == HvStatus::InvalidParameter &&
              knhv::ReflectNestedExit(&fixture.cpu, &noncanonical).status == HvStatus::InvalidParameter &&
              fixture.cpu.l2_running != 0 && fixture.cpu.generation == generation &&
              fixture.ReadField(knhv::kVmcsFieldExitReason).value == 0);
    Check(state, "a valid EPT packet can be reflected after a rejected one",
          knhv::ReflectNestedExit(&fixture.cpu, &valid).status == HvStatus::Success &&
              fixture.cpu.l2_running == 0 && fixture.cpu.generation == generation + 1U);
}

void CheckRunningVmcsKeepsItsExitTarget(TestState& state) {
    using knhv::HvStatus;
    using knhv::NestedAction;
    using knhv::VmxOpcode;
    NestedFixture fixture;
    const bool running = fixture.Start() &&
        fixture.Point(VmxOpcode::Vmptrld, NestedFixture::kVmcsBOperand).status == HvStatus::Success &&
        fixture.Point(VmxOpcode::Vmptrld, NestedFixture::kVmcsAOperand).status == HvStatus::Success &&
        fixture.EntryState() && fixture.Run(VmxOpcode::Vmlaunch).action == NestedAction::EnterL2;
    const auto generation = fixture.cpu.generation;

    const auto switch_vmcs = fixture.Point(VmxOpcode::Vmptrld, NestedFixture::kVmcsBOperand);
    Check(state, "running L2 cannot be redirected to a different VMCS12",
          running && switch_vmcs.status == HvStatus::Busy &&
              fixture.cpu.current_vmcs_gpa == NestedFixture::kVmcsA &&
              fixture.cpu.generation == generation && fixture.cpu.l2_running != 0);
    const auto write = fixture.WriteField(knhv::kVmcsFieldGuestRip, 0x9000);
    Check(state, "L1 cannot modify the current VMCS12 during modeled L2 execution",
          running && write.status == HvStatus::Busy &&
              fixture.ReadField(knhv::kVmcsFieldGuestRip).value == 0x1000 &&
              fixture.cpu.generation == generation);
    Check(state, "the L2 exit reaches the VMCS12 used by the entry",
          running && fixture.Exit() &&
              fixture.cpu.current_vmcs_gpa == NestedFixture::kVmcsA &&
              fixture.ReadField(knhv::kVmcsFieldExitReason).value ==
                  static_cast<knhv::u32>(knhv::ExitReason::Cpuid) &&
              fixture.cpu.l2_running == 0 && fixture.cpu.generation == generation + 1U);
    Check(state, "reflection leaves the alternate VMCS12 untouched",
          fixture.Point(VmxOpcode::Vmptrld, NestedFixture::kVmcsBOperand).status == HvStatus::Success &&
              fixture.ReadField(knhv::kVmcsFieldExitReason).value == 0 &&
              fixture.ReadField(knhv::kVmcsFieldGuestRip).value == 0);
    Check(state, "VMWRITE remains available in L1 after reflection",
          fixture.WriteField(knhv::kVmcsFieldGuestRip, 0xA000).status == HvStatus::Success &&
              fixture.ReadField(knhv::kVmcsFieldGuestRip).value == 0xA000);
}

}  // namespace

void RunVmxArchSemanticsContract(TestState& state) {
    CheckStatusFlags(state);
    CheckManagementPrivilege(state);
    CheckVmclearPersistence(state);
    CheckVmcsSwitching(state);
    CheckInstructionErrorPersistence(state);
    CheckVmfailContext(state);
    CheckInvalidationErrors(state);
    CheckVmxonPointerPriority(state);
    CheckEntryFailureKinds(state);
    CheckHighHalfFields(state);
    CheckOutsideVmxOperation(state);
    CheckUnimplementedMsrTransfer(state);
    CheckEntryInjectionFields(state);
    CheckFailedResumePreservesExitState(state);
    CheckEptExitAddresses(state);
    CheckRejectedEptExitAddresses(state);
    CheckRunningVmcsKeepsItsExitTarget(state);
}

}  // namespace knhv_tests
