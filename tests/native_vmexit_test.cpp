#include "test_support.h"
#include "knhv_native_vmexit.h"

#include <map>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u32 kSavedMsrs = (1U << 2) | (1U << 18) | (1U << 20);
constexpr u64 kValid = 1ULL << 31;
constexpr u32 kPhysicalEntry = (1U << 9) | (1U << 20);

struct ExitFixture {
    std::map<u32, u64> fields;
    std::vector<u32> reads;
    NativeVmexitCapture capture{};
    NativeVmexitSource source{this, Read, Current, 0x2000, 1ULL << 54, kSavedMsrs, 1U << 20, kPhysicalEntry};
    u64 current = 0x2000;
    u32 current_calls = 0;
    u32 fail_field = ~u32{0};
    u32 fail_current_call = 0;
    bool change_current = false;

    ExitFixture() {
        for (u32 index = 0; index < 8; ++index) {
            fields[0x0800 + 2 * index] = index * 8;
            fields[0x4800 + 2 * index] = 0xFFFFFFFF;
            fields[0x4814 + 2 * index] = 0xC093;
            fields[0x6806 + 2 * index] = 0xFFFF800000001000ULL + index * 0x1000ULL;
        }
        for (const u32 field : {0x4810U, 0x4812U, 0x4824U, 0x4826U, 0x482AU,
             0x6800U, 0x6802U, 0x6804U, 0x6816U, 0x6818U, 0x681AU, 0x681CU,
             0x681EU, 0x6820U, 0x6822U, 0x6824U, 0x6826U, 0x6828U, 0x682AU,
             0x682CU, 0x2802U, 0x2804U, 0x2806U}) fields[field] = 0xAB00000000ULL + field;
        fields[kVmcsFieldExitReason] = 10;
        fields[kVmcsFieldEntryControls] = source.entry_controls;
        fields[kVmcsFieldExitQualification] = 0;
        fields[kVmcsFieldVmExitIntrInfo] = 0;
        fields[kVmcsFieldVmExitIdtVectoringInfo] = 0;
        fields[kVmcsFieldVmExitInstructionLength] = 2;
    }

    static bool Read(void* context, u32 field, u64& value) {
        auto& fixture = *static_cast<ExitFixture*>(context);
        fixture.reads.push_back(field);
        const auto found = fixture.fields.find(field);
        if (field == fixture.fail_field || found == fixture.fields.end()) return false;
        value = found->second;
        return true;
    }
    static bool Current(void* context, u64& frame) {
        auto& fixture = *static_cast<ExitFixture*>(context);
        if (++fixture.current_calls == fixture.fail_current_call) return false;
        frame = fixture.change_current && fixture.current_calls > 1 ? 0x3000 : fixture.current;
        return true;
    }
    NativeVmexitStatus Capture() { return CaptureNativeVmexit(source, capture); }
    bool ReadField(u32 field) const {
        for (const auto value : reads) if (value == field) return true;
        return false;
    }
    bool Has(u32 field, u64 expected, bool guest = false) const {
        u64 value = 0;
        return (guest ? capture.guest : capture.metadata).Get(field, value) && value == expected;
    }
};

void CheckFailedEntry(TestState& state) {
    for (const u32 reason : {33U, 34U, 41U}) {
        ExitFixture fixture;
        fixture.fields.clear();
        fixture.fields[kVmcsFieldExitReason] = kValid | reason;
        if (reason != 41) fixture.fields[kVmcsFieldExitQualification] = 0x1234;
        Check(state, "native bit31 capture reads only architecturally saved fields",
            fixture.Capture() == NativeVmexitStatus::Success && fixture.capture.entry_failure &&
            fixture.capture.guest.count == 0 && fixture.capture.metadata.count == (reason == 41 ? 1U : 2U) &&
            fixture.reads.size() == (reason == 41 ? 1U : 2U) &&
            fixture.Has(kVmcsFieldExitReason, kValid | reason));
    }
    for (const u32 raw : {33U, 34U, 41U, 0x8000000AU, 35U, 0xFFFFU}) {
        ExitFixture fixture;
        fixture.fields[kVmcsFieldExitReason] = raw;
        Check(state, "native impossible exit reason cannot prove guest execution",
            fixture.Capture() == NativeVmexitStatus::UnsupportedReason &&
            fixture.capture.guest.count == 0 && fixture.capture.metadata.count == 0 && fixture.reads.size() == 1);
    }
}

void CheckLiveState(TestState& state) {
    ExitFixture fixture;
    Check(state, "native CPUID capture preserves full live guest state and defined metadata",
        fixture.Capture() == NativeVmexitStatus::Success && !fixture.capture.entry_failure &&
        fixture.capture.guest.count == 55 && fixture.capture.metadata.count == 5 &&
        fixture.Has(kVmcsFieldGuestRip, fixture.fields[kVmcsFieldGuestRip], true) &&
        fixture.Has(kVmcsFieldGuestSysenterCs, 0x482A, true) &&
        fixture.Has(kVmcsFieldGuestTrSelector, 56, true) &&
        fixture.Has(kVmcsFieldGuestPat, fixture.fields[kVmcsFieldGuestPat], true) &&
        fixture.Has(kVmcsFieldGuestSCet, fixture.fields[kVmcsFieldGuestSCet], true) &&
        !fixture.ReadField(kVmcsFieldGuestSmBase) && !fixture.ReadField(kVmcsFieldGuestPerfGlobalCtrl) &&
        !fixture.ReadField(kVmcsFieldGuestVmcsLinkPointer) && !fixture.ReadField(kVmcsFieldInstructionError));
    ExitFixture disabled;
    disabled.source.exit_controls = 0;
    disabled.source.entry_allowed_one = 0;
    for (const auto field : {kVmcsFieldGuestDr7, kVmcsFieldGuestDebugctl, kVmcsFieldGuestPat,
         kVmcsFieldGuestEfer, kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable})
        disabled.fields.erase(field);
    Check(state, "native capture skips MSRs not saved by physical exit controls and unsupported CET",
        disabled.Capture() == NativeVmexitStatus::Success && disabled.capture.guest.count == 48);
    ExitFixture shared_cet;
    shared_cet.source.entry_controls = 1U << 9;
    shared_cet.fields[kVmcsFieldEntryControls] = 1U << 9;
    for (const auto field : {kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable})
        shared_cet.fields.erase(field);
    Check(state, "native capture leaves CET state alone when VMCS02 does not load it on a capable processor",
        shared_cet.Capture() == NativeVmexitStatus::Success && shared_cet.capture.guest.count == 52 &&
        !shared_cet.ReadField(kVmcsFieldGuestSCet) && !shared_cet.ReadField(kVmcsFieldGuestSsp) &&
        !shared_cet.ReadField(kVmcsFieldGuestInterruptSspTable));
    for (const u64 efer : {0ULL, 0x500ULL}) {
        ExitFixture transitioned;
        transitioned.source.secondary_controls = 1U << 1;
        transitioned.fields[kVmcsFieldGuestCr0] = 0x80000021;
        transitioned.fields[kVmcsFieldGuestCr4] = 1U << 5;
        transitioned.fields[kVmcsFieldGuestEfer] = efer;
        for (u32 index = 0; index < 4; ++index)
            if (efer == 0) transitioned.fields[kVmcsFieldGuestPdptr0 + 2 * index] = 0xA001ULL + index * 0x1000ULL;
        Check(state, "native EPT exit after a guest mode change saves PDPTEs only for live PAE paging",
            transitioned.Capture() == NativeVmexitStatus::Success &&
            transitioned.capture.guest.count == (efer == 0 ? 59U : 55U) &&
            transitioned.ReadField(kVmcsFieldGuestPdptr0) == (efer == 0) &&
            (efer != 0 || transitioned.Has(kVmcsFieldGuestPdptr3, 0xD001, true)));
        if (efer == 0) {
            transitioned.fail_field = kVmcsFieldGuestPdptr2;
            Check(state, "native failed PDPTE capture invalidates the entire guest image",
                transitioned.Capture() == NativeVmexitStatus::ReadFailed && transitioned.capture.guest.count == 0);
            transitioned.fail_field = ~u32{0};
            transitioned.source.exit_controls &= ~(1U << 20);
            Check(state, "native PAE-sensitive capture cannot guess an unsaved live EFER mode",
                transitioned.Capture() == NativeVmexitStatus::UnsupportedState && transitioned.capture.guest.count == 0);
        }
    }
}

void CheckMetadata(TestState& state) {
    ExitFixture invalid_events;
    invalid_events.fields[kVmcsFieldExitReason] = 1;
    invalid_events.fields[kVmcsFieldVmExitIntrInfo] = 0x00000800;
    invalid_events.fields[kVmcsFieldVmExitIdtVectoringInfo] = 0x00000C00;
    invalid_events.fields.erase(kVmcsFieldVmExitInstructionLength);
    Check(state, "native invalid event info never authorizes stale error or length reads",
        invalid_events.Capture() == NativeVmexitStatus::Success && invalid_events.capture.metadata.count == 4 &&
        !invalid_events.ReadField(kVmcsFieldVmExitIntrErrorCode) &&
        !invalid_events.ReadField(kVmcsFieldVmExitIdtVectoringErrorCode));
    ExitFixture exception;
    exception.fields[kVmcsFieldExitReason] = 0;
    exception.fields[kVmcsFieldVmExitIntrInfo] = kValid | 0xB0E;
    exception.fields[kVmcsFieldVmExitIntrErrorCode] = 7;
    exception.fields[kVmcsFieldVmExitIdtVectoringInfo] = kValid | 0xB0D;
    exception.fields[kVmcsFieldVmExitIdtVectoringErrorCode] = 0xAB;
    exception.fields.erase(kVmcsFieldVmExitInstructionLength);
    Check(state, "native valid event errors are captured without inventing an instruction length",
        exception.Capture() == NativeVmexitStatus::Success && exception.capture.metadata.count == 6 &&
        exception.Has(kVmcsFieldVmExitIntrErrorCode, 7) && exception.Has(kVmcsFieldVmExitIdtVectoringErrorCode, 0xAB));
    for (const u32 type : {4U, 5U, 6U}) {
        ExitFixture software;
        software.fields[kVmcsFieldExitReason] = 0;
        software.fields[kVmcsFieldVmExitIntrInfo] = kValid | 0xB0D;
        software.fields[kVmcsFieldVmExitIntrErrorCode] = 0;
        software.fields[kVmcsFieldVmExitIdtVectoringInfo] = kValid | (type << 8) |
            (type == 4 ? 0x80U : type == 5 ? 1U : 3U);
        Check(state, "native fault during software event delivery preserves its instruction length",
            software.Capture() == NativeVmexitStatus::Success && software.Has(kVmcsFieldVmExitInstructionLength, 2));
    }
    ExitFixture vmxon;
    vmxon.fields[kVmcsFieldExitReason] = 27;
    vmxon.fields[kVmcsFieldExitQualification] = 0x30;
    vmxon.fields[kVmcsFieldVmExitInstructionInfo] = 0x0A003180;
    Check(state, "native VMX memory instruction captures displacement and decoding info without a stale GLA",
        vmxon.Capture() == NativeVmexitStatus::Success &&
        vmxon.Has(kVmcsFieldExitQualification, 0x30) &&
        vmxon.Has(kVmcsFieldVmExitInstructionInfo, 0x0A003180) && !vmxon.ReadField(kVmcsFieldGuestLinearAddress));
}

void CheckAddresses(TestState& state) {
    for (const bool linear : {false, true}) {
        ExitFixture ept;
        ept.fields[kVmcsFieldExitReason] = 48;
        ept.fields[kVmcsFieldExitQualification] = linear ? 0x81 : 1;
        ept.fields[kVmcsFieldGuestPhysicalAddress] = 0xA000;
        if (linear) ept.fields[kVmcsFieldGuestLinearAddress] = 0x12340000;
        ept.fields.erase(kVmcsFieldVmExitInstructionLength);
        Check(state, "native EPT capture respects the qualification GLA valid bit",
            ept.Capture() == NativeVmexitStatus::Success && ept.Has(kVmcsFieldGuestPhysicalAddress, 0xA000) &&
            ept.ReadField(kVmcsFieldGuestLinearAddress) == linear);
    }
    ExitFixture misconfiguration;
    misconfiguration.fields[kVmcsFieldExitReason] = 49;
    misconfiguration.fields[kVmcsFieldGuestPhysicalAddress] = 0xB000;
    misconfiguration.fields[kVmcsFieldVmExitIdtVectoringInfo] = kValid | 0x400;
    misconfiguration.fields.erase(kVmcsFieldVmExitInstructionLength);
    Check(state, "native EPT misconfiguration never consumes length or GLA even during software delivery",
        misconfiguration.Capture() == NativeVmexitStatus::Success &&
        misconfiguration.Has(kVmcsFieldGuestPhysicalAddress, 0xB000) &&
        !misconfiguration.ReadField(kVmcsFieldGuestLinearAddress));
    ExitFixture lmsw;
    lmsw.fields[kVmcsFieldExitReason] = 28;
    lmsw.fields[kVmcsFieldExitQualification] = 0x70;
    lmsw.fields[kVmcsFieldGuestLinearAddress] = 0xC000;
    Check(state, "native LMSW memory captures its defined GLA",
        lmsw.Capture() == NativeVmexitStatus::Success && lmsw.Has(kVmcsFieldGuestLinearAddress, 0xC000));
    ExitFixture string_io;
    string_io.fields[kVmcsFieldExitReason] = 30;
    string_io.fields[kVmcsFieldExitQualification] = (1U << 4) | (1U << 3);
    string_io.fields[kVmcsFieldVmExitInstructionInfo] = 0x100;
    string_io.fields[kVmcsFieldGuestLinearAddress] = 0xD000;
    Check(state, "native INS captures valid instruction info and ES linear address",
        string_io.Capture() == NativeVmexitStatus::Success && string_io.Has(kVmcsFieldGuestLinearAddress, 0xD000));
    ExitFixture unusable;
    unusable.fields[kVmcsFieldExitReason] = 30;
    unusable.fields[kVmcsFieldExitQualification] = 1U << 4;
    unusable.fields[kVmcsFieldVmExitInstructionInfo] = 4U << 15;
    unusable.fields[kVmcsFieldGuestFsArBytes] = 1U << 16;
    Check(state, "native OUTS skips GLA for an unusable selected segment",
        unusable.Capture() == NativeVmexitStatus::Success && !unusable.ReadField(kVmcsFieldGuestLinearAddress));
}

void CheckFailures(TestState& state) {
    bool invalid = true;
    for (u32 test = 0; test < 5; ++test) {
        ExitFixture fixture;
        if (test == 0) fixture.source.read_field = nullptr;
        if (test == 1) fixture.source.read_current = nullptr;
        if (test == 2) fixture.source.vmcs02_frame = 0;
        if (test == 3) fixture.source.vmcs02_frame = 0x2001;
        if (test == 4) fixture.source.vmcs02_frame = 1ULL << 52;
        invalid &= fixture.Capture() == NativeVmexitStatus::InvalidInput && fixture.reads.empty() &&
            fixture.current_calls == 0 && !fixture.capture.Succeeded();
    }
    Check(state, "native invalid capture binding never performs a physical VMCS operation", invalid);
    ExitFixture baseline;
    baseline.Capture();
    bool all_failed = !baseline.reads.empty();
    for (const auto field : baseline.reads) {
        ExitFixture fixture;
        fixture.fail_field = field;
        const auto status = fixture.Capture();
        all_failed &= status == NativeVmexitStatus::ReadFailed && fixture.capture.failure_field == field &&
            fixture.capture.guest.count == 0 && fixture.capture.metadata.count == 0 && !fixture.capture.Succeeded();
    }
    Check(state, "native failed VMREAD at every capture boundary publishes no partial image", all_failed);
    ExitFixture wrong;
    wrong.current = 0x3000;
    Check(state, "native capture rejects another current VMCS before reading its fields",
        wrong.Capture() == NativeVmexitStatus::CurrentVmcsMismatch && wrong.reads.empty());
    ExitFixture changed;
    changed.change_current = true;
    Check(state, "native capture rechecks ownership before publishing the exit",
        changed.Capture() == NativeVmexitStatus::CurrentVmcsMismatch && changed.capture.guest.count == 0 &&
        changed.capture.metadata.count == 0);
    ExitFixture retry;
    const bool first = retry.Capture() == NativeVmexitStatus::Success;
    retry.fail_field = kVmcsFieldExitReason;
    Check(state, "native reused capture storage cannot publish the preceding successful exit",
        first && retry.Capture() == NativeVmexitStatus::ReadFailed && !retry.capture.Succeeded() &&
        retry.capture.guest.count == 0 && retry.capture.metadata.count == 0);
}

void CheckArchitecturalEdges(TestState& state) {
    ExitFixture pae;
    pae.fields[kVmcsFieldEntryControls] = 1U << 20;
    Check(state, "native capture records a live entry-mode change without rejecting a running non-IA32e guest",
        pae.Capture() == NativeVmexitStatus::Success && pae.capture.physical_entry_known &&
        pae.capture.physical_entry_controls == (1U << 20) && pae.capture.guest.count == 55);
    ExitFixture apic;
    apic.fields[kVmcsFieldExitReason] = 44;
    Check(state, "native APIC access requires a capture profile that distinguishes physical accesses",
        apic.Capture() == NativeVmexitStatus::UnsupportedReason && apic.reads.size() == 1);
    ExitFixture reserved_failure;
    reserved_failure.fields[kVmcsFieldExitReason] = 0xC0000021U;
    Check(state, "native failed entry rejects reason bits that hardware must clear",
        reserved_failure.Capture() == NativeVmexitStatus::InvalidMetadata && reserved_failure.reads.size() == 1 &&
        reserved_failure.capture.metadata.count == 0);
    ExitFixture undefined_normal;
    undefined_normal.fields[kVmcsFieldExitReason] = 0x4102000AU;
    Check(state, "native normal exit preserves undefined reason bits without rejecting the basic reason",
        undefined_normal.Capture() == NativeVmexitStatus::Success &&
        undefined_normal.Has(kVmcsFieldExitReason, 0x4102000AU));
    bool refused = true;
    for (u32 bit = 25; bit <= 29; ++bit) {
        ExitFixture outside;
        outside.fields[kVmcsFieldExitReason] = 10U | (1U << bit);
        refused &= outside.Capture() == NativeVmexitStatus::UnsupportedReason && outside.reads.size() == 1 &&
            outside.capture.guest.count == 0 && outside.capture.metadata.count == 0;
    }
    Check(state, "native unimplemented shadow-stack bus-lock enclave and SMM flags are explicit", refused);
    ExitFixture reserved_normal;
    reserved_normal.fields[kVmcsFieldExitReason] = 0x1000A;
    Check(state, "native normal exit rejects the reason bit that must always be zero",
        reserved_normal.Capture() == NativeVmexitStatus::InvalidMetadata);
    for (const u32 reason : {60U, 67U, 68U}) {
        ExitFixture instruction;
        instruction.fields[kVmcsFieldExitReason] = reason;
        if (reason != 60) instruction.fields[kVmcsFieldVmExitInstructionInfo] = 0x1000;
        Check(state, "native supported ENCLS UMWAIT and TPAUSE exits preserve their instruction metadata",
            instruction.Capture() == NativeVmexitStatus::Success &&
            instruction.Has(kVmcsFieldVmExitInstructionLength, 2) &&
            instruction.ReadField(kVmcsFieldVmExitInstructionInfo) == (reason != 60));
    }
    for (const u32 type : {5U, 6U}) {
        ExitFixture direct;
        direct.fields[kVmcsFieldExitReason] = 0;
        direct.fields[kVmcsFieldVmExitIntrInfo] = kValid | (type << 8) | (type == 5 ? 1U : 3U);
        Check(state, "native direct privileged and ordinary software exceptions preserve instruction length",
            direct.Capture() == NativeVmexitStatus::Success && direct.Has(kVmcsFieldVmExitInstructionLength, 2));
    }
    for (const u32 info : {0x202U, 0x308U, 0x312U}) {
        ExitFixture abort;
        abort.fields[kVmcsFieldExitReason] = 0;
        abort.fields[kVmcsFieldVmExitIntrInfo] = kValid | info;
        abort.fields[kVmcsFieldVmExitIdtVectoringInfo] = kValid | 0x480;
        abort.fields.erase(kVmcsFieldVmExitInstructionLength);
        Check(state, "native NMI and aborts cannot authorize instruction length from software vectoring alone",
            abort.Capture() == NativeVmexitStatus::Success && !abort.ReadField(kVmcsFieldVmExitInstructionLength));
    }
    ExitFixture old_ins;
    old_ins.source.vmx_basic = 0;
    old_ins.fields[kVmcsFieldExitReason] = 30;
    old_ins.fields[kVmcsFieldExitQualification] = 0x18;
    old_ins.fields[kVmcsFieldGuestLinearAddress] = 0xE000;
    Check(state, "native INS GLA is saved even when instruction information is unsupported",
        old_ins.Capture() == NativeVmexitStatus::Success && old_ins.Has(kVmcsFieldGuestLinearAddress, 0xE000) &&
        !old_ins.ReadField(kVmcsFieldVmExitInstructionInfo));
    ExitFixture old_outs;
    old_outs.source.vmx_basic = 0;
    old_outs.fields[kVmcsFieldExitReason] = 30;
    old_outs.fields[kVmcsFieldExitQualification] = 0x10;
    Check(state, "native legacy OUTS without a decoded source segment cannot publish an incomplete capture",
        old_outs.Capture() == NativeVmexitStatus::UnsupportedReason && old_outs.capture.guest.count == 0 &&
        old_outs.capture.metadata.count == 0 && !old_outs.ReadField(kVmcsFieldVmExitInstructionInfo));
    ExitFixture ignored_ins_segment;
    ignored_ins_segment.fields[kVmcsFieldExitReason] = 30;
    ignored_ins_segment.fields[kVmcsFieldExitQualification] = 0x18;
    ignored_ins_segment.fields[kVmcsFieldVmExitInstructionInfo] = 7U << 15;
    ignored_ins_segment.fields[kVmcsFieldGuestLinearAddress] = 0xF000;
    Check(state, "native INS ignores the instruction information segment bits that are undefined",
        ignored_ins_segment.Capture() == NativeVmexitStatus::Success &&
        ignored_ins_segment.Has(kVmcsFieldGuestLinearAddress, 0xF000));
    bool current_failed = true;
    for (const u32 boundary : {1U, 2U}) {
        ExitFixture fixture;
        fixture.fail_current_call = boundary;
        current_failed &= fixture.Capture() == NativeVmexitStatus::ReadFailed &&
            fixture.capture.guest.count == 0 && fixture.capture.metadata.count == 0;
    }
    Check(state, "native failed VMPTRST cannot publish either an unread or a partially captured exit", current_failed);
}

struct UpdateFixture {
    ExitFixture hardware;
    std::map<u32, u64> frozen;
    NativeVmcsImage runtime{};
    NativeVmcsImage update{};
    NativeVmexitUpdateSource source{this, Read, &runtime, kSavedMsrs, 1U << 20};
    u32 reads = 0;
    u32 fail_field = ~u32{0};

    UpdateFixture() {
        hardware.Capture();
        source.vmx_misc_known = true;
        for (const auto field : {kVmcsFieldCr0GuestHostMask, kVmcsFieldCr4GuestHostMask,
             kVmcsFieldCr0ReadShadow, kVmcsFieldCr4ReadShadow}) runtime.Put(field, 0);
        frozen = {{kVmcsFieldCr0GuestHostMask, 0}, {kVmcsFieldCr4GuestHostMask, 0},
            {kVmcsFieldGuestCr0, 0x31}, {kVmcsFieldGuestCr4, 0x2060},
            {kVmcsFieldVmentryIntrInfo, kValid | 0xB0E}, {kVmcsFieldEntryControls, 0xC004}};
    }
    static bool Read(void* context, u32 field, u64& value) {
        auto& fixture = *static_cast<UpdateFixture*>(context);
        ++fixture.reads;
        const auto found = fixture.frozen.find(field);
        if (field == fixture.fail_field || found == fixture.frozen.end()) return false;
        value = found->second;
        return true;
    }
    NativeVmexitStatus Build() { return BuildNativeVmexitUpdate12(hardware.capture, source, update); }
    bool Has(u32 field, u64 expected) const { u64 value = 0; return update.Get(field, value) && value == expected; }
    bool ContainsField(u32 field) const { u64 value = 0; return update.Get(field, value); }
};

void CheckNmiWriteback(TestState& state) {
    for (const u32 reason : {0U, 8U}) {
        for (const u32 blocking : {0U, 8U}) {
            UpdateFixture f;
            f.hardware.fields[kVmcsFieldExitReason] = reason;
            f.hardware.fields[kVmcsFieldVmExitIntrInfo] = reason == 0 ? 0x80000202 : 0;
            f.hardware.fields[kVmcsFieldGuestInterruptibilityInfo] = blocking;
            f.hardware.fields.erase(kVmcsFieldVmExitInstructionLength);
            f.hardware.reads.clear();
            Check(state, "NMI and NMI-window capture save L2 blocking without an instruction length or RIP advance",
                f.hardware.Capture() == NativeVmexitStatus::Success &&
                !f.hardware.ReadField(kVmcsFieldVmExitInstructionLength) &&
                f.Build() == NativeVmexitStatus::Success &&
                f.Has(kVmcsFieldGuestInterruptibilityInfo, blocking) &&
                f.Has(kVmcsFieldGuestRip, f.hardware.fields[kVmcsFieldGuestRip]));
        }
    }
}

void CheckPreemptionTimerCapture(TestState& state) {
    constexpr u32 save = 1U << 22;
    for (const u32 remaining : {0U, 1U, 0xFFFFFFFFU}) {
        ExitFixture fixture;
        fixture.source.exit_controls |= save;
        fixture.fields[kVmcsFieldVmxPreemptionTimerValue] = remaining;
        Check(state, "native capture reads the hardware saved remaining timer count on ordinary exits",
            fixture.Capture() == NativeVmexitStatus::Success &&
            fixture.Has(kVmcsFieldVmxPreemptionTimerValue, remaining, true));
    }
    ExitFixture expired;
    expired.source.exit_controls |= save;
    expired.fields[kVmcsFieldExitReason] = 52;
    expired.fields[kVmcsFieldVmxPreemptionTimerValue] = 0;
    expired.fields.erase(kVmcsFieldVmExitInstructionLength);
    Check(state, "native timer expiration captures zero remaining without inventing an instruction length",
        expired.Capture() == NativeVmexitStatus::Success &&
        expired.Has(kVmcsFieldVmxPreemptionTimerValue, 0, true) &&
        !expired.ReadField(kVmcsFieldVmExitInstructionLength));
    ExitFixture disabled;
    disabled.fields.erase(kVmcsFieldVmxPreemptionTimerValue);
    Check(state, "native capture ignores a stale timer field when physical SAVE is disabled",
        disabled.Capture() == NativeVmexitStatus::Success &&
        !disabled.ReadField(kVmcsFieldVmxPreemptionTimerValue));
    ExitFixture missing;
    missing.source.exit_controls |= save;
    Check(state, "native capture cannot replace an unreadable saved timer count with zero",
        missing.Capture() == NativeVmexitStatus::ReadFailed &&
        missing.capture.failure_field == kVmcsFieldVmxPreemptionTimerValue &&
        missing.capture.guest.count == 0 && missing.capture.metadata.count == 0);
    for (const u32 reason : {33U, 34U, 41U}) {
        ExitFixture failed;
        failed.source.exit_controls |= save;
        failed.fields[kVmcsFieldExitReason] = 0x80000000U | reason;
        failed.fields.erase(kVmcsFieldVmxPreemptionTimerValue);
        Check(state, "native failed entry never reads a timer field that hardware did not save",
            failed.Capture() == NativeVmexitStatus::Success &&
            !failed.ReadField(kVmcsFieldVmxPreemptionTimerValue) &&
            failed.capture.guest.count == 0);
    }
}

void CheckPreemptionTimerWriteback(TestState& state) {
    constexpr u32 save = 1U << 22;
    for (const bool virtual_save : {false, true}) {
        for (const u32 remaining : {0U, 1U, 0xFFFFFFFFU}) {
            UpdateFixture fixture;
            fixture.frozen[kVmcsFieldVmxPreemptionTimerValue] = 0x12345678;
            fixture.hardware.source.exit_controls |= save;
            fixture.hardware.fields[kVmcsFieldVmxPreemptionTimerValue] = remaining;
            fixture.source.exit_controls |= virtual_save ? save : 0;
            const bool captured = fixture.hardware.Capture() == NativeVmexitStatus::Success;
            Check(state, "native timer writeback uses virtual SAVE while retaining physical remaining for private continuation",
                captured && fixture.Build() == NativeVmexitStatus::Success &&
                fixture.hardware.Has(kVmcsFieldVmxPreemptionTimerValue, remaining, true) &&
                fixture.ContainsField(kVmcsFieldVmxPreemptionTimerValue) == virtual_save &&
                (!virtual_save || fixture.Has(kVmcsFieldVmxPreemptionTimerValue, remaining)) &&
                fixture.frozen[kVmcsFieldVmxPreemptionTimerValue] == 0x12345678 &&
                fixture.hardware.fields[kVmcsFieldVmxPreemptionTimerValue] == remaining);
        }
    }
    UpdateFixture missing;
    missing.source.exit_controls |= save;
    Check(state, "native virtual SAVE timer requires captured remaining rather than the VMCS12 initial count",
        missing.Build() == NativeVmexitStatus::ReadFailed && missing.update.count == 0);
    for (const u32 reason : {33U, 34U, 41U}) {
        UpdateFixture failed;
        failed.source.exit_controls |= save;
        failed.hardware.source.exit_controls |= save;
        failed.hardware.fields[kVmcsFieldExitReason] = 0x80000000U | reason;
        failed.frozen[kVmcsFieldVmxPreemptionTimerValue] = 73;
        Check(state, "native failed entry preserves the initial VMCS12 timer even with virtual SAVE enabled",
            failed.hardware.Capture() == NativeVmexitStatus::Success &&
            failed.Build() == NativeVmexitStatus::Success &&
            !failed.ContainsField(kVmcsFieldVmxPreemptionTimerValue) &&
            failed.frozen[kVmcsFieldVmxPreemptionTimerValue] == 73);
    }
}

void CheckWriteback(TestState& state) {
    UpdateFixture failed_capture;
    failed_capture.hardware.capture.status = NativeVmexitStatus::ReadFailed;
    Check(state, "native failed capture cannot be turned into a successful VMCS12 update",
        failed_capture.Build() == NativeVmexitStatus::InvalidInput && failed_capture.update.count == 0);
    UpdateFixture overflow;
    overflow.hardware.capture.guest.count = kNativeVmcsImageCapacity + 1;
    Check(state, "native corrupt capture count cannot read past the image storage",
        overflow.Build() == NativeVmexitStatus::InvalidInput && overflow.update.count == 0);
    UpdateFixture alias;
    const u32 original_count = alias.hardware.capture.guest.count;
    Check(state, "native update output cannot overwrite its captured live input",
        BuildNativeVmexitUpdate12(alias.hardware.capture, alias.source, alias.hardware.capture.guest) ==
            NativeVmexitStatus::InvalidInput && alias.hardware.capture.guest.count == original_count);
    UpdateFixture complete;
    Check(state, "native exit update prepares all saved guest fields and clears only the injected event valid bit",
        complete.Build() == NativeVmexitStatus::Success && complete.update.count == 61 &&
        complete.Has(kVmcsFieldVmentryIntrInfo, 0xB0E) && complete.Has(kVmcsFieldExitReason, 10) &&
        complete.Has(kVmcsFieldGuestPat, complete.hardware.fields[kVmcsFieldGuestPat]) &&
        complete.frozen[kVmcsFieldVmentryIntrInfo] == (kValid | 0xB0E));
    UpdateFixture optional;
    optional.source.exit_controls = 0;
    Check(state, "native virtual SAVE controls preserve old12 MSRs without discarding the physical live state",
        optional.Build() == NativeVmexitStatus::Success && optional.update.count == 57 &&
        !optional.ContainsField(kVmcsFieldGuestPat) && !optional.ContainsField(kVmcsFieldGuestEfer) &&
        !optional.ContainsField(kVmcsFieldGuestDr7) && !optional.ContainsField(kVmcsFieldGuestDebugctl) &&
        optional.ContainsField(kVmcsFieldGuestSCet) &&
        optional.hardware.Has(kVmcsFieldGuestPat, optional.hardware.fields[kVmcsFieldGuestPat], true));
    UpdateFixture no_cet;
    no_cet.source.entry_allowed_one = 0;
    Check(state, "native virtual CET capability controls whether guest CET fields are written back",
        no_cet.Build() == NativeVmexitStatus::Success && !no_cet.ContainsField(kVmcsFieldGuestSCet) &&
        !no_cet.ContainsField(kVmcsFieldGuestSsp) && !no_cet.ContainsField(kVmcsFieldGuestInterruptSspTable));
    UpdateFixture shared_cet;
    shared_cet.hardware.source.entry_controls = 1U << 9;
    shared_cet.hardware.fields[kVmcsFieldEntryControls] = 1U << 9;
    shared_cet.hardware.Capture();
    Check(state, "native exit update writes no CET state back when VMCS02 does not load it on a capable processor",
        shared_cet.Build() == NativeVmexitStatus::Success && shared_cet.update.count == 58 &&
        !shared_cet.ContainsField(kVmcsFieldGuestSCet) && !shared_cet.ContainsField(kVmcsFieldGuestSsp) &&
        !shared_cet.ContainsField(kVmcsFieldGuestInterruptSspTable) &&
        shared_cet.ContainsField(kVmcsFieldGuestPat));
    UpdateFixture masks;
    masks.frozen[kVmcsFieldCr0GuestHostMask] = 1;
    masks.frozen[kVmcsFieldGuestCr0] = 1;
    masks.frozen[kVmcsFieldCr4GuestHostMask] = 0x10;
    masks.frozen[kVmcsFieldGuestCr4] = 0x10;
    masks.runtime.Put(kVmcsFieldCr0GuestHostMask, 3);
    masks.runtime.Put(kVmcsFieldCr0ReadShadow, 2);
    masks.runtime.Put(kVmcsFieldCr4GuestHostMask, 0x30);
    masks.runtime.Put(kVmcsFieldCr4ReadShadow, 0x20);
    masks.hardware.capture.guest.Put(kVmcsFieldGuestCr0, 0xC);
    masks.hardware.capture.guest.Put(kVmcsFieldGuestCr4, 0x80);
    Check(state, "native CR writeback preserves L1 masked state and resolves only L0-owned shadow bits",
        masks.Build() == NativeVmexitStatus::Success && masks.Has(kVmcsFieldGuestCr0, 0xF) &&
        masks.Has(kVmcsFieldGuestCr4, 0xB0));
    for (const u32 reason : {33U, 34U, 41U}) {
        UpdateFixture failed;
        failed.hardware.fields.clear();
        failed.hardware.fields[kVmcsFieldExitReason] = kValid | reason;
        if (reason != 41) failed.hardware.fields[kVmcsFieldExitQualification] = 9;
        failed.hardware.Capture();
        failed.source = {};
        Check(state, "native failed-entry writeback leaves guest and injected event fields untouched",
            failed.Build() == NativeVmexitStatus::Success && failed.update.count == (reason == 41 ? 1U : 2U) &&
            failed.reads == 0 && !failed.ContainsField(kVmcsFieldVmentryIntrInfo) && !failed.ContainsField(kVmcsFieldGuestRip));
    }
    UpdateFixture missing;
    missing.source.entry_allowed_one = 0;
    missing.hardware.source.entry_allowed_one = 0;
    missing.hardware.source.exit_controls = 0;
    missing.hardware.Capture();
    Check(state, "native virtual SAVE cannot use MSRs that the physical exit did not capture",
        missing.Build() == NativeVmexitStatus::ReadFailed && missing.update.count == 0);
    UpdateFixture bad_mask;
    bad_mask.frozen[kVmcsFieldCr0GuestHostMask] = 1;
    Check(state, "native CR writeback rejects a physical mask missing L1-owned bits",
        bad_mask.Build() == NativeVmexitStatus::InvalidMetadata && bad_mask.update.count == 0);
    UpdateFixture read_failure;
    const bool first = read_failure.Build() == NativeVmexitStatus::Success;
    read_failure.fail_field = kVmcsFieldVmentryIntrInfo;
    Check(state, "native failed frozen12 read invalidates the entire prepared update",
        first && read_failure.Build() == NativeVmexitStatus::ReadFailed && read_failure.update.count == 0);
    UpdateFixture unknown_misc;
    unknown_misc.source.vmx_misc_known = false;
    Check(state, "native exit update cannot guess whether entry IA32e state is automatically saved",
        unknown_misc.Build() == NativeVmexitStatus::UnsupportedState && unknown_misc.update.count == 0);
    for (const u64 efer : {0ULL, 0x500ULL}) {
        UpdateFixture lma;
        lma.source.exit_controls = 0;
        lma.source.vmx_misc = 1U << 5;
        lma.frozen[kVmcsFieldEntryControls] = 0xC204;
        lma.hardware.capture.guest.Put(kVmcsFieldGuestEfer, efer);
        Check(state, "native VMX_MISC saves live LMA into entry IA32e control even when SAVE_EFER is disabled",
            lma.Build() == NativeVmexitStatus::Success &&
            lma.Has(kVmcsFieldEntryControls, efer == 0 ? 0xC004 : 0xC204) && !lma.ContainsField(kVmcsFieldGuestEfer));
    }
}

}  // namespace

void RunNativeVmexitContract(const fs::path& root, TestState& state) {
    for (const bool acknowledge : {false, true}) {
        ExitFixture external;
        external.source.exit_controls |= acknowledge ? 1U << 15 : 0;
        external.fields[kVmcsFieldExitReason] = 1;
        const u64 event = acknowledge ? 0x80000051U : 0x550051U;
        external.fields[kVmcsFieldVmExitIntrInfo] = event;
        external.fields.erase(kVmcsFieldVmExitInstructionLength);
        Check(state, "physical external IRQ exits retain the ACK vector and never borrow an instruction length",
            external.Capture() == NativeVmexitStatus::Success &&
            external.Has(kVmcsFieldVmExitIntrInfo, event) &&
            external.Has(kVmcsFieldGuestRip, external.fields[kVmcsFieldGuestRip], true) &&
            !external.ReadField(kVmcsFieldVmExitInstructionLength) &&
            !external.ReadField(kVmcsFieldVmExitIntrErrorCode));
    }
    CheckFailedEntry(state);
    CheckLiveState(state);
    CheckMetadata(state);
    CheckAddresses(state);
    CheckFailures(state);
    CheckArchitecturalEdges(state);
    CheckNmiWriteback(state);
    CheckPreemptionTimerCapture(state);
    CheckPreemptionTimerWriteback(state);
    CheckWriteback(state);
    const auto handler = ReadText(root / "src/vmx/vmx_exit.cpp", state);
    const auto backend = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    const auto owner = ReadText(root / "src/vmx/nested_vmx_internal.h", state);
    Check(state, "native pending02 route captures before ordinary01 reads any exit fields",
        ContainsInOrder(handler, {"AcquireFatalSnapshotCommitState(vcpu)",
            "CapturePendingNativeNestedExit(vcpu, Ctx)", "VmReadChecked(VM_EXIT_REASON"}));
    Check(state, "native exit uses checked physical VMREAD and VMPTRST into preallocated CPU storage",
        ContainsInOrder(backend, {"HvVmReadChecked(field, &value)", "HvVmPtrSt(&frame)",
            "ValidatePreparedNestedEntry", "CaptureNativeVmexit(source, entry.exit_capture)"}) &&
        Contains(owner, "knhv::NativeVmexitCapture exit_capture{};"));
}

}  // namespace knhv_tests
