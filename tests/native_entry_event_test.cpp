#include "test_support.h"
#include "knhv_native_entry_event.h"

#include <map>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u32 kValid = 1U << 31, kError = 1U << 11, kNested = 1U << 13;

struct Fixture {
    VmxCapabilitySample caps{};
    std::map<u32, u64> fields;
    std::vector<u32> reads;
    NativeVmcs02Input input{&caps, this, Read, 0, 48};
    NativeEntryEventPlan plan{};

    Fixture() {
        caps.primary_controls.allowed_one = 1U << 27;
        fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x300 | kError | 13;
        fields[kVmcsFieldVmentryExceptionErrorCode] = 0xBEEF;
        fields[kVmcsFieldVmentryInstructionLength] = 3;
        fields[kVmcsFieldGuestCr0] = 1;
        fields[kVmcsFieldGuestCr4] = 0;
        input.vmx_misc_known = true;
    }
    static bool Read(void* context, u32 field, u64& value) {
        auto& fixture = *static_cast<Fixture*>(context);
        fixture.reads.push_back(field);
        const auto found = fixture.fields.find(field);
        if (found == fixture.fields.end()) return false;
        value = found->second;
        return true;
    }
    NativeVmcs02Status Check(u32 secondary = 0) { return ValidateNativeEntryEvent(input, secondary, plan); }
};

void CheckTypes(TestState& state) {
    Fixture gp;
    Check(state, "native entry controls accept an explicit GP code without reading an irrelevant instruction length",
        gp.Check() == NativeVmcs02Status::Success && gp.plan.info == (kValid | 0xB00 | 13) &&
        gp.plan.error_code == 0xBEEF && gp.plan.instruction_length == 0 && gp.reads.size() == 2);
    Fixture inactive;
    inactive.fields.clear();
    inactive.fields[kVmcsFieldVmentryIntrInfo] = 0x7FFFFFFF;
    Check(state, "native inactive event ignores reserved type error and instruction fields entirely",
        inactive.Check() == NativeVmcs02Status::Success && inactive.plan.info == 0x7FFFFFFF &&
        inactive.plan.error_code == 0 && inactive.plan.instruction_length == 0 && inactive.reads.size() == 1);
    bool rejected = true;
    for (const u32 info : {kValid | 0x100U, kValid | 0x200U | 3U, kValid | 0x300U | 32U,
                          kValid | 0x1000U, kValid | 0x4000U, kValid | 0x400U | kError,
                          kValid | 0x300U | 13U, kValid | 0x300U | kError | 6U}) {
        Fixture fixture;
        fixture.fields[kVmcsFieldVmentryIntrInfo] = info;
        rejected &= fixture.Check() == NativeVmcs02Status::InvalidControl &&
            fixture.plan.failure_field == kVmcsFieldVmentryIntrInfo;
    }
    Check(state, "native invalid event type vector reserved bits and error delivery are control failures", rejected);
    bool accepted = true;
    for (const u32 info : {kValid | 0xFFU, kValid | 0x202U, kValid | 0x306U,
                          kValid | 0x4FFU, kValid | 0x5FFU, kValid | 0x6FFU}) {
        Fixture fixture;
        fixture.fields[kVmcsFieldVmentryIntrInfo] = info;
        accepted &= fixture.Check() == NativeVmcs02Status::Success;
    }
    Check(state, "native event controls preserve all documented software vectors rather than assuming natural exception sources", accepted);
    Fixture mtf;
    mtf.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x700;
    Check(state, "native pending MTF injection depends on capability support rather than an enabled MTF control",
        mtf.Check() == NativeVmcs02Status::Success && mtf.reads.size() == 1);
    mtf.caps.primary_controls.allowed_one = 0;
    Check(state, "native pending MTF injection is invalid when the processor lacks MTF support",
        mtf.Check() == NativeVmcs02Status::InvalidControl);
}

void CheckCapabilities(TestState& state) {
    bool optional_codes = true;
    for (const u32 vector : {6U, 13U, 21U}) {
        for (const u32 error : {0U, kError}) {
            Fixture fixture;
            fixture.caps.vmx_basic = 1ULL << 56;
            fixture.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x300 | error | vector;
            optional_codes &= fixture.Check() == NativeVmcs02Status::Success &&
                fixture.plan.error_code == (error == 0 ? 0U : 0xBEEFU);
        }
    }
    Check(state, "native BASIC56 permits optional hardware exception codes while retaining their width checks", optional_codes);
    Fixture nested;
    nested.fields[kVmcsFieldVmentryIntrInfo] |= kNested;
    Check(state, "native nested exception delivery requires BASIC58 support",
        nested.Check() == NativeVmcs02Status::InvalidControl);
    nested.caps.vmx_basic = 1ULL << 58;
    Check(state, "native supported nested exception flag survives unchanged in the physical plan",
        nested.Check() == NativeVmcs02Status::Success && (nested.plan.info & kNested) != 0);
    nested.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x400 | kNested;
    Check(state, "native BASIC58 does not authorize a nested flag on non exception event types",
        nested.Check() == NativeVmcs02Status::InvalidControl);
    bool lengths = true;
    for (const u32 length : {0U, 1U, 15U, 16U}) {
        for (const bool zero_supported : {false, true}) {
            Fixture fixture;
            fixture.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x400 | 0x80;
            fixture.fields[kVmcsFieldVmentryInstructionLength] = length;
            fixture.fields.erase(kVmcsFieldVmentryExceptionErrorCode);
            fixture.input.vmx_misc = zero_supported ? 1ULL << 30 : 0;
            const bool valid = length <= 15 && (length != 0 || zero_supported);
            lengths &= fixture.Check() == (valid ? NativeVmcs02Status::Success : NativeVmcs02Status::InvalidControl);
        }
    }
    Check(state, "native software event lengths use the cached MISC30 zero length capability", lengths);
    Fixture unknown;
    unknown.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x400 | 0x80;
    unknown.fields[kVmcsFieldVmentryInstructionLength] = 0;
    unknown.input.vmx_misc_known = false;
    Check(state, "native unknown zero length capability is not fabricated into a virtual control error",
        unknown.Check() == NativeVmcs02Status::CapabilitiesUnavailable);
}

void CheckFailures(TestState& state) {
    Fixture absent;
    absent.fields.erase(kVmcsFieldVmentryIntrInfo);
    Check(state, "native missing entry info is a source failure and preserves the failing field",
        absent.Check() == NativeVmcs02Status::SourceReadFailed && absent.plan.failure_field == kVmcsFieldVmentryIntrInfo);
    Fixture code;
    code.fields[kVmcsFieldVmentryExceptionErrorCode] = 0x10000;
    Check(state, "native error code upper bits are rejected before hardware entry",
        code.Check() == NativeVmcs02Status::InvalidControl && code.plan.failure_field == kVmcsFieldVmentryExceptionErrorCode);
    code.fields.erase(kVmcsFieldVmentryExceptionErrorCode);
    Check(state, "native a required missing error code remains a source failure rather than a guest VMfail",
        code.Check() == NativeVmcs02Status::SourceReadFailed);
    Fixture no_reader;
    no_reader.input.read12 = nullptr;
    Check(state, "native absent event callbacks cannot authorize any physical event fields",
        no_reader.Check() == NativeVmcs02Status::InvalidInput && no_reader.plan.info == 0);
    Fixture real;
    real.fields[kVmcsFieldGuestCr0] = 0;
    real.fields[kVmcsFieldVmentryIntrInfo] &= ~kError;
    Check(state, "native unrestricted real mode suppresses error delivery without rejecting guest state as a control error",
        real.Check(1U << 7) == NativeVmcs02Status::Success);
    real.fields[kVmcsFieldVmentryIntrInfo] |= kError;
    real.caps.vmx_basic = 1ULL << 56;
    Check(state, "native unrestricted real mode forbids an exception error code even with BASIC56",
        real.Check(1U << 7) == NativeVmcs02Status::InvalidControl);
    Fixture df;
    df.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0xB08;
    df.fields[kVmcsFieldVmentryExceptionErrorCode] = 0xFFFF;
    Check(state, "native entry control checks do not invent a zero payload requirement for an injected double fault",
        df.Check() == NativeVmcs02Status::Success && df.plan.error_code == 0xFFFF);
    Fixture fred;
    fred.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x701;
    Check(state, "native other event SYSCALL requires the virtual FRED mode bit",
        fred.Check() == NativeVmcs02Status::InvalidControl);
    fred.fields[kVmcsFieldGuestCr4] = 1ULL << 32;
    Check(state, "native architecturally valid FRED injection is distinct from an unimplemented state binding",
        fred.Check() == NativeVmcs02Status::UnsupportedControl && fred.plan.info == 0);
    fred.fields[kVmcsFieldVmentryInstructionLength] = 16;
    Check(state, "native FRED event length errors remain independently provable control failures",
        fred.Check() == NativeVmcs02Status::InvalidControl && fred.plan.failure_field == kVmcsFieldVmentryInstructionLength);
    Fixture reused;
    const bool first = reused.Check() == NativeVmcs02Status::Success && reused.plan.error_code == 0xBEEF;
    reused.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x100;
    Check(state, "native a failed replacement event cannot retain a previously validated injection payload",
        first && reused.Check() == NativeVmcs02Status::InvalidControl && reused.plan.info == 0 &&
        reused.plan.error_code == 0 && reused.plan.instruction_length == 0);
}

}  // namespace

void RunNativeEntryEventContract(const fs::path& root, TestState& state) {
    CheckTypes(state);
    CheckCapabilities(state);
    CheckFailures(state);
    const auto backend = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    const auto builder = ReadText(root / "src/nested/native_vmcs02.cpp", state);
    Check(state, "native entry event capabilities use the existing per CPU generation checked MISC snapshot",
        Contains(backend, "bits, host.vmx_misc, host.vmx_misc_known}") &&
        Contains(backend, "host.generation != vcpu.NestedCapabilitySample.generation") &&
        Contains(backend, "host.logical_index != vcpu.NestedCapabilitySample.logical_index") &&
        !Contains(backend, "__readmsr("));
    Check(state, "native entry programming uses the validated event values before building a physical image",
        Contains(builder, "builder.Controls() && builder.Event() && builder.Core()") &&
        Contains(builder, "Put(field, event.info)") && Contains(builder, "Put(field, event.error_code)") &&
        Contains(builder, "Put(field, event.instruction_length)"));
}

}  // namespace knhv_tests
