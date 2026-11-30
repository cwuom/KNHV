#include "test_support.h"
#include "knhv_native_entry_event.h"
#include "knhv_native_vmx_profile.h"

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

bool BindEventProfile(Fixture& fixture, NativeVmxMsrBank& projected) {
    auto raw = BuildTestNativeVmxMsrBank();
    raw.capabilities.exit_controls.allowed_one |= 1U << 9;
    raw.capabilities.primary_controls.allowed_one |= 1U << 27;
    raw.capabilities.vmx_basic |= (1ULL << 56) | (1ULL << 58);
    fixture.caps = raw.capabilities;
    fixture.input.vmx_misc = raw.values[0x485 - kNativeVmxMsrFirst];
    fixture.input.virtual_vmx_msrs = &projected;
    return BuildNativeNestedVmxProfile(raw, raw.capabilities.generation,
        raw.capabilities.logical_index, projected);
}

void CheckVirtualEventContract(TestState& state) {
    Fixture nested;
    NativeVmxMsrBank projected{};
    const bool bound = BindEventProfile(nested, projected);
    nested.fields[kVmcsFieldVmentryIntrInfo] |= kNested;
    Check(state, "native entry BASIC58 hidden by the virtual profile rejects nested exception metadata supported by raw hardware",
        bound && nested.Check() == NativeVmcs02Status::InvalidControl &&
        nested.plan.failure_field == kVmcsFieldVmentryIntrInfo && nested.plan.info == 0);
    Fixture code;
    NativeVmxMsrBank code_profile{};
    const bool code_bound = BindEventProfile(code, code_profile);
    code_profile.capabilities.vmx_basic &= ~(1ULL << 56);
    code_profile.values[0x480 - kNativeVmxMsrFirst] &= ~(1ULL << 56);
    code.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x300 | 13;
    Check(state, "native entry virtual BASIC56 requires a GP error payload even when the physical CPU permits omission",
        code_bound && code.Check() == NativeVmcs02Status::InvalidControl &&
        code.plan.failure_field == kVmcsFieldVmentryIntrInfo);
    Fixture zero;
    NativeVmxMsrBank zero_profile{};
    const bool zero_bound = BindEventProfile(zero, zero_profile);
    zero_profile.values[0x485 - kNativeVmxMsrFirst] = 0;
    zero.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x400 | 0x80;
    zero.fields[kVmcsFieldVmentryInstructionLength] = 0;
    Check(state, "native entry virtual MISC30 rejects hidden zero length events despite raw support",
        zero_bound && zero.Check() == NativeVmcs02Status::InvalidControl &&
        zero.plan.failure_field == kVmcsFieldVmentryInstructionLength);
    Fixture mtf;
    NativeVmxMsrBank mtf_profile{};
    const bool mtf_bound = BindEventProfile(mtf, mtf_profile);
    mtf_profile.capabilities.primary_controls.allowed_one &= ~(1ULL << 27);
    mtf_profile.values[0x482 - kNativeVmxMsrFirst] &= ~(1ULL << (32 + 27));
    mtf_profile.values[0x48E - kNativeVmxMsrFirst] &= ~(1ULL << (32 + 27));
    mtf.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x700;
    Check(state, "native entry virtual MTF capability bounds pending MTF metadata independently of physical support",
        mtf_bound && mtf.Check() == NativeVmcs02Status::InvalidControl &&
        mtf.plan.failure_field == kVmcsFieldVmentryIntrInfo);
    bool invalid_binding = true;
    for (u32 damage = 0; damage < 3; ++damage) {
        Fixture fixture;
        NativeVmxMsrBank profile{};
        invalid_binding &= BindEventProfile(fixture, profile);
        if (damage == 0) ++profile.capabilities.generation;
        if (damage == 1) ++profile.capabilities.logical_index;
        if (damage == 2) profile.data_ready = false;
        invalid_binding &= fixture.Check() == NativeVmcs02Status::InvalidBinding &&
            fixture.plan.info == 0 && fixture.plan.error_code == 0;
    }
    Check(state, "native standalone event validation rejects stale foreign and unavailable virtual banks",
        invalid_binding);
    Fixture valid;
    NativeVmxMsrBank valid_profile{};
    const bool valid_bound = BindEventProfile(valid, valid_profile);
    valid.fields[kVmcsFieldVmentryIntrInfo] = kValid | 0x300 | 6;
    Check(state, "native event metadata permitted by both virtual and physical capabilities remains unchanged",
        valid_bound && valid.Check() == NativeVmcs02Status::Success &&
        valid.plan.info == (kValid | 0x300 | 6));
    Fixture raw;
    raw.caps.vmx_basic = 1ULL << 58;
    raw.fields[kVmcsFieldVmentryIntrInfo] |= kNested;
    Check(state, "native null virtual event profile preserves the existing physical template behavior",
        raw.Check() == NativeVmcs02Status::Success && (raw.plan.info & kNested) != 0);
}

}  // namespace

void RunNativeEntryEventContract(const fs::path& root, TestState& state) {
    CheckTypes(state);
    CheckCapabilities(state);
    CheckFailures(state);
    CheckVirtualEventContract(state);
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
