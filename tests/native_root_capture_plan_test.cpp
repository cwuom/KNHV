#include "test_support.h"
#include "knhv_native_nested_runtime.h"

#include <array>
#include <map>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;

constexpr u32 kRootPin = (1U << 3) | (1U << 5);
constexpr u32 kRootPrimary = (1U << 28) | (1U << 31);
constexpr u32 kRootSecondary = (1U << 3) | (1U << 12) | (1U << 20) | (1U << 26);
constexpr u32 kRootEntry = (1U << 2) | (1U << 9) | (1U << 14) | (1U << 15) | (1U << 20);
constexpr u32 kRootExit = (1U << 2) | (1U << 9) | (0xFU << 18) | (1U << 28);
constexpr u64 kHostCr4 = (1ULL << 5) | (1ULL << 7) | (3ULL << 9) | (1ULL << 13) | (1ULL << 18);
constexpr u64 kGuestCr4 = kHostCr4 | (1ULL << 23);
constexpr u64 kGuestLiveSsp = 0xFFFF800000801000ULL;
constexpr u64 kPl0Ssp = 0xFFFF800000902000ULL;
constexpr u64 kRootBitmap = 0x30000, kMergedBitmap = 0x40000;
constexpr std::array kOptionalFields{
    kVmcsFieldSecondaryControls, kVmcsFieldXssExitingBitmap,
    kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable,
    kVmcsFieldHostSCet, kVmcsFieldHostSsp, kVmcsFieldHostInterruptSspTable};

struct Reader {
    std::map<u32, u64> fields;
    std::vector<u32> reads;

    bool ReadField(u32 field, u64& value) {
        reads.push_back(field);
        const auto found = fields.find(field);
        if (found == fields.end()) return false;
        value = found->second;
        return true;
    }
};

void SyncControls(NativeVmxMsrBank& bank) {
    const auto& caps = bank.capabilities;
    const VmxControlCapability* controls[] = {&caps.pin_controls, &caps.primary_controls,
        &caps.exit_controls, &caps.entry_controls};
    constexpr u32 defaults[] = {0x16U, 0x0401E172U, 0x36DFFU, 0x11FFU};
    for (u32 index = 0; index < 4; ++index) {
        const u64 pair = controls[index]->mandatory_one | (controls[index]->allowed_one << 32);
        bank.values[0x481 + index - kNativeVmxMsrFirst] = pair | defaults[index];
        bank.values[0x48D + index - kNativeVmxMsrFirst] = pair;
    }
    bank.values[0x48B - kNativeVmxMsrFirst] = caps.secondary_controls.mandatory_one |
        (caps.secondary_controls.allowed_one << 32);
}

struct Fixture {
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    Reader reader;
    u64 pl0_ssp = kPl0Ssp;

    Fixture() {
        auto& caps = bank.capabilities;
        caps.pin_controls.allowed_one |= kRootPin;
        caps.primary_controls.allowed_one |= kRootPrimary | (1U << 3) | (1U << 22);
        caps.secondary_controls.allowed_one |= kRootSecondary;
        caps.entry_controls.allowed_one |= kRootEntry;
        caps.exit_controls.allowed_one |= kRootExit;
        SyncControls(bank);
        auto& fields = reader.fields;
        for (const auto field : native_vmcs_state_detail::kCoreFields) fields[field] = 0;
        fields[kVmcsFieldPinControls] = kRootPin;
        fields[kVmcsFieldPrimaryControls] = kRootPrimary;
        fields[kVmcsFieldSecondaryControls] = kRootSecondary;
        fields[kVmcsFieldEntryControls] = kRootEntry;
        fields[kVmcsFieldExitControls] = kRootExit;
        fields[kVmcsFieldXssExitingBitmap] = 0;
        fields[kVmcsFieldExceptionBitmap] = 1U << 8;
        fields[kVmcsFieldMsrBitmap] = kRootBitmap;
        fields[kVmcsFieldGuestVmcsLinkPointer] = ~u64{0};
        fields[kVmcsFieldGuestCr0] = fields[kVmcsFieldHostCr0] = 0x80010033;
        fields[kVmcsFieldGuestCr3] = 0x12000;
        fields[kVmcsFieldHostCr3] = 0x22000;
        fields[kVmcsFieldGuestCr4] = kGuestCr4;
        fields[kVmcsFieldHostCr4] = kHostCr4;
        fields[kVmcsFieldCr4GuestHostMask] = 1U << 13;
        fields[kVmcsFieldCr4ReadShadow] = kGuestCr4 & ~(1ULL << 13);
        fields[kVmcsFieldGuestPat] = fields[kVmcsFieldHostPat] = 0x0007040600070406ULL;
        fields[kVmcsFieldGuestEfer] = fields[kVmcsFieldHostEfer] = 0xD01;
        fields[kVmcsFieldGuestDr7] = 0x400;
        fields[kVmcsFieldGuestRflags] = 2;
        fields[kVmcsFieldGuestRip] = 0xFFFFF80000123400ULL;
        fields[kVmcsFieldGuestRsp] = 0xFFFFB00000104000ULL;
        fields[kVmcsFieldHostRip] = 0xFFFFF80000200000ULL;
        fields[kVmcsFieldHostRsp] = 0xFFFFB00000208000ULL;
        fields[kVmcsFieldGuestSCet] = fields[kVmcsFieldHostSCet] = 0;
        fields[kVmcsFieldGuestSsp] = kGuestLiveSsp;
        fields[kVmcsFieldGuestInterruptSspTable] = 0xFFFF800000A00000ULL;
        fields[kVmcsFieldHostSsp] = fields[kVmcsFieldHostInterruptSspTable] = 0;
        Segments();
    }

    void Segments() {
        auto& fields = reader.fields;
        for (u32 segment = 0; segment < 6; ++segment) {
            const bool code = segment == 1;
            fields[kVmcsFieldGuestEsSelector + segment * 2] = code ? 0x10 : 0x18;
            fields[kVmcsFieldHostEsSelector + segment * 2] = code ? 0x10 : 0x18;
            fields[kVmcsFieldGuestEsLimit + segment * 2] = 0xFFFFFFFFU;
            fields[kVmcsFieldGuestEsArBytes + segment * 2] = code ? 0xA09B : 0xC093;
        }
        fields[kVmcsFieldGuestLdtrArBytes] = 0x10000;
        fields[kVmcsFieldGuestTrSelector] = fields[kVmcsFieldHostTrSelector] = 0x40;
        fields[kVmcsFieldGuestTrBase] = fields[kVmcsFieldHostTrBase] = 0xFFFF800000B00000ULL;
        fields[kVmcsFieldGuestTrLimit] = 0x67;
        fields[kVmcsFieldGuestTrArBytes] = 0x8B;
        fields[kVmcsFieldGuestGdtrBase] = fields[kVmcsFieldHostGdtrBase] = 0xFFFF800000C00000ULL;
        fields[kVmcsFieldGuestIdtrBase] = fields[kVmcsFieldHostIdtrBase] = 0xFFFF800000D00000ULL;
        fields[kVmcsFieldGuestGdtrLimit] = 0x7F;
        fields[kVmcsFieldGuestIdtrLimit] = 0xFFF;
        fields[kVmcsFieldGuestGsBase] = fields[kVmcsFieldHostGsBase] = 0xFFFF800000E00000ULL;
        fields[kVmcsFieldGuestSysenterCs] = fields[kVmcsFieldHostSysenterCs] = 0x10;
        fields[kVmcsFieldGuestSysenterEsp] = fields[kVmcsFieldHostSysenterEsp] = 0xFFFFB00000300000ULL;
        fields[kVmcsFieldGuestSysenterEip] = fields[kVmcsFieldHostSysenterEip] = 0xFFFFF80000300000ULL;
    }

    NativeVmcs02Input Input() const {
        return {&bank.capabilities, nullptr, nullptr, kMergedBitmap, 48,
            bank.values[0x485 - kNativeVmxMsrFirst], true};
    }
};

struct Pipeline {
    native_vmcs_state_detail::StateImage captured{};
    NativeVmcsStateResult capture{};
    NativeVmcsImage source{};
    NativeVmcs02Plan plan{};
    NativeVmcs02Status status = NativeVmcs02Status::SourceReadFailed;
    bool captured_ok = false, planned = false;

    void Run(Fixture& fixture) {
        captured_ok = native_vmcs_state_detail::CaptureState(fixture.reader, captured, capture);
        if (!captured_ok) return;
        // use the same capture-to-image conversion as the kernel's CaptureSource
        for (u32 index = 0; index < capture.captured_fields; ++index) {
            if (!source.Put(captured.fields[index], captured.values[index])) return;
        }
        planned = true;
        status = BuildNativeNestedRootPlan(source, fixture.Input(), plan);
    }
};

u64 Value(const NativeVmcsImage& image, u32 field) {
    u64 value = ~u64{0};
    image.Get(field, value);
    return value;
}

void CheckRootShape(TestState& state) {
    Fixture fixture;
    const auto original = fixture.reader.fields;
    Pipeline pipeline;
    pipeline.Run(fixture);
    Check(state, "root capture uses a valid captured physical capability bank",
        IsNativeVmxMsrBankUsable(&fixture.bank, fixture.bank.capabilities.generation,
            fixture.bank.capabilities.logical_index));
    Check(state, "real root capture includes secondary XSAVES and all six paired CET fields",
        pipeline.captured_ok && pipeline.capture.captured_fields == native_vmcs_state_detail::kCoreFieldCount + 8 &&
        pipeline.source.count == pipeline.capture.captured_fields &&
        fixture.reader.reads.size() == pipeline.capture.captured_fields);
    Check(state, "the captured CET and XSAVES root image reaches the actual root planner",
        pipeline.planned && pipeline.status == NativeVmcs02Status::Success && pipeline.plan.image.count != 0);
    Check(state, "root planning preserves NMI and instruction controls from the captured hardware shape",
        Value(pipeline.plan.image, kVmcsFieldPinControls) == kRootPin &&
        Value(pipeline.plan.image, kVmcsFieldPrimaryControls) == kRootPrimary &&
        Value(pipeline.plan.image, kVmcsFieldSecondaryControls) == kRootSecondary &&
        Value(pipeline.plan.image, kVmcsFieldEntryControls) == kRootEntry &&
        Value(pipeline.plan.image, kVmcsFieldExitControls) == kRootExit);
    Check(state, "root planning keeps guest CET separate from the independent inactive root state",
        Value(pipeline.plan.image, kVmcsFieldGuestCr4) == kGuestCr4 &&
        Value(pipeline.plan.image, kVmcsFieldHostCr4) == kHostCr4 &&
        Value(pipeline.plan.image, kVmcsFieldGuestSsp) == kGuestLiveSsp &&
        Value(pipeline.plan.image, kVmcsFieldGuestSsp) != fixture.pl0_ssp &&
        Value(pipeline.plan.image, kVmcsFieldHostSsp) == 0 &&
        Value(pipeline.plan.image, kVmcsFieldGuestInterruptSspTable) == original.at(kVmcsFieldGuestInterruptSspTable) &&
        Value(pipeline.plan.image, kVmcsFieldHostInterruptSspTable) == 0);
    Check(state, "root planning preserves the zero XSS exit bitmap while selecting the owned merged MSR bitmap",
        Value(pipeline.plan.image, kVmcsFieldXssExitingBitmap) == 0 &&
        Value(pipeline.source, kVmcsFieldMsrBitmap) == kRootBitmap &&
        Value(pipeline.plan.image, kVmcsFieldMsrBitmap) == kMergedBitmap);
    Check(state, "capture and root planning leave the source fields and separate PL0 model state unchanged",
        fixture.reader.fields == original && fixture.pl0_ssp == kPl0Ssp);
}

void CheckMissingFields(TestState& state) {
    for (const auto field : kOptionalFields) {
        Fixture fixture;
        fixture.reader.fields.erase(field);
        Pipeline pipeline;
        pipeline.Run(fixture);
        Check(state, "a missing enabled root field stops capture before any plan can be built",
            !pipeline.captured_ok && pipeline.capture.failure_field == field &&
            pipeline.capture.switch_result.failure == NativeVmcsSwitchStep::ReadSourceField &&
            !pipeline.planned && pipeline.source.count == 0 && pipeline.plan.image.count == 0 &&
            fixture.reader.reads.back() == field, std::to_string(field));
    }
    Fixture fixture;
    Pipeline complete;
    complete.Run(fixture);
    for (const auto missing : kOptionalFields) {
        NativeVmcsImage incomplete{};
        bool copied = complete.captured_ok;
        for (u32 index = 0; index < complete.source.count; ++index) {
            const auto& field = complete.source.fields[index];
            if (field.field != missing) copied &= incomplete.Put(field.field, field.value);
        }
        NativeVmcs02Plan plan{};
        const auto status = BuildNativeNestedRootPlan(incomplete, fixture.Input(), plan);
        Check(state, "root planning refuses a captured image that loses one enabled optional field",
            copied && status == NativeVmcs02Status::SourceReadFailed && plan.failure_field == missing &&
            plan.image.count == 0, std::to_string(missing));
    }
}

void CheckPendingEventAndPolicies(TestState& state) {
    Fixture pending;
    pending.reader.fields[kVmcsFieldVmentryIntrInfo] = 0x80000202U;
    Pipeline event;
    event.Run(pending);
    Check(state, "root planning normalizes its private event template without consuming a captured pending NMI",
        event.status == NativeVmcs02Status::Success && Value(event.source, kVmcsFieldVmentryIntrInfo) == 0x80000202U &&
        Value(event.plan.image, kVmcsFieldVmentryIntrInfo) == 0 &&
        pending.reader.fields.at(kVmcsFieldVmentryIntrInfo) == 0x80000202U);
    Fixture translated;
    translated.reader.fields[kVmcsFieldSecondaryControls] |= 1U << 1;
    Pipeline ept;
    ept.Run(translated);
    Check(state, "a captured CET and XSAVES root with EPT still fails the direct root translation gate",
        ept.captured_ok && ept.status == NativeVmcs02Status::UnsupportedControl &&
        ept.plan.failure_field == kVmcsFieldSecondaryControls && ept.plan.image.count == 0);
    Fixture clock;
    clock.reader.fields[kVmcsFieldPrimaryControls] |= 1U << 3;
    clock.reader.fields[kVmcsFieldTscOffset] = 1;
    Pipeline shifted;
    shifted.Run(clock);
    Check(state, "a captured CET and XSAVES root with a shifted clock still fails admission",
        shifted.captured_ok && shifted.status == NativeVmcs02Status::UnsupportedControl &&
        shifted.plan.image.count == 0);
}
}  // namespace

void RunNativeRootCapturePlanContract(TestState& state) {
    CheckRootShape(state);
    CheckMissingFields(state);
    CheckPendingEventAndPolicies(state);
}
}  // namespace knhv_tests
