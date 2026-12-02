#include "test_support.h"
#include "knhv_native_vmx_profile.h"
#include "../src/nested/nested_internal.h"

#include <cstring>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u64 kGeneration = 19;
constexpr u32 kCpu = 3;
constexpr u32 kHost64 = 1U << 9;
constexpr u32 kDefaults[] = {0x16U, 0x0401E172U, 0x36DFFU, 0x11FFU};

u64& Msr(NativeVmxMsrBank& bank, u32 msr) {
    return bank.values[msr - kNativeVmxMsrFirst];
}

NativeVmxMsrResult Query(const NativeVmxMsrBank& bank, u32 msr) {
    return QueryNativeVmxMsr(&bank, kGeneration, kCpu, msr, false, 0);
}

void SyncControls(NativeVmxMsrBank& bank) {
    const auto& sample = bank.capabilities;
    const VmxControlCapability* controls[] = {&sample.pin_controls,
        &sample.primary_controls, &sample.exit_controls, &sample.entry_controls};
    const bool true_controls = (sample.vmx_basic & kVmxBasicTrueControls) != 0;
    for (u32 index = 0; index < 4; ++index) {
        const auto& control = *controls[index];
        const u64 value = control.mandatory_one | (control.allowed_one << 32);
        Msr(bank, 0x481 + index) = value | kDefaults[index];
        if (true_controls) Msr(bank, 0x48D + index) = value;
    }
    Msr(bank, 0x48B) = sample.secondary_controls.mandatory_one |
        (sample.secondary_controls.allowed_one << 32);
    Msr(bank, 0x48C) = sample.ept_vpid_cap;
}

NativeVmxMsrBank RawBank(bool true_controls = true) {
    auto bank = BuildTestNativeVmxMsrBank(true_controls);
    auto& sample = bank.capabilities;
    sample.pin_controls.allowed_one = 0xFFFFFFFFULL;
    sample.primary_controls.allowed_one = 0xFFFFFFFFULL;
    sample.secondary_controls.allowed_one = 0xFFFFFFFFULL;
    sample.entry_controls.allowed_one = 0xFFFFFFFFULL;
    sample.exit_controls.allowed_one = 0xFFFFFFFFULL;
    sample.ept_vpid_cap = kVmxEptVpidCapKnownMask;
    sample.vmx_basic |= (1ULL << 49) | (1ULL << 54) | (1ULL << 56) |
        (1ULL << 58);
    Msr(bank, 0x480) = sample.vmx_basic;
    Msr(bank, 0x485) = 17ULL | (1ULL << 5) | (7ULL << 6) |
        (1ULL << 14) | (1ULL << 15) | (256ULL << 16) |
        (7ULL << 25) | (1ULL << 28) | (1ULL << 29) |
        (1ULL << 30) | (0x1234ULL << 32);
    SyncControls(bank);
    return bank;
}

bool Unchanged(const NativeVmxMsrBank& actual, const NativeVmxMsrBank& expected) {
    return std::memcmp(&actual, &expected, sizeof(actual)) == 0;
}

bool ReadProjected(void* context, u32 msr, u64& value) {
    const auto result = Query(*static_cast<const NativeVmxMsrBank*>(context), msr);
    value = result.value;
    return result.disposition == NativeVmxMsrDisposition::Value;
}

void CheckControlQueries(TestState& state) {
    for (const bool true_controls : {true, false}) {
        auto raw = RawBank(true_controls);
        const auto before = raw;
        NativeVmxMsrBank projected{};
        const bool built = BuildNativeNestedVmxProfile(raw, kGeneration, kCpu,
            projected);
        Check(state, "native nested projection produces a usable generation and CPU bound query bank",
            built && IsNativeVmxMsrBankUsable(&projected, kGeneration, kCpu));
        Check(state, "native nested projection never edits the physical capture",
            built && Unchanged(raw, before));
        const u32 masks[] = {kNativeNestedPinControlMask,
            kNativeNestedPrimaryControlMask, kNativeNestedExitControlMask,
            kNativeNestedEntryControlMask};
        bool pairs = built;
        for (u32 index = 0; index < 4; ++index) {
            const auto legacy = Query(projected, 0x481 + index);
            const u64 required = (true_controls ? 0U : kDefaults[index]) |
                (index == 2 ? kHost64 : 0U);
            pairs &= legacy.disposition == NativeVmxMsrDisposition::Value &&
                (legacy.value >> 32) == masks[index] &&
                static_cast<u32>(legacy.value) == (required | kDefaults[index]);
            const auto exact = Query(projected, 0x48D + index);
            pairs &= true_controls ?
                exact.disposition == NativeVmxMsrDisposition::Value &&
                    (exact.value >> 32) == masks[index] &&
                    static_cast<u32>(exact.value) == required :
                exact.disposition == NativeVmxMsrDisposition::GuestGp;
        }
        Check(state, "native nested legacy and true queries share implemented upper masks with coherent default one bits",
            pairs);
        Check(state, "native nested secondary capability hides unsupported controls and retains zero mandatory bits",
            built && Query(projected, 0x48B).disposition == NativeVmxMsrDisposition::Value &&
            Query(projected, 0x48B).value ==
                (static_cast<u64>(kNativeNestedSecondaryControlMask) << 32));
        Check(state, "native nested virtual host64 is mandatory without forcing IA32e guest mode",
            built && (projected.capabilities.exit_controls.mandatory_one & kHost64) != 0 &&
            (projected.capabilities.entry_controls.mandatory_one & kHost64) == 0);
        bool hidden = built;
        for (const u32 msr : {0x491U, 0x492U, 0x493U})
            hidden &= Query(projected, msr).disposition == NativeVmxMsrDisposition::GuestGp &&
                (projected.present & (1U << (msr - kNativeVmxMsrFirst))) == 0;
        Check(state, "native nested VMFUNC tertiary and secondary exit capability reads fault rather than exposing raw data",
            hidden && projected.capabilities.tertiary_controls.allowed_one == 0);
        NativeVmxMsrBank captured{};
        const NativeVmxMsrCaptureInput input{&projected.capabilities,
            &projected, ReadProjected, Query(projected, 0x485).value,
            kGeneration, kCpu, true};
        Check(state, "native nested projected MSR queries pass the architectural capture consistency checks",
            built && CollectNativeVmxMsrBank(input, captured) ==
                NativeVmxMsrCaptureStatus::Success &&
            IsNativeVmxMsrBankUsable(&captured, kGeneration, kCpu));
    }
    auto minimal = BuildTestNativeVmxMsrBank(false, false);
    minimal.capabilities.exit_controls.allowed_one |= kHost64;
    SyncControls(minimal);
    NativeVmxMsrBank projected{};
    bool absent = BuildNativeNestedVmxProfile(minimal, kGeneration, kCpu,
        projected);
    for (u32 msr = 0x48B; msr <= 0x493; ++msr)
        absent &= Query(projected, msr).disposition == NativeVmxMsrDisposition::GuestGp;
    Check(state, "native nested projection does not create absent secondary EPT true or optional MSRs",
        absent);
    constexpr u32 entry_cet = 1U << 20, exit_cet = 1U << 28;
    auto capable = RawBank();
    NativeVmxMsrBank offered{}, shared{};
    const bool with_cet = BuildNativeNestedVmxProfile(capable, kGeneration, kCpu, offered, true);
    const bool without_cet = BuildNativeNestedVmxProfile(capable, kGeneration, kCpu, shared, false);
    Check(state, "native nested projection offers the CET loads while the root switches CET state",
        with_cet && (offered.capabilities.entry_controls.allowed_one & entry_cet) != 0 &&
        (offered.capabilities.exit_controls.allowed_one & exit_cet) != 0);
    Check(state, "native nested projection hides the CET loads from L1 when the root leaves CET state shared",
        without_cet && IsNativeVmxMsrBankUsable(&shared, kGeneration, kCpu) &&
        shared.capabilities.entry_controls.allowed_one == (kNativeNestedEntryControlMask & ~entry_cet) &&
        shared.capabilities.exit_controls.allowed_one == (kNativeNestedExitControlMask & ~exit_cet) &&
        (Query(shared, 0x484).value >> 32) == (kNativeNestedEntryControlMask & ~entry_cet) &&
        (Query(shared, 0x490).value >> 32) == (kNativeNestedEntryControlMask & ~entry_cet) &&
        (Query(shared, 0x483).value >> 32) == (kNativeNestedExitControlMask & ~exit_cet) &&
        (Query(shared, 0x48F).value >> 32) == (kNativeNestedExitControlMask & ~exit_cet) &&
        shared.capabilities.pin_controls.allowed_one == offered.capabilities.pin_controls.allowed_one &&
        shared.capabilities.primary_controls.allowed_one == offered.capabilities.primary_controls.allowed_one &&
        shared.capabilities.secondary_controls.allowed_one == offered.capabilities.secondary_controls.allowed_one);
}

void CheckMetadataQueries(TestState& state) {
    auto raw = RawBank();
    raw.capabilities.vmx_basic = (raw.capabilities.vmx_basic & ~(0x1FFFULL << 32)) | (0x500ULL << 32);
    Msr(raw, 0x480) = raw.capabilities.vmx_basic;
    NativeVmxMsrBank projected{};
    const bool built = BuildNativeNestedVmxProfile(raw, kGeneration, kCpu,
        projected);
    const u64 basic = Query(projected, 0x480).value;
    Check(state, "native nested BASIC preserves region identity addressing memory type true controls and supported error code reporting",
        built && basic == ((raw.capabilities.vmx_basic &
            ~((1ULL << 49) | (1ULL << 58) | (0x1FFFULL << 32))) | (0x1000ULL << 32)) &&
        projected.capabilities.vmx_basic == basic);
    Check(state, "native nested BASIC reserves a full page for virtual VMCS persistence on small hardware regions",
        built && ((basic >> 32) & 0x1FFFU) == 4096);
    const u64 expected_misc = (1ULL << 5) | (4ULL << 16) |
        (7ULL << 25) | (1ULL << 30);
    Check(state, "native nested MISC exposes implemented LMA zero length list capacity and four CR3 targets",
        built && Query(projected, 0x485).value == expected_misc);
    Check(state, "native nested MISC does not claim nonactive entry PT SMM writable exit fields or timer behavior",
        built && (Query(projected, 0x485).value &
            (0x1FULL | (7ULL << 6) | (3ULL << 14) |
             (3ULL << 28) | (0xFFFFFFFFULL << 32))) == 0);
    const u64 unsupported = kVmxEptVpidCapEptFiveLevel |
        kVmxEptVpidCapHlatPrefixMask | kVmxEptVpidCapSupervisorShadowStack;
    Check(state, "native nested EPT query preserves direct hardware translations and invalidations without five level HLAT or shadow stack",
        built && Query(projected, 0x48C).value ==
            (raw.capabilities.ept_vpid_cap & ~unsupported) &&
        projected.capabilities.ept_vpid_cap == Query(projected, 0x48C).value);
    u32 maximum = 0;
    for (u32 field = 0; field < 0x8000U; field += 2) {
        if (nested_internal::FindFieldRule(field) != nullptr) {
            const u32 index = (field >> 1) & 0x1FFU;
            if (index > maximum) maximum = index;
        }
    }
    Check(state, "native nested VMCS ENUM reports the maximum encoding index of actual VMCS12 fields",
        built && Query(projected, 0x48A).value ==
            (static_cast<u64>(maximum) << 1) &&
        Query(projected, 0x48A).value != Query(raw, 0x48A).value);
    bool fixed = built;
    for (u32 msr = 0x486; msr <= 0x489; ++msr)
        fixed &= Query(projected, msr).value == Query(raw, msr).value;
    Check(state, "native nested fixed CR masks and locked feature control retain physical requirements",
        fixed && Query(projected, 0x3A).value == Query(raw, 0x3A).value);
    raw = RawBank();
    raw.capabilities.pin_controls.allowed_one &= ~(1ULL << 5);
    SyncControls(raw);
    Check(state, "native nested projection intersects physical support instead of adding every implemented control",
        BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
        (projected.capabilities.pin_controls.allowed_one & (1U << 5)) == 0);
}

void CheckMiscBoundaries(TestState& state) {
    bool cr3_counts = true;
    for (const u32 count : {0U, 1U, 4U, 256U}) {
        auto raw = RawBank();
        Msr(raw, 0x485) = (1ULL << 5) | (static_cast<u64>(count) << 16);
        NativeVmxMsrBank projected{};
        cr3_counts &= BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
            ((Query(projected, 0x485).value >> 16) & 0x1FFU) ==
                (count < 4 ? count : 4U);
    }
    Check(state, "native nested MISC CR3 target count never exceeds physical support or four stored targets",
        cr3_counts);
    bool lists = true;
    for (u32 multiplier = 0; multiplier < 8; ++multiplier) {
        auto raw = RawBank();
        Msr(raw, 0x485) = (1ULL << 5) | (static_cast<u64>(multiplier) << 25);
        NativeVmxMsrBank projected{};
        lists &= BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
            ((Query(projected, 0x485).value >> 25) & 7U) == multiplier;
    }
    Check(state, "native nested MISC preserves physical MSR list bounds through the allocated 4096 entry capacity",
        lists);
    auto raw = RawBank();
    Msr(raw, 0x485) = 1ULL << 5;
    NativeVmxMsrBank projected{};
    Check(state, "native nested zero length event injection is not advertised when absent in hardware",
        BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
        (Query(projected, 0x485).value & (1ULL << 30)) == 0);
    raw = RawBank();
    raw.capabilities.secondary_controls.allowed_one &= ~(1ULL << 7);
    SyncControls(raw);
    Msr(raw, 0x485) = 0;
    Check(state, "native nested projection does not invent save LMA behavior when absent in the source",
        BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
        (Query(projected, 0x485).value & (1ULL << 5)) == 0);
}

void CheckFailures(TestState& state) {
    auto raw = RawBank();
    NativeVmxMsrBank projected = raw;
    Check(state, "native nested projection rejects a stale capability generation and clears a separate output",
        !BuildNativeNestedVmxProfile(raw, kGeneration + 1, kCpu, projected) &&
        !IsNativeVmxMsrBankUsable(&projected, kGeneration, kCpu) &&
        projected.present == 0 && !projected.data_ready);
    projected = raw;
    Check(state, "native nested projection rejects the wrong CPU without leaving a queryable output",
        !BuildNativeNestedVmxProfile(raw, kGeneration, kCpu + 1, projected) &&
        !projected.data_ready && projected.present == 0);
    raw = RawBank();
    raw.data_ready = false;
    Check(state, "native nested projection requires a successfully captured physical bank",
        !BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
        !projected.data_ready);
    raw = RawBank();
    const auto before = raw;
    Check(state, "native nested projection rejects source destination aliasing without modifying raw capture",
        !BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, raw) &&
        Unchanged(raw, before));
    bool mandatory = true;
    for (u32 kind = 0; kind < 5; ++kind) {
        raw = RawBank();
        VmxControlCapability* controls[] = {&raw.capabilities.pin_controls,
            &raw.capabilities.primary_controls, &raw.capabilities.secondary_controls,
            &raw.capabilities.entry_controls, &raw.capabilities.exit_controls};
        constexpr u32 unsupported[] = {1U << 6, 1U << 17, 1U,
            1U << 22, 1U << 31};
        controls[kind]->mandatory_one |= unsupported[kind];
        SyncControls(raw);
        projected = before;
        mandatory &= !BuildNativeNestedVmxProfile(raw, kGeneration, kCpu,
            projected) && !projected.data_ready && projected.present == 0;
    }
    Check(state, "native nested unsupported mandatory controls reject projection instead of being silently cleared",
        mandatory);
    raw = RawBank();
    raw.capabilities.exit_controls.allowed_one &= ~static_cast<u64>(kHost64);
    SyncControls(raw);
    Check(state, "native nested host64 requirement cannot be invented on a CPU that disallows it",
        !BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
        !projected.data_ready);
    raw = RawBank();
    raw.capabilities.pin_controls.mandatory_one = 1U << 3;
    raw.capabilities.primary_controls.mandatory_one = 1U << 28;
    raw.capabilities.entry_controls.mandatory_one = 1U << 14;
    raw.capabilities.exit_controls.mandatory_one = 1U << 19;
    SyncControls(raw);
    Check(state, "native nested supported physical mandatory controls remain mandatory in projected queries",
        BuildNativeNestedVmxProfile(raw, kGeneration, kCpu, projected) &&
        projected.capabilities.pin_controls.mandatory_one == (1U << 3) &&
        projected.capabilities.primary_controls.mandatory_one == (1U << 28) &&
        projected.capabilities.entry_controls.mandatory_one == (1U << 14) &&
        projected.capabilities.exit_controls.mandatory_one == ((1U << 19) | kHost64));
}

}  // namespace

void RunNativeVmxProfileContract(TestState& state) {
    CheckControlQueries(state);
    CheckMetadataQueries(state);
    CheckMiscBoundaries(state);
    CheckFailures(state);
}

}  // namespace knhv_tests
