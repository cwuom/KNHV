#include "test_support.h"
#include "knhv_native_vmcs02.h"
#include "knhv_native_host12.h"
#include "knhv_nested_entry.h"
#include "knhv_native_vmx_profile.h"
#include "knhv_native_vmexit.h"
#include "knhv_native_reflection.h"
#include "nested_test_fixture.h"
#include "../src/nested/nested_internal.h"

#include <map>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u64 kVmcs01 = 0x1000, kVmcs02 = 0x2000;
constexpr u64 kPat01 = 0x0606060606060606ULL;

struct Vmcs02Fixture {
    NativeVmcsImage source{};
    std::map<u32, u64> l1;
    VmxCapabilitySample caps{};
    NativeVmcs02Input input{};
    NativeVmcs02Plan plan{};

    Vmcs02Fixture() {
        const auto control = []() {
            VmxControlCapability value{};
            value.allowed_one = 0xFFFFFFFFU;
            return value;
        };
        caps.pin_controls = caps.primary_controls = caps.secondary_controls = control();
        caps.entry_controls = caps.exit_controls = control();
        caps.cr0_fixed1 = caps.cr4_fixed1 = ~u64{0};
        caps.ept_vpid_cap = kVmxEptVpidCapBasicEpt | kVmxEptVpidCapInvept |
            kVmxEptVpidCapInveptSingleContext;
        for (const auto field : native_vmcs_state_detail::kCoreFields) {
            source.Put(field, 0x12000000U | field);
            l1[field] = (0x34000000U | field) & native_vmcs_state_detail::FieldMask(field);
        }
        source.Put(kVmcsFieldPrimaryControls, (1ULL << 28) | (1ULL << 31));
        source.Put(kVmcsFieldPinControls, 0);
        source.Put(kVmcsFieldSecondaryControls, 0x04101008);
        source.Put(kVmcsFieldEntryControls, (1ULL << 2) | (1ULL << 9) |
            (1ULL << 14) | (1ULL << 15) | (1ULL << 20));
        source.Put(kVmcsFieldExitControls, (1ULL << 2) | (1ULL << 9) |
            (1ULL << 18) | (1ULL << 19) | (1ULL << 20) | (1ULL << 21) | (1ULL << 28));
        source.Put(kVmcsFieldGuestPat, kPat01);
        source.Put(kVmcsFieldGuestEfer, 0xD01);
        source.Put(kVmcsFieldGuestDr7, 0x400);
        source.Put(kVmcsFieldGuestDebugctl, 0);
        source.Put(kVmcsFieldGuestCr0, 0x80010033);
        source.Put(kVmcsFieldTscOffset, 0);
        source.Put(kVmcsFieldExceptionBitmap, 1U << 8);
        source.Put(kVmcsFieldPageFaultErrorCodeMask, 0);
        source.Put(kVmcsFieldPageFaultErrorCodeMatch, 0);
        source.Put(kVmcsFieldExitMsrLoadCount, 0);
        source.Put(kVmcsFieldExitMsrStoreCount, 0);
        source.Put(kVmcsFieldVmentryMsrLoadCount, 0);
        l1[kVmcsFieldExceptionBitmap] = 1U << 14;
        for (const auto field : {kVmcsFieldGuestSCet, kVmcsFieldGuestSsp,
                                kVmcsFieldGuestInterruptSspTable}) source.Put(field, 0);
        for (const auto field : {kVmcsFieldHostSCet, kVmcsFieldHostSsp,
                                kVmcsFieldHostInterruptSspTable}) source.Put(field, 0);
        l1[kVmcsFieldPinControls] = 0;
        l1[kVmcsFieldPrimaryControls] = 0x92000000;
        l1[kVmcsFieldSecondaryControls] = 0x0410102A;
        l1[kVmcsFieldEntryControls] = (1ULL << 9) | (1ULL << 20);
        l1[kVmcsFieldExitControls] = (1ULL << 9) | (1ULL << 28);
        for (const auto field : {kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
                                kVmcsFieldVmentryMsrLoadCount, kVmcsFieldCr3TargetCount}) l1[field] = 0;
        l1[kVmcsFieldEptPointer] = 0x80001E;
        l1[kVmcsFieldIoBitmapA] = 0xA000;
        l1[kVmcsFieldIoBitmapB] = 0xB000;
        l1[kVmcsFieldMsrBitmap] = 0xC000;
        l1[kVmcsFieldGuestVmcsLinkPointer] = ~u64{0};
        l1[kVmcsFieldGuestCr0] = 0x80010033;
        l1[kVmcsFieldGuestCr4] = 0x2060;
        l1[kVmcsFieldGuestSCet] = 8;
        l1[kVmcsFieldGuestSsp] = 0x100000;
        l1[kVmcsFieldGuestInterruptSspTable] = 0x200000;
        l1[kVmcsFieldXssExitingBitmap] = 0x4000;
        l1[kVmcsFieldVpid] = 42;
        input = {&caps, this, Read12, 0xD000, 48};
    }

    static bool Read12(void* context, u32 field, u64& value) {
        auto& fields = static_cast<Vmcs02Fixture*>(context)->l1;
        const auto found = fields.find(field);
        if (found == fields.end()) return false;
        value = found->second;
        return true;
    }

    NativeVmcs02Status Build() { return BuildNativeVmcs02Plan(source, input, plan); }
    u64 Value(u32 field) const { u64 value = ~u64{0}; plan.image.Get(field, value); return value; }
};

struct PhysicalOps {
    std::map<u32, u64> fields;
    u64 current = kVmcs01;
    u64 invalidated = 0;
    u32 clears = 0, loads = 0, writes = 0, current_reads = 0;
    u32 fail_write = ~u32{0}, fail_read = ~u32{0}, corrupt = ~u32{0};
    u32 fail_clear = 0, fail_load = 0;
    bool fail_invalidate = false, foreign = false;
    bool alias = false;

    bool ReadCurrent(u64& value) { ++current_reads; value = foreign ? 0x3000 : current; return true; }
    bool Clear(u64 value) {
        if (++clears == fail_clear || value != kVmcs02) return false;
        if (current == value) current = ~u64{0};
        return true;
    }
    bool Load(u64 value) { if (++loads == fail_load) return false; current = value; return true; }
    bool WriteField(u32 field, u64 value) {
        ++writes;
        if (current != kVmcs02 || field == fail_write) return false;
        fields[field] = value;
        if (alias && field == kVmcsFieldHostRip) fields[kVmcsFieldGuestRip] = 0;
        return true;
    }
    bool ReadField(u32 field, u64& value) {
        if (current != kVmcs02 || field == fail_read || fields.count(field) == 0) return false;
        value = fields.at(field) ^ (field == corrupt ? 1U : 0U);
        return true;
    }
    bool InvalidateEpt(u64 value) { invalidated = value; return !fail_invalidate; }
};

bool BindVirtualProfile(Vmcs02Fixture& fixture, NativeVmxMsrBank& projected) {
    auto raw = BuildTestNativeVmxMsrBank();
    const VmxControlCapability* source[] = {&fixture.caps.pin_controls,
        &fixture.caps.primary_controls, &fixture.caps.secondary_controls,
        &fixture.caps.entry_controls, &fixture.caps.exit_controls};
    VmxControlCapability* target[] = {&raw.capabilities.pin_controls,
        &raw.capabilities.primary_controls, &raw.capabilities.secondary_controls,
        &raw.capabilities.entry_controls, &raw.capabilities.exit_controls};
    for (u32 index = 0; index < 5; ++index) {
        target[index]->allowed_one = source[index]->allowed_one;
        target[index]->mandatory_one = source[index]->mandatory_one;
    }
    raw.capabilities.ept_vpid_cap = fixture.caps.ept_vpid_cap;
    fixture.caps = raw.capabilities;
    fixture.input.virtual_vmx_msrs = &projected;
    return BuildNativeNestedVmxProfile(raw, raw.capabilities.generation,
        raw.capabilities.logical_index, projected);
}

void CheckVirtualControlContract(TestState& state) {
    Vmcs02Fixture baseline;
    NativeVmxMsrBank projected{};
    const bool bound = BindVirtualProfile(baseline, projected);
    Check(state, "native02 a matching projected bank permits the existing physical entry plan",
        bound && baseline.Build() == NativeVmcs02Status::Success);
    Vmcs02Fixture host64;
    NativeVmxMsrBank host64_profile{};
    const bool host_bound = BindVirtualProfile(host64, host64_profile);
    host64.l1[kVmcsFieldExitControls] &= ~(1ULL << 9);
    Check(state, "native02 missing virtual mandatory HOST64 is invalid control even when raw physical controls allow zero",
        host_bound && host64.Build() == NativeVmcs02Status::InvalidControl &&
        host64.plan.failure_field == kVmcsFieldExitControls &&
        host64.plan.image.count == 0 && host64.plan.ept_pointer == 0);
    bool hidden = true;
    for (const auto field : {kVmcsFieldPinControls, kVmcsFieldPrimaryControls,
             kVmcsFieldSecondaryControls, kVmcsFieldEntryControls, kVmcsFieldExitControls}) {
        Vmcs02Fixture fixture;
        NativeVmxMsrBank profile{};
        hidden &= BindVirtualProfile(fixture, profile);
        const u64 bit = field == kVmcsFieldPinControls ? 1ULL << 6 :
            field == kVmcsFieldPrimaryControls ? 1ULL << 17 :
            field == kVmcsFieldSecondaryControls ? 1ULL << 13 :
            field == kVmcsFieldEntryControls ? 1ULL << 22 : 1ULL << 31;
        fixture.l1[field] |= bit;
        hidden &= fixture.Build() == NativeVmcs02Status::InvalidControl &&
            fixture.plan.failure_field == field && fixture.plan.image.count == 0;
    }
    Check(state, "native02 virtual hidden control bits fail error seven classification before physical support policy",
        hidden);
    bool invalid_bank = true;
    for (u32 damage = 0; damage < 4; ++damage) {
        Vmcs02Fixture fixture;
        NativeVmxMsrBank profile{};
        invalid_bank &= BindVirtualProfile(fixture, profile);
        if (damage == 0) ++profile.capabilities.generation;
        if (damage == 1) ++profile.capabilities.logical_index;
        if (damage == 2) profile.data_ready = false;
        if (damage == 3) profile.present = 0;
        invalid_bank &= fixture.Build() == NativeVmcs02Status::InvalidBinding &&
            fixture.plan.image.count == 0 && fixture.plan.ept_pointer == 0;
    }
    Check(state, "native02 rejects stale foreign unavailable and inconsistent projected banks before publishing fields",
        invalid_bank);
    Vmcs02Fixture physical;
    NativeVmxMsrBank physical_profile{};
    const bool physical_bound = BindVirtualProfile(physical, physical_profile);
    physical.caps.secondary_controls.allowed_one &= ~(1ULL << 3);
    Check(state, "native02 virtual admission cannot authorize controls unavailable in the physical CPU",
        physical_bound && physical.Build() == NativeVmcs02Status::InvalidControl &&
        physical.plan.failure_field == kVmcsFieldSecondaryControls);
    Vmcs02Fixture replacement;
    NativeVmxMsrBank replacement_profile{};
    const bool first = BindVirtualProfile(replacement, replacement_profile) &&
        replacement.Build() == NativeVmcs02Status::Success;
    replacement.l1[kVmcsFieldPinControls] |= 1U << 6;
    Check(state, "native02 a rejected virtual control replacement clears an already built physical image",
        first && replacement.Build() == NativeVmcs02Status::InvalidControl &&
        replacement.plan.image.count == 0 && replacement.plan.ept_pointer == 0);
}

void SetActivityHost(Vmcs02Fixture& fixture) {
    constexpr u64 kernel = 0xFFFF800000001000ULL;
    fixture.l1[kVmcsFieldHostCr0] = 0x80010033;
    fixture.l1[kVmcsFieldHostCr3] = 0x1000;
    fixture.l1[kVmcsFieldHostCr4] = 0x2060;
    for (const auto field : {kVmcsFieldHostEsSelector, kVmcsFieldHostSsSelector,
             kVmcsFieldHostDsSelector, kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector})
        fixture.l1[field] = 0;
    fixture.l1[kVmcsFieldHostCsSelector] = 0x10;
    fixture.l1[kVmcsFieldHostTrSelector] = 0x40;
    for (const auto field : {kVmcsFieldHostFsBase, kVmcsFieldHostGsBase,
             kVmcsFieldHostTrBase, kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase,
             kVmcsFieldHostSysenterEsp, kVmcsFieldHostSysenterEip,
             kVmcsFieldHostRip, kVmcsFieldHostRsp})
        fixture.l1[field] = kernel + 0x1000ULL * (field & 0xFFU);
    fixture.l1[kVmcsFieldHostSysenterCs] = 0x10;
}

void SetActivityCandidate(Vmcs02Fixture& fixture, u32 activity, bool ia32e) {
    fixture.l1[kVmcsFieldGuestActivityState] = activity;
    fixture.l1[kVmcsFieldEntryControls] |= (1U << 14) | (1U << 15);
    if (!ia32e) fixture.l1[kVmcsFieldEntryControls] &= ~(1ULL << 9);
    fixture.l1[kVmcsFieldExitControls] = 1U << 9;
    fixture.l1[kVmcsFieldGuestPat] = 0x0007040600070406ULL;
    fixture.l1[kVmcsFieldGuestEfer] = ia32e ? 0xD00 : 0x800;
    for (u32 index = 0; index < 4; ++index)
        fixture.l1[kVmcsFieldGuestPdptr0 + index * 2] = 0;
    SetActivityHost(fixture);
}

NativeVmexitStatus CaptureActivityFailure(PhysicalOps& physical,
                                        NativeVmexitCapture& capture) {
    physical.fields[kVmcsFieldExitReason] = 0x80000021U;
    physical.fields[kVmcsFieldExitQualification] = 0;
    physical.fail_read = kVmcsFieldGuestActivityState;
    const NativeVmexitSource source{&physical,
        [](void* context, u32 field, u64& value) {
            return static_cast<PhysicalOps*>(context)->ReadField(field, value);
        },
        [](void* context, u64& value) {
            return static_cast<PhysicalOps*>(context)->ReadCurrent(value);
        }, kVmcs02};
    return CaptureNativeVmexit(source, capture);
}

void CheckVirtualActivityContract(TestState& state) {
    for (const bool ia32e : {false, true}) {
        for (u32 activity = 1; activity <= 3; ++activity) {
            Vmcs02Fixture fixture;
            NativeVmxMsrBank projected{};
            SetActivityCandidate(fixture, activity, ia32e);
            const bool built = BindVirtualProfile(fixture, projected) &&
                fixture.Build() == NativeVmcs02Status::Success;
            const auto entry12 = fixture.l1[kVmcsFieldEntryControls];
            const auto exit12 = fixture.l1[kVmcsFieldExitControls];
            Check(state, "native02 hidden virtual activity requests force a hardware guest state failure without editing VMCS12 controls",
                built && fixture.plan.forced_activity_failure &&
                fixture.Value(kVmcsFieldGuestActivityState) == 4 &&
                fixture.l1[kVmcsFieldGuestActivityState] == activity &&
                fixture.plan.virtual_entry == entry12 && fixture.plan.virtual_exit == exit12);
            Check(state, "native02 forced activity failure keeps inherited PAT EFER and CET determinate across unordered guest state loading",
                built && fixture.Value(kVmcsFieldGuestPat) == kPat01 &&
                fixture.Value(kVmcsFieldGuestEfer) == (ia32e ? 0xD01U : 0x801U) &&
                fixture.Value(kVmcsFieldGuestSCet) == 0 &&
                fixture.Value(kVmcsFieldGuestSsp) == 0 &&
                fixture.Value(kVmcsFieldGuestInterruptSspTable) == 0);
            PhysicalOps physical;
            NativeVmexitCapture capture{};
            NativeVmcsImage update{};
            const bool programmed = built &&
                ProgramNativeVmcs02(physical, kVmcs01, kVmcs02, fixture.plan).Succeeded();
            const bool captured = programmed &&
                CaptureActivityFailure(physical, capture) == NativeVmexitStatus::Success;
            const NativeVmexitUpdateSource update_source{&fixture, Vmcs02Fixture::Read12,
                &fixture.plan.image, fixture.plan.virtual_exit};
            const bool updated = captured && BuildNativeVmexitUpdate12(capture,
                update_source, update) == NativeVmexitStatus::Success;
            u64 unused = 0;
            Check(state, "native02 late failure capture and VMCS12 update never expose poisoned activity or unsaved guest MSRs",
                updated && capture.entry_failure && capture.guest.count == 0 &&
                !update.Get(kVmcsFieldGuestActivityState, unused) &&
                !update.Get(kVmcsFieldGuestPat, unused) &&
                fixture.l1[kVmcsFieldGuestActivityState] == activity &&
                fixture.l1[kVmcsFieldGuestPat] == 0x0007040600070406ULL &&
                fixture.l1[kVmcsFieldGuestEfer] == (ia32e ? 0xD00U : 0x800U));
            NativeHost12Capabilities host_caps{48, 48, 0xD01, 0, true, true, true};
            NativeHost12Result host{};
            const bool validated = ValidateNativeHost12(fixture.input,
                host_caps, 0xD01, host) == NativeHost12Status::Valid;
            const NativeReflectionInput reflection_input{&host, &capture,
                &fixture.source, &fixture.plan, &fixture.caps,
                {0x80010033, 0x1000, 0x2060, true}, 48};
            NativeReflectionPlan reflection{};
            u64 pat = 0, efer = 0, cet = ~u64{0};
            Check(state, "native02 forced reason33 follows the existing host reflection inheritance proof to resume L1",
                updated && validated && BuildNativeReflectionPlan(reflection_input,
                    reflection) == NativeReflectionStatus::Success &&
                reflection.image.Get(kVmcsFieldGuestPat, pat) && pat == kPat01 &&
                reflection.image.Get(kVmcsFieldGuestEfer, efer) && efer == 0xD01 &&
                reflection.image.Get(kVmcsFieldGuestSCet, cet) && cet == 0);
        }
    }
    for (const u32 activity : {0U, 4U, 0xFFFFFFFFU}) {
        Vmcs02Fixture fixture;
        NativeVmxMsrBank projected{};
        fixture.l1[kVmcsFieldGuestActivityState] = activity;
        Check(state, "native02 active and already invalid activity values retain their original hardware validation behavior",
            BindVirtualProfile(fixture, projected) &&
            fixture.Build() == NativeVmcs02Status::Success &&
            !fixture.plan.forced_activity_failure &&
            fixture.Value(kVmcsFieldGuestActivityState) == activity);
    }
    Vmcs02Fixture explicit_loads;
    NativeVmxMsrBank explicit_profile{};
    SetActivityCandidate(explicit_loads, 1, true);
    explicit_loads.l1[kVmcsFieldExitControls] |=
        (1U << 19) | (1U << 21) | (1U << 28);
    Check(state, "native02 forced activity failure leaves candidate MSRs intact when HOST12 explicitly loads those fields",
        BindVirtualProfile(explicit_loads, explicit_profile) &&
        explicit_loads.Build() == NativeVmcs02Status::Success &&
        explicit_loads.plan.forced_activity_failure &&
        explicit_loads.Value(kVmcsFieldGuestPat) == 0x0007040600070406ULL &&
        explicit_loads.Value(kVmcsFieldGuestEfer) == 0xD00 &&
        explicit_loads.Value(kVmcsFieldGuestSCet) == 8);
    bool mixed_loads = true;
    for (const u32 load : {1U << 19, 1U << 21, 1U << 28}) {
        Vmcs02Fixture fixture;
        NativeVmxMsrBank projected{};
        SetActivityCandidate(fixture, 1, true);
        fixture.l1[kVmcsFieldExitControls] |= load;
        mixed_loads &= BindVirtualProfile(fixture, projected) &&
            fixture.Build() == NativeVmcs02Status::Success &&
            fixture.plan.forced_activity_failure &&
            fixture.Value(kVmcsFieldGuestPat) ==
                (load == (1U << 19) ? 0x0007040600070406ULL : kPat01) &&
            fixture.Value(kVmcsFieldGuestEfer) ==
                (load == (1U << 21) ? 0xD00U : 0xD01U) &&
            fixture.Value(kVmcsFieldGuestSCet) == (load == (1U << 28) ? 8U : 0U);
    }
    Check(state, "native02 each forced failure MSR retains candidate state only when its matching HOST12 load is enabled",
        mixed_loads);
    explicit_loads.l1[kVmcsFieldEptPointer] |= 1U << 7;
    Check(state, "native02 a later invalid EPT control clears the prior activity failure proof and executable image",
        explicit_loads.Build() == NativeVmcs02Status::InvalidControl &&
        !explicit_loads.plan.forced_activity_failure &&
        explicit_loads.plan.image.count == 0 && explicit_loads.plan.ept_pointer == 0);
    Vmcs02Fixture raw;
    SetActivityCandidate(raw, 1, true);
    Check(state, "native02 null virtual profile preserves inactive template state and original candidate MSRs",
        raw.Build() == NativeVmcs02Status::Success &&
        !raw.plan.forced_activity_failure &&
        raw.Value(kVmcsFieldGuestActivityState) == 1 &&
        raw.Value(kVmcsFieldGuestPat) == 0x0007040600070406ULL &&
        raw.Value(kVmcsFieldGuestEfer) == 0xD00 && raw.Value(kVmcsFieldGuestSCet) == 8);
    Vmcs02Fixture active;
    NativeVmxMsrBank active_profile{};
    SetActivityCandidate(active, 0, true);
    Check(state, "native02 active virtual guests keep their candidate PAT EFER and CET when HOST12 inherits them",
        BindVirtualProfile(active, active_profile) &&
        active.Build() == NativeVmcs02Status::Success &&
        !active.plan.forced_activity_failure &&
        active.Value(kVmcsFieldGuestActivityState) == 0 &&
        active.Value(kVmcsFieldGuestPat) == 0x0007040600070406ULL &&
        active.Value(kVmcsFieldGuestEfer) == 0xD00 && active.Value(kVmcsFieldGuestSCet) == 8);
}

void CheckImages(TestState& state) {
    Vmcs02Fixture fixture;
    const auto status = fixture.Build();
    Check(state, "native02 plan accepts the initial bitmap/EPT/CET instruction profile",
          status == NativeVmcs02Status::Success,
          std::to_string(static_cast<u32>(status)) + ":" + std::to_string(fixture.plan.failure_field));
    Check(state, "native02 owns L0 host state and physical exit restoration",
          status == NativeVmcs02Status::Success && fixture.Value(kVmcsFieldHostRip) == 0x12006C16 &&
              fixture.Value(kVmcsFieldHostCr3) == 0x12006C02 && fixture.Value(kVmcsFieldExitControls) == 0x103C0204);
    Check(state, "native02 inherits effective PAT EFER and debug state when virtual entry does not load them",
          status == NativeVmcs02Status::Success && fixture.Value(kVmcsFieldGuestPat) == kPat01 &&
              fixture.Value(kVmcsFieldGuestEfer) == 0xD01 && fixture.Value(kVmcsFieldGuestDr7) == 0x400 &&
              fixture.Value(kVmcsFieldGuestDebugctl) == 0);
    Check(state, "native02 uses L1 guest CET and preserves L0 host CET independently",
          status == NativeVmcs02Status::Success && fixture.Value(kVmcsFieldGuestSCet) == 8 &&
              fixture.Value(kVmcsFieldHostSCet) == 0 && fixture.Value(kVmcsFieldGuestSsp) == 0x100000);
    Check(state, "native02 uses the owned MSR bitmap and disables physical VPID without changing the virtual request",
          status == NativeVmcs02Status::Success && fixture.Value(kVmcsFieldMsrBitmap) == 0xD000 &&
              fixture.Value(kVmcsFieldSecondaryControls) == 0x0410100A && fixture.plan.virtual_secondary == 0x0410102A &&
              fixture.Value(kVmcsFieldEptPointer) == 0x80001E && fixture.plan.ept_pointer == 0x80001E);
    Check(state, "native02 preserves L0 double-fault interception alongside L1 exception requests",
          status == NativeVmcs02Status::Success && fixture.Value(kVmcsFieldExceptionBitmap) == 0x4100);
    auto inherited_cet = Vmcs02Fixture{};
    inherited_cet.l1[kVmcsFieldEntryControls] &= ~(1ULL << 20);
    Check(state, "native02 preserves inherited CET when the virtual load bit is disabled",
          inherited_cet.Build() == NativeVmcs02Status::Success && inherited_cet.Value(kVmcsFieldGuestSCet) == 0 &&
              (inherited_cet.Value(kVmcsFieldEntryControls) & (1ULL << 20)) != 0);
    const auto share_root_cet = [](Vmcs02Fixture& target) {
        u64 root_entry = 0, root_exit = 0;
        target.source.Get(kVmcsFieldEntryControls, root_entry);
        target.source.Get(kVmcsFieldExitControls, root_exit);
        target.source.Put(kVmcsFieldEntryControls, root_entry & ~(1ULL << 20));
        target.source.Put(kVmcsFieldExitControls, root_exit & ~(1ULL << 28));
    };
    auto shared_cet = Vmcs02Fixture{};
    share_root_cet(shared_cet);
    shared_cet.l1[kVmcsFieldEntryControls] &= ~(1ULL << 20);
    shared_cet.l1[kVmcsFieldExitControls] &= ~(1ULL << 28);
    Check(state, "native02 runs without CET loads on a capable processor whose root leaves CET state shared",
          shared_cet.Build() == NativeVmcs02Status::Success &&
              (shared_cet.Value(kVmcsFieldEntryControls) & (1ULL << 20)) == 0 &&
              (shared_cet.Value(kVmcsFieldExitControls) & (1ULL << 28)) == 0 &&
              shared_cet.Value(kVmcsFieldGuestSCet) == ~u64{0} && shared_cet.Value(kVmcsFieldHostSCet) == ~u64{0} &&
              shared_cet.Value(kVmcsFieldGuestSsp) == ~u64{0});
    for (const u32 field : {kVmcsFieldEntryControls, kVmcsFieldExitControls}) {
        auto requested = Vmcs02Fixture{};
        share_root_cet(requested);
        requested.l1[kVmcsFieldEntryControls] &= ~(1ULL << 20);
        requested.l1[kVmcsFieldExitControls] &= ~(1ULL << 28);
        requested.l1[field] |= field == kVmcsFieldEntryControls ? 1ULL << 20 : 1ULL << 28;
        Check(state, "native02 refuses an L1 CET load that a root sharing CET state cannot honor",
              requested.Build() == NativeVmcs02Status::UnsupportedControl &&
                  requested.plan.failure_field == kVmcsFieldEntryControls && requested.plan.image.count == 0);
    }
    auto unpaired_cet = Vmcs02Fixture{};
    u64 unpaired_exit = 0;
    unpaired_cet.source.Get(kVmcsFieldExitControls, unpaired_exit);
    unpaired_cet.source.Put(kVmcsFieldExitControls, unpaired_exit & ~(1ULL << 28));
    Check(state, "native02 refuses a root whose CET entry and exit loads are not paired",
          unpaired_cet.Build() == NativeVmcs02Status::UnsupportedControl &&
              unpaired_cet.plan.failure_field == kVmcsFieldExitControls);
    auto exact = Vmcs02Fixture{};
    exact.l1[kVmcsFieldEntryControls] |= (1ULL << 2) | (1ULL << 14) | (1ULL << 15);
    Check(state, "native02 uses explicit virtual PAT EFER and debug loads when requested",
          exact.Build() == NativeVmcs02Status::Success && exact.Value(kVmcsFieldGuestPat) == exact.l1[kVmcsFieldGuestPat] &&
              exact.Value(kVmcsFieldGuestEfer) == exact.l1[kVmcsFieldGuestEfer]);
    Vmcs02Fixture inactive;
    inactive.l1[kVmcsFieldPrimaryControls] = 0;
    inactive.l1[kVmcsFieldSecondaryControls] = ~u64{0};
    inactive.caps.secondary_controls.mandatory_one = 1ULL << 13;
    inactive.input.merged_msr_bitmap = 0;
    Check(state, "native02 ignores inactive secondary and bitmap fields without reading their dependencies",
          inactive.Build() == NativeVmcs02Status::Success && inactive.plan.ept_pointer == 0 &&
              !inactive.plan.image.Get(kVmcsFieldSecondaryControls, inactive.l1[kVmcsFieldSecondaryControls]) &&
              inactive.Value(kVmcsFieldMsrBitmap) == 0);
    Vmcs02Fixture time;
    time.l1[kVmcsFieldPrimaryControls] |= 1ULL << 3;
    time.l1[kVmcsFieldSecondaryControls] |= 1ULL << 25;
    time.l1[kVmcsFieldTscOffset] = ~u64{0} - 100;
    time.l1[kVmcsFieldTscMultiplier] = 2ULL << 48;
    Check(state, "native02 programs the L1 time transform directly over the identity L0 clock",
          time.Build() == NativeVmcs02Status::Success && time.Value(kVmcsFieldTscOffset) == ~u64{0} - 100 &&
              time.Value(kVmcsFieldTscMultiplier) == 2ULL << 48);
}

void CheckPreemptionTimerFields(TestState& state) {
    constexpr u32 activate = 1U << 6, save = 1U << 22;
    const auto* prior = nested_internal::FindFieldRule(kVmcsFieldGuestPhysicalAddress);
    const auto* timer = nested_internal::FindFieldRule(kVmcsFieldVmxPreemptionTimerValue);
    Check(state, "VMCS12 appends a writable 32 bit preemption timer field without moving older fields",
        prior != nullptr && timer != nullptr && timer->width == 4 && timer->writable == 1 &&
        nested_internal::FieldIndex(timer) == nested_internal::FieldIndex(prior) + 1 &&
        nested_internal::FindFieldRule(kVmcsFieldVmxPreemptionTimerValue + 1) == nullptr);
    NestedFixture model;
    u64 value = 0;
    bool stored = model.Start();
    for (const u32 initial : {0U, 1U, 0xFFFFFFFFU}) {
        stored &= WriteNestedVmcsField(&model.cpu, kVmcsFieldVmxPreemptionTimerValue, initial) &&
            ReadNestedVmcsField(&model.cpu, kVmcsFieldVmxPreemptionTimerValue, &value) &&
            value == initial;
    }
    Check(state, "VMCS12 preemption timer reads and writes retain zero one and maximum counts", stored);
    Check(state, "VMCS12 typed timer writes reject bits outside the 32 bit register",
        stored && !WriteNestedVmcsField(&model.cpu, kVmcsFieldVmxPreemptionTimerValue, 1ULL << 32));
    for (const bool virtual_save : {false, true}) {
        for (const u32 initial : {0U, 1U, 0xFFFFFFFFU}) {
            Vmcs02Fixture fixture;
            fixture.l1[kVmcsFieldPinControls] |= activate;
            fixture.l1[kVmcsFieldExitControls] |= virtual_save ? save : 0;
            fixture.l1[kVmcsFieldVmxPreemptionTimerValue] = initial;
            const bool built = fixture.Build() == NativeVmcs02Status::Success;
            PhysicalOps physical;
            const auto result = built ? ProgramNativeVmcs02(physical, kVmcs01, kVmcs02, fixture.plan)
                                      : NativeVmcs02ProgrammingResult{};
            Check(state, "native02 programs the requested timer count and forces physical SAVE without changing virtual SAVE",
                built && result.Succeeded() && fixture.plan.virtual_timer == initial &&
                (fixture.plan.virtual_pin & activate) != 0 &&
                (fixture.plan.virtual_exit & save) == (virtual_save ? save : 0) &&
                (physical.fields[kVmcsFieldExitControls] & save) != 0 &&
                physical.fields[kVmcsFieldVmxPreemptionTimerValue] == initial);
        }
    }
    Vmcs02Fixture inactive;
    inactive.l1.erase(kVmcsFieldVmxPreemptionTimerValue);
    Check(state, "native02 inactive preemption timer does not read or publish an irrelevant timer count",
        inactive.Build() == NativeVmcs02Status::Success &&
        !inactive.plan.image.Get(kVmcsFieldVmxPreemptionTimerValue, value));
    Vmcs02Fixture invalid;
    invalid.l1[kVmcsFieldExitControls] |= save;
    Check(state, "native02 SAVE timer without an activated timer is invalid control error seven",
        invalid.Build() == NativeVmcs02Status::InvalidControl &&
        invalid.plan.failure_field == kVmcsFieldExitControls && invalid.plan.image.count == 0);
    Vmcs02Fixture no_timer;
    no_timer.l1[kVmcsFieldPinControls] |= activate;
    no_timer.l1[kVmcsFieldVmxPreemptionTimerValue] = 7;
    no_timer.caps.pin_controls.allowed_one &= ~static_cast<u64>(activate);
    Check(state, "native02 template refuses timer execution when the physical CPU cannot activate it",
        no_timer.Build() == NativeVmcs02Status::UnsupportedControl &&
        no_timer.plan.failure_field == kVmcsFieldPinControls && no_timer.plan.image.count == 0);
    Vmcs02Fixture no_save;
    no_save.l1[kVmcsFieldPinControls] |= activate;
    no_save.l1[kVmcsFieldVmxPreemptionTimerValue] = 9;
    no_save.caps.exit_controls.allowed_one &= ~static_cast<u64>(save);
    Check(state, "native02 template refuses a timer when the CPU cannot preserve remaining count across private exits",
        no_save.Build() == NativeVmcs02Status::UnsupportedControl &&
        no_save.plan.failure_field == kVmcsFieldExitControls && no_save.plan.image.count == 0);
    Vmcs02Fixture missing;
    missing.l1[kVmcsFieldPinControls] |= activate;
    missing.l1.erase(kVmcsFieldVmxPreemptionTimerValue);
    Check(state, "native02 enabled timer requires a real readable VMCS12 count",
        missing.Build() == NativeVmcs02Status::SourceReadFailed &&
        missing.plan.failure_field == kVmcsFieldVmxPreemptionTimerValue &&
        missing.plan.image.count == 0 && missing.plan.virtual_timer == 0);
    Vmcs02Fixture hidden;
    NativeVmxMsrBank projected{};
    const bool bound = BindVirtualProfile(hidden, projected);
    hidden.l1[kVmcsFieldPinControls] |= activate;
    hidden.l1[kVmcsFieldVmxPreemptionTimerValue] = 11;
    Check(state, "native02 physical timer implementation remains unavailable through the unpublished virtual timer capability",
        bound && hidden.Build() == NativeVmcs02Status::InvalidControl &&
        hidden.plan.failure_field == kVmcsFieldPinControls &&
        (kNativeNestedPinControlMask & activate) == 0 &&
        (kNativeNestedExitControlMask & save) == 0);
    Vmcs02Fixture replacement;
    replacement.l1[kVmcsFieldPinControls] |= activate;
    replacement.l1[kVmcsFieldVmxPreemptionTimerValue] = 127;
    const bool first = replacement.Build() == NativeVmcs02Status::Success;
    replacement.l1[kVmcsFieldEptPointer] |= 1U << 7;
    Check(state, "native02 a failed replacement plan clears the requested timer binding and physical image",
        first && replacement.Build() == NativeVmcs02Status::InvalidControl &&
        replacement.plan.virtual_timer == 0 && replacement.plan.image.count == 0);
    Vmcs02Fixture failed_write;
    failed_write.l1[kVmcsFieldPinControls] |= activate;
    failed_write.l1[kVmcsFieldVmxPreemptionTimerValue] = 31;
    const bool planned = failed_write.Build() == NativeVmcs02Status::Success;
    PhysicalOps failing;
    failing.fail_write = kVmcsFieldVmxPreemptionTimerValue;
    const auto failure = planned ? ProgramNativeVmcs02(failing, kVmcs01, kVmcs02, failed_write.plan)
                                 : NativeVmcs02ProgrammingResult{};
    Check(state, "native02 timer VMWRITE failure restores owned VMCS01 and cannot select a partial timer VMCS02",
        planned && !failure.Succeeded() && failure.failure_field == kVmcsFieldVmxPreemptionTimerValue &&
        failure.ownership.original_current && failure.ownership.probe_released && failing.current == kVmcs01);
}

void CheckPreemptionTimerRoundTrip(TestState& state) {
    constexpr u32 activate = 1U << 6, save = 1U << 22, initial = 257;
    for (const bool virtual_save : {false, true}) {
        for (const u32 remaining : {0U, 1U, 128U}) {
            Vmcs02Fixture fixture;
            fixture.l1[kVmcsFieldPinControls] |= activate;
            fixture.l1[kVmcsFieldExitControls] |= virtual_save ? save : 0;
            fixture.l1[kVmcsFieldVmxPreemptionTimerValue] = initial;
            PhysicalOps physical;
            const bool ready = fixture.Build() == NativeVmcs02Status::Success &&
                ProgramNativeVmcs02(physical, kVmcs01, kVmcs02, fixture.plan).Succeeded();
            const u32 writes = physical.writes;
            physical.fields[kVmcsFieldVmxPreemptionTimerValue] = remaining;
            physical.fields[kVmcsFieldExitReason] = 10;
            physical.fields[kVmcsFieldExitQualification] = 0;
            physical.fields[kVmcsFieldVmExitIntrInfo] = 0;
            physical.fields[kVmcsFieldVmExitIdtVectoringInfo] = 0;
            physical.fields[kVmcsFieldVmExitInstructionLength] = 2;
            const NativeVmexitSource source{&physical,
                [](void* context, u32 field, u64& value) {
                    return static_cast<PhysicalOps*>(context)->ReadField(field, value);
                },
                [](void* context, u64& value) {
                    return static_cast<PhysicalOps*>(context)->ReadCurrent(value);
                }, kVmcs02, fixture.caps.vmx_basic,
                static_cast<u32>(fixture.Value(kVmcsFieldExitControls)),
                static_cast<u32>(fixture.caps.entry_controls.allowed_one),
                static_cast<u32>(fixture.Value(kVmcsFieldEntryControls)), fixture.plan.virtual_secondary};
            NativeVmexitCapture capture{};
            const bool captured = ready && CaptureNativeVmexit(source, capture) == NativeVmexitStatus::Success;
            const NativeVmexitUpdateSource update_source{&fixture, Vmcs02Fixture::Read12,
                &fixture.plan.image, fixture.plan.virtual_exit,
                static_cast<u32>(fixture.caps.entry_controls.allowed_one), 0, true};
            NativeVmcsImage update{};
            const bool updated = captured && BuildNativeVmexitUpdate12(capture,
                update_source, update) == NativeVmexitStatus::Success;
            u64 written_timer = 0;
            const bool timer_update = update.Get(kVmcsFieldVmxPreemptionTimerValue, written_timer);
            Check(state, "native timer Program Capture and Update retain physical remaining for VMRESUME while honoring virtual SAVE",
                updated && timer_update == virtual_save &&
                (!virtual_save || written_timer == remaining) &&
                fixture.l1[kVmcsFieldVmxPreemptionTimerValue] == initial &&
                physical.fields[kVmcsFieldVmxPreemptionTimerValue] == remaining &&
                physical.writes == writes);
        }
    }
}

void CheckExternalInterrupts(TestState& state) {
    constexpr u32 external = 1U;
    constexpr u32 acknowledge = 1U << 15;
    for (const bool root_ack : {false, true}) {
        for (const bool intercepted : {false, true}) {
            for (const bool ack : {false, true}) {
                Vmcs02Fixture f;
                f.l1[kVmcsFieldPinControls] |= intercepted ? external : 0;
                f.l1[kVmcsFieldExitControls] |= ack ? acknowledge : 0;
                u64 source_exit = 0;
                f.source.Get(kVmcsFieldExitControls, source_exit);
                source_exit = (source_exit & ~static_cast<u64>(acknowledge)) | (root_ack ? acknowledge : 0);
                f.source.Put(kVmcsFieldExitControls, source_exit);
                PhysicalOps hardware;
                const bool built = f.Build() == NativeVmcs02Status::Success;
                const auto programmed = built ? ProgramNativeVmcs02(hardware, kVmcs01, kVmcs02, f.plan)
                                              : NativeVmcs02ProgrammingResult{};
                u64 retained_exit = 0;
                f.source.Get(kVmcsFieldExitControls, retained_exit);
                Check(state, "external interrupt interception and ACK are programmed from the L1 request",
                    built && programmed.Succeeded() &&
                    (hardware.fields[kVmcsFieldPinControls] & external) == (intercepted ? external : 0) &&
                    (hardware.fields[kVmcsFieldExitControls] & acknowledge) ==
                        ((intercepted ? ack : root_ack) ? acknowledge : 0) &&
                    f.plan.virtual_pin == f.l1[kVmcsFieldPinControls] &&
                    f.plan.virtual_exit == f.l1[kVmcsFieldExitControls] && retained_exit == source_exit);
            }
        }
    }
}

void PrepareLegacyGuest(Vmcs02Fixture& f) {
    f.l1[kVmcsFieldEntryControls] &= ~(1ULL << 9);
    f.l1[kVmcsFieldGuestCr0] = 0x80010033;
    f.l1[kVmcsFieldGuestCr4] = 0x2060;
    for (u32 index = 0; index < 4; ++index)
        f.l1[kVmcsFieldGuestPdptr0 + index * 2] = 0x11001ULL + index * 0x1000ULL;
}

void CheckLegacyGuests(TestState& state) {
    Vmcs02Fixture f;
    PrepareLegacyGuest(f);
    PhysicalOps hardware;
    const bool built = f.Build() == NativeVmcs02Status::Success;
    const auto programmed = built ? ProgramNativeVmcs02(hardware, kVmcs01, kVmcs02, f.plan)
                                  : NativeVmcs02ProgrammingResult{};
    bool pdptes = programmed.Succeeded();
    for (u32 index = 0; index < 4; ++index) {
        const u32 field = kVmcsFieldGuestPdptr0 + index * 2;
        pdptes = pdptes && hardware.fields.count(field) == 1 && hardware.fields[field] == f.l1[field];
    }
    Check(state, "physical legacy PAE entry loads all four VMCS12 PDPTEs and retains a 64-bit L1 host",
        built && pdptes && (hardware.fields[kVmcsFieldEntryControls] & (1U << 9)) == 0 &&
        (hardware.fields[kVmcsFieldExitControls] & (1U << 9)) != 0 &&
        hardware.fields[kVmcsFieldGuestEfer] == 0x801);
    for (u32 index = 0; index < 4; ++index) {
        Vmcs02Fixture missing;
        PrepareLegacyGuest(missing);
        const u32 field = kVmcsFieldGuestPdptr0 + index * 2;
        missing.l1.erase(field);
        Check(state, "a missing required legacy PDPTE cannot publish a partial runnable VMCS02",
            missing.Build() == NativeVmcs02Status::SourceReadFailed &&
            missing.plan.failure_field == field && missing.plan.image.count == 0);
    }
    Vmcs02Fixture non_pae;
    PrepareLegacyGuest(non_pae);
    non_pae.l1[kVmcsFieldGuestCr4] &= ~(1ULL << 5);
    for (u32 index = 0; index < 4; ++index) non_pae.l1.erase(kVmcsFieldGuestPdptr0 + index * 2);
    u64 ignored = 0;
    Check(state, "legacy non-PAE paging does not read or program inactive VMCS PDPTEs",
        non_pae.Build() == NativeVmcs02Status::Success &&
        !non_pae.plan.image.Get(kVmcsFieldGuestPdptr0, ignored) && non_pae.Value(kVmcsFieldGuestEfer) == 0x801);
    Vmcs02Fixture host;
    PrepareLegacyGuest(host);
    host.l1[kVmcsFieldExitControls] &= ~(1ULL << 9);
    Check(state, "legacy L2 support preserves the 64-bit HOST12 requirement",
        host.Build() == NativeVmcs02Status::UnsupportedControl && host.plan.image.count == 0);
}

void CheckLegacyHostFailure(TestState& state) {
    struct Candidate {
        Vmcs02Fixture vmcs;
        NativeHost12Capabilities capabilities{48, 48, 0xD01};
        NativeHost12Result host{};
        NativeVmcs02Status status = NativeVmcs02Status::InvalidInput;
    } candidate;
    PrepareLegacyGuest(candidate.vmcs);
    candidate.vmcs.l1[kVmcsFieldExitControls] &= ~(1ULL << 9);
    candidate.status = candidate.vmcs.Build();
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    const bool ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 17, 0);
    nested_internal::NativeOperandContext operands{};
    operands.context = &candidate;
    operands.read_entry_interruptibility = [](void*, u64& value) { value = 0; return true; };
    operands.validate_entry = [](void* context, const NestedVcpu&, const NestedVmcs12&) {
        auto& c = *static_cast<Candidate*>(context);
        const auto status = ValidateNativeVmcs02HostProfile(c.vmcs.source, c.vmcs.input,
            c.capabilities, c.status, c.vmcs.plan, c.host);
        if (status == NativeVmcs02Status::InvalidControl) return nested_internal::NativeEntryDecision::InvalidControl;
        return status == NativeVmcs02Status::InvalidHost ? nested_internal::NativeEntryDecision::InvalidHost
                                                        : nested_internal::NativeEntryDecision::Unsupported;
    };
    const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
    const auto result = ready ? nested_internal::DispatchNestedPreparedWithOperands(owner, &launch, ticket, &operands)
                              : NestedResult{};
    Check(state, "a legacy L2 request with invalid HOST12 mode reports VMfailValid error8 to the 64-bit L1",
        ready && result.status == HvStatus::VmfailValid && result.instruction_error == 8 &&
        model.cpu.instruction_error == 8 && candidate.host.status == NativeHost12Status::InvalidHost &&
        candidate.host.failure_field == kVmcsFieldExitControls && !owner.pending);
    candidate.status = NativeVmcs02Status::InvalidControl;
    const auto controls = ready ? nested_internal::DispatchNestedPreparedWithOperands(owner, &launch, ticket, &operands)
                                : NestedResult{};
    Check(state, "invalid VM-entry controls still report error7 before the invalid HOST12 mode",
        ready && controls.status == HvStatus::VmfailValid && controls.instruction_error == 7 &&
        candidate.host.state.count == 0 && model.cpu.instruction_error == 7 && !owner.pending);
}

void CheckUnrestrictedGuests(TestState& state) {
    for (const u64 cr0 : {0x20ULL, 0x21ULL}) {
        Vmcs02Fixture f;
        PrepareLegacyGuest(f);
        f.l1[kVmcsFieldSecondaryControls] |= 1ULL << 7;
        f.l1[kVmcsFieldGuestCr0] = cr0;
        for (u32 index = 0; index < 4; ++index) f.l1.erase(kVmcsFieldGuestPdptr0 + index * 2);
        PhysicalOps hardware;
        const bool built = f.Build() == NativeVmcs02Status::Success;
        const auto programmed = built ? ProgramNativeVmcs02(hardware, kVmcs01, kVmcs02, f.plan)
                                      : NativeVmcs02ProgrammingResult{};
        Check(state, "hardware unrestricted entry preserves real or unpaged mode without loading stale PDPTEs",
            built && programmed.Succeeded() && hardware.fields[kVmcsFieldGuestCr0] == cr0 &&
            hardware.fields[kVmcsFieldGuestEfer] == 0x901 &&
            (hardware.fields[kVmcsFieldSecondaryControls] & 0x82U) == 0x82U &&
            hardware.fields.count(kVmcsFieldGuestPdptr0) == 0);
    }
    Vmcs02Fixture no_ept;
    PrepareLegacyGuest(no_ept);
    no_ept.l1[kVmcsFieldSecondaryControls] = 1U << 7;
    Check(state, "unrestricted guest requires EPT before a physical VMCS02 is published",
        no_ept.Build() == NativeVmcs02Status::InvalidControl &&
        no_ept.plan.failure_field == kVmcsFieldSecondaryControls && no_ept.plan.image.count == 0);
    Vmcs02Fixture explicit_efer;
    PrepareLegacyGuest(explicit_efer);
    explicit_efer.l1[kVmcsFieldEntryControls] |= 1U << 15;
    explicit_efer.l1[kVmcsFieldGuestEfer] = 0xD01;
    Check(state, "explicit inconsistent guest EFER remains intact for the processor's late guest-state check",
        explicit_efer.Build() == NativeVmcs02Status::Success && explicit_efer.Value(kVmcsFieldGuestEfer) == 0xD01);
}

void CheckRejection(TestState& state) {
    bool unsupported = true;
    for (const auto field : {kVmcsFieldPinControls, kVmcsFieldPrimaryControls, kVmcsFieldSecondaryControls,
                             kVmcsFieldEntryControls, kVmcsFieldExitControls}) {
        Vmcs02Fixture fixture;
        const u64 bit = field == kVmcsFieldPinControls ? 1ULL << 7 :
            field == kVmcsFieldPrimaryControls ? 1ULL << 21 :
            field == kVmcsFieldSecondaryControls ? 1ULL << 13 :
            field == kVmcsFieldEntryControls ? 1ULL << 22 : 1ULL << 23;
        fixture.l1[field] |= bit;
        unsupported &= fixture.Build() == NativeVmcs02Status::UnsupportedControl && fixture.plan.image.count == 0;
    }
    Check(state, "native02 rejects unsupported control dependencies before publishing an image", unsupported);
    Vmcs02Fixture missing;
    missing.l1.erase(kVmcsFieldGuestRip);
    Check(state, "native02 source failures publish no partially runnable image",
          missing.Build() == NativeVmcs02Status::SourceReadFailed && missing.plan.image.count == 0 &&
              missing.plan.failure_field == kVmcsFieldGuestRip);
    Vmcs02Fixture bindings;
    bindings.input.merged_msr_bitmap = 0xD001;
    Check(state, "native02 rejects an unaligned owned bitmap binding",
          bindings.Build() == NativeVmcs02Status::InvalidBinding && bindings.plan.image.count == 0);
    Vmcs02Fixture root_ept;
    root_ept.source.Put(kVmcsFieldSecondaryControls, 2);
    Check(state, "native02 borrowed EPT cannot be used when L0 also translates guest physical addresses",
          root_ept.Build() == NativeVmcs02Status::UnsupportedControl);
    Vmcs02Fixture lists;
    lists.l1[kVmcsFieldVmentryMsrLoadCount] = 1;
    lists.l1[kVmcsFieldVmentryMsrLoadAddress] = 0x1000;
    lists.input.vmx_misc_known = true;
    Check(state, "native02 cannot silently omit a virtual MSR list",
          lists.Build() == NativeVmcs02Status::UnsupportedControl && lists.plan.image.count == 0);
    Vmcs02Fixture scale;
    scale.l1[kVmcsFieldSecondaryControls] |= 1ULL << 25;
    scale.l1[kVmcsFieldTscMultiplier] = 0;
    Check(state, "native02 rejects a zero TSC multiplier before hardware control checks",
          scale.Build() == NativeVmcs02Status::InvalidControl && scale.plan.image.count == 0 &&
              scale.plan.failure_field == kVmcsFieldTscMultiplier);
    Vmcs02Fixture narrow;
    narrow.caps.vmx_basic |= 1ULL << 48;
    narrow.input.merged_msr_bitmap = 0x100001000ULL;
    Check(state, "native02 applies the VMX_BASIC 32-bit restriction to owned MSR bitmap bindings",
          narrow.Build() == NativeVmcs02Status::InvalidBinding);
    narrow.input.merged_msr_bitmap = 0xD000;
    narrow.l1[kVmcsFieldIoBitmapA] = 0x100001000ULL;
    Check(state, "native02 applies the VMX_BASIC 32-bit restriction to borrowed IO bitmaps",
          narrow.Build() == NativeVmcs02Status::InvalidControl);
    narrow.l1[kVmcsFieldIoBitmapA] = 0xA000;
    narrow.l1[kVmcsFieldMsrBitmap] = 0x100001000ULL;
    Check(state, "native02 validates the original L1 MSR bitmap before replacing its hardware address",
          narrow.Build() == NativeVmcs02Status::InvalidControl);
    narrow.l1[kVmcsFieldMsrBitmap] = 0xC000;
    narrow.l1[kVmcsFieldEptPointer] = 0x10080001EULL;
    Check(state, "native02 does not extend bitmap address restrictions to EPT roots",
          narrow.Build() == NativeVmcs02Status::Success && narrow.plan.ept_pointer == 0x10080001EULL);
    Vmcs02Fixture protection;
    protection.source.Put(kVmcsFieldExitControls, 1U << 9);
    Check(state, "native02 refuses a root profile without PAT EFER and debug restoration",
          protection.Build() == NativeVmcs02Status::UnsupportedControl && protection.plan.image.count == 0);
    Vmcs02Fixture root_guard;
    root_guard.source.Put(kVmcsFieldPrimaryControls, 0x93000000);
    Check(state, "native02 cannot silently drop an unimplemented root IO intercept",
          root_guard.Build() == NativeVmcs02Status::UnsupportedControl);
    root_guard.source.Put(kVmcsFieldPrimaryControls, 0x90000000);
    root_guard.source.Put(kVmcsFieldPageFaultErrorCodeMask, 1);
    Check(state, "native02 cannot replace an unimplemented root page-fault predicate",
          root_guard.Build() == NativeVmcs02Status::UnsupportedControl);
    Vmcs02Fixture all_msrs;
    all_msrs.source.Put(kVmcsFieldPrimaryControls, 1ULL << 31);
    Check(state, "native02 cannot replace a root all-MSR policy with a selective bitmap",
          all_msrs.Build() == NativeVmcs02Status::UnsupportedControl);
    Vmcs02Fixture forbidden;
    forbidden.caps.pin_controls.allowed_one &= ~(1ULL << 7);
    forbidden.l1[kVmcsFieldPinControls] = 1ULL << 7;
    Check(state, "native02 distinguishes architecturally forbidden controls from unimplemented valid controls",
          forbidden.Build() == NativeVmcs02Status::InvalidControl &&
              forbidden.plan.failure_field == kVmcsFieldPinControls && forbidden.plan.image.count == 0);
    Vmcs02Fixture vpid;
    vpid.l1[kVmcsFieldVpid] = 0;
    Check(state, "native02 validates a virtual VPID even when its physical VPID is disabled",
          vpid.Build() == NativeVmcs02Status::InvalidControl && vpid.plan.failure_field == kVmcsFieldVpid);
}

void CheckNmiControls(TestState& state) {
    constexpr u32 nmi = 1U << 3, virtual_nmi = 1U << 5;
    constexpr u32 window = 1U << 22, acknowledge = 1U << 15;
    for (u32 mode = 0; mode < 4; ++mode) {
        Vmcs02Fixture f;
        const u32 pin = mode == 0 ? 0 : mode == 1 ? nmi : nmi | virtual_nmi;
        f.l1[kVmcsFieldPinControls] = pin;
        f.l1[kVmcsFieldExitControls] |= acknowledge;
        if (mode == 3) f.l1[kVmcsFieldPrimaryControls] |= window;
        const bool built = f.Build() == NativeVmcs02Status::Success;
        Check(state, "native02 accepts L1 NMI modes and the paired ACK request without forcing root ACK",
            built && f.plan.virtual_pin == pin && f.Value(kVmcsFieldPinControls) == pin &&
            (f.Value(kVmcsFieldPrimaryControls) & window) == (mode == 3 ? window : 0) &&
            (f.plan.virtual_exit & acknowledge) != 0 && (f.Value(kVmcsFieldExitControls) & acknowledge) == 0);
        PhysicalOps physical;
        Check(state, "L1 NMI controls use the shared physical programming and readback path",
            built && ProgramNativeVmcs02(physical, kVmcs01, kVmcs02, f.plan).Succeeded() &&
            physical.fields[kVmcsFieldPinControls] == pin &&
            (physical.fields[kVmcsFieldPrimaryControls] & window) == (mode == 3 ? window : 0));
    }
    for (u32 mode = 0; mode < 3; ++mode) {
        Vmcs02Fixture f;
        f.l1[kVmcsFieldPinControls] = mode == 0 ? virtual_nmi : mode == 1 ? 0 : nmi;
        if (mode != 0) f.l1[kVmcsFieldPrimaryControls] |= window;
        Check(state, "native02 rejects inconsistent NMI control dependencies as error7 candidates",
            f.Build() == NativeVmcs02Status::InvalidControl && f.plan.image.count == 0 &&
            f.plan.failure_field == (mode == 0 ? kVmcsFieldPinControls : kVmcsFieldPrimaryControls));
    }
    for (const auto bit : {nmi, virtual_nmi}) {
        Vmcs02Fixture f;
        f.l1[kVmcsFieldPinControls] = nmi | virtual_nmi;
        f.caps.pin_controls.allowed_one &= ~static_cast<u64>(bit);
        Check(state, "NMI support still requires positive physical control capability",
            f.Build() == NativeVmcs02Status::InvalidControl && f.plan.image.count == 0);
    }
    Vmcs02Fixture injected;
    injected.l1[kVmcsFieldPinControls] = nmi | virtual_nmi;
    injected.l1[kVmcsFieldVmentryIntrInfo] = 0x80000202;
    injected.l1[kVmcsFieldGuestInterruptibilityInfo] = 8;
    Check(state, "blocked virtual NMI injection remains a late guest-state check rather than control error7",
        injected.Build() == NativeVmcs02Status::Success &&
        injected.Value(kVmcsFieldVmentryIntrInfo) == 0x80000202 &&
        injected.Value(kVmcsFieldGuestInterruptibilityInfo) == 8);
    for (const u32 pin : {1U, 1U << 3, 1U << 5, 1U << 6}) {
        Vmcs02Fixture f;
        f.source.Put(kVmcsFieldPinControls, pin);
        Check(state, "L1 NMI support cannot silently replace a different Root pin policy",
            f.Build() == NativeVmcs02Status::UnsupportedControl && f.plan.image.count == 0 &&
            f.plan.failure_field == kVmcsFieldPinControls);
    }
    for (const u32 root_window : {0U, window}) {
        for (const u32 child_pin : {0U, nmi, nmi | virtual_nmi}) {
            Vmcs02Fixture f;
            f.source.Put(kVmcsFieldPinControls, 0x16U | nmi | virtual_nmi);
            u64 primary = 0;
            f.source.Get(kVmcsFieldPrimaryControls, primary);
            f.source.Put(kVmcsFieldPrimaryControls, primary | root_window);
            f.l1[kVmcsFieldPinControls] = child_pin;
            Check(state, "Root paired NMI and dynamic window do not replace L1 controls",
                f.Build() == NativeVmcs02Status::Success && f.plan.virtual_pin == child_pin &&
                f.Value(kVmcsFieldPinControls) == child_pin &&
                (f.Value(kVmcsFieldPrimaryControls) & window) == 0);
        }
    }
    Vmcs02Fixture mandatory;
    mandatory.caps.pin_controls.mandatory_one = 0x16;
    mandatory.source.Put(kVmcsFieldPinControls, 0x16);
    mandatory.l1[kVmcsFieldPinControls] = 0x16U | nmi | virtual_nmi;
    mandatory.l1[kVmcsFieldPrimaryControls] |= window;
    Check(state, "NMI controls preserve mandatory pin bits from the sampled CPU capability",
        mandatory.Build() == NativeVmcs02Status::Success &&
        mandatory.plan.virtual_pin == (0x16U | nmi | virtual_nmi) &&
        mandatory.Value(kVmcsFieldPinControls) == (0x16U | nmi | virtual_nmi));
}

void CheckMsrBitmaps(TestState& state) {
    u8 child[kNestedPageSize]{}, root[kNestedPageSize]{}, merged[kNestedPageSize]{};
    child[0x400] = 4;
    root[0xDA0 / 8] = 1;
    root[0x800 + 0xDA0 / 8] = 1;
    const bool ready = MergeNativeMsrBitmaps(child, root, merged);
    Check(state, "native02 merged bitmap preserves independent L1 and L0 MSR intercepts",
          ready && NativeMsrBitmapIntercepts(merged, true, 0xC0000002, false) &&
              NativeMsrBitmapIntercepts(merged, true, 0xDA0, false) &&
              NativeMsrBitmapIntercepts(merged, true, 0xDA0, true) &&
              !NativeMsrBitmapIntercepts(merged, true, 0x10, false) &&
              !NativeMsrBitmapIntercepts(child, true, 0xDA0, true) && child[0x400] == 4);
    Check(state, "native02 reflects MSRs outside the bitmap ranges and when the virtual bitmap is disabled",
          NativeMsrBitmapIntercepts(child, true, 0x2000, false) &&
              NativeMsrBitmapIntercepts(child, true, 0xC0002000, true) &&
              NativeMsrBitmapIntercepts(nullptr, false, 0x10, false));
    Check(state, "native02 bitmap merge rejects missing backing",
          !MergeNativeMsrBitmaps(nullptr, root, merged) && !MergeNativeMsrBitmaps(child, nullptr, merged) &&
              !MergeNativeMsrBitmaps(child, root, nullptr));
}

void CheckSoftwareExitArea(TestState& state) {
    Vmcs02Fixture f;
    f.input.vmx_misc_known = true;
    f.caps.generation = 19;
    f.caps.logical_index = 3;
    f.caps.vmx_basic = 6ULL << 50;
    f.l1[kVmcsFieldExitMsrStoreCount] = 2;
    f.l1[kVmcsFieldVmexitMsrStoreAddress] = 0x1000;
    f.l1[kVmcsFieldExitMsrLoadCount] = 3;
    f.l1[kVmcsFieldVmexitMsrLoadAddress] = 0x1010;
    Check(state, "virtual exit lists retain their default refusal without an explicit software area",
        f.Build() == NativeVmcs02Status::UnsupportedControl);
    NativeMsrExitArea area{};
    area.source.status = NativeMsrListsStatus::Success;
    area.source.max_entries = 512;
    area.source.ranges[1] = {0x1000, 2};
    area.source.ranges[2] = {0x1010, 3};
    area.capability_generation = 19;
    area.cpu = 3;
    area.ready = true;
    f.input.exit_msrs = &area;
    const bool built = f.Build() == NativeVmcs02Status::Success;
    Check(state, "software exit lists preserve original descriptors while explicitly disabling all physical exit list fields",
        built && f.Value(kVmcsFieldExitMsrStoreCount) == 0 && f.Value(kVmcsFieldExitMsrLoadCount) == 0 &&
            f.Value(kVmcsFieldVmexitMsrStoreAddress) == 0 && f.Value(kVmcsFieldVmexitMsrLoadAddress) == 0 &&
            f.plan.msr_lists.ranges[1].count == 2 && f.plan.msr_lists.ranges[2].address == 0x1010);
    PhysicalOps physical;
    Check(state, "all physical zero fields are programmed and read back by the real shared transaction",
        built && ProgramNativeVmcs02(physical, kVmcs01, kVmcs02, f.plan).Succeeded() &&
            physical.fields[kVmcsFieldExitMsrStoreCount] == 0 && physical.fields[kVmcsFieldVmexitMsrLoadAddress] == 0);
    bool recovered = true;
    for (const auto field : {kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
         kVmcsFieldVmexitMsrStoreAddress, kVmcsFieldVmexitMsrLoadAddress}) {
        PhysicalOps write, read;
        write.fail_write = field;
        read.fail_read = field;
        recovered &= built && !ProgramNativeVmcs02(write, kVmcs01, kVmcs02, f.plan).Succeeded() &&
            !ProgramNativeVmcs02(read, kVmcs01, kVmcs02, f.plan).Succeeded() && write.current == kVmcs01 && read.current == kVmcs01;
    }
    Check(state, "every physical exit list field failure recovers01 before returning", recovered);
    bool mismatch = true;
    for (u32 change = 0; change < 6; ++change) {
        const auto saved = area;
        if (change == 0) area.ready = false;
        if (change == 1) area.source.ranges[1].address += 16;
        if (change == 2) ++area.source.ranges[2].count;
        if (change == 3) ++area.capability_generation;
        if (change == 4) ++area.cpu;
        if (change == 5) ++area.source.max_entries;
        mismatch &= f.Build() == NativeVmcs02Status::InvalidBinding;
        area = saved;
    }
    Check(state, "invalid software exit area identity cannot be attributed to a guest control error", mismatch);
    f.l1[kVmcsFieldVmentryMsrLoadCount] = 1;
    f.l1[kVmcsFieldVmentryMsrLoadAddress] = 0x2000;
    NativeMsrEntryArea entry{{0x2000, 1}, 0xE000, 19, 3, true};
    area.source.ranges[0] = entry.source;
    f.input.entry_msrs = &entry;
    Check(state, "owned entry and software exit areas rebuild as one complete plan without making hardware exit tables executable",
        f.Build() == NativeVmcs02Status::Success && f.Value(kVmcsFieldVmentryMsrLoadAddress) == 0xE000 &&
            f.Value(kVmcsFieldExitMsrStoreCount) == 0);
    f.source.Put(kVmcsFieldExitMsrStoreCount, 1);
    Check(state, "a virtual permit cannot authorize a nonzero physical Root01 list or request another preflight",
        f.Build() == NativeVmcs02Status::UnsupportedControl &&
            !NeedsNativeMsrListPreflight(NativeVmcs02Status::UnsupportedControl, f.plan));
}

void CheckOwnedEntryArea(TestState& state) {
    Vmcs02Fixture f;
    f.input.vmx_misc_known = true;
    f.caps.generation = 19;
    f.caps.logical_index = 3;
    f.caps.vmx_basic = 6ULL << 50;
    f.l1[kVmcsFieldVmentryMsrLoadCount] = 2;
    f.l1[kVmcsFieldVmentryMsrLoadAddress] = 0x1000;
    NativeMsrEntryArea area{{0x1000, 2}, 0xD800, 19, 3, true};
    Check(state, "nonzero native entry lists remain unavailable without an explicit owned area",
        f.Build() == NativeVmcs02Status::UnsupportedControl);
    f.input.entry_msrs = &area;
    const bool built = f.Build() == NativeVmcs02Status::Success;
    Check(state, "native02 programs owned entry HPA and count while retaining the original L1 descriptor",
        built && f.Value(kVmcsFieldVmentryMsrLoadAddress) == 0xD800 && f.Value(kVmcsFieldVmentryMsrLoadCount) == 2 &&
            f.plan.msr_lists.ranges[0].address == 0x1000 && f.plan.msr_lists.ranges[0].count == 2 &&
            f.Value(kVmcsFieldGuestDebugctl) == 0);
    PhysicalOps ops;
    Check(state, "owned entry area fields participate in the actual programming and readback transaction",
        built && ProgramNativeVmcs02(ops, kVmcs01, kVmcs02, f.plan).Succeeded() &&
            ops.fields[kVmcsFieldVmentryMsrLoadAddress] == 0xD800 && ops.fields[kVmcsFieldVmentryMsrLoadCount] == 2);
    bool failures = built;
    for (const u32 field : {kVmcsFieldVmentryMsrLoadAddress, kVmcsFieldVmentryMsrLoadCount}) {
        PhysicalOps write;
        write.fail_write = field;
        const auto first = ProgramNativeVmcs02(write, kVmcs01, kVmcs02, f.plan);
        PhysicalOps read;
        read.fail_read = field;
        const auto second = ProgramNativeVmcs02(read, kVmcs01, kVmcs02, f.plan);
        failures &= !first.Succeeded() && first.failure_field == field && first.ownership.probe_released &&
            !second.Succeeded() && second.failure_field == field && second.ownership.original_current;
    }
    Check(state, "entry address or count programming failures recover the original VMCS", failures);
    bool rejected = true;
    for (u32 change = 0; change < 6; ++change) {
        const auto saved = area;
        switch (change) {
            case 0: area.ready = false; break;
            case 1: ++area.source.count; break;
            case 2: area.source.address += 16; break;
            case 3: ++area.capability_generation; break;
            case 4: ++area.cpu; break;
            default: ++area.physical; break;
        }
        rejected &= f.Build() == NativeVmcs02Status::InvalidBinding;
        area = saved;
    }
    Check(state, "owned entry area mismatches cannot become guest control errors or executable plans", rejected);
    f.l1[kVmcsFieldVmentryMsrLoadCount] = 0;
    Check(state, "a new zero entry count clears stale owned physical fields without trusting VMCLEAR contents",
        f.Build() == NativeVmcs02Status::Success && f.Value(kVmcsFieldVmentryMsrLoadCount) == 0 &&
            f.Value(kVmcsFieldVmentryMsrLoadAddress) == 0);
}

void CheckProgramming(TestState& state) {
    Vmcs02Fixture fixture;
    if (fixture.Build() != NativeVmcs02Status::Success) {
        Check(state, "native02 hardware programming requires an executable plan", false);
        return;
    }
    PhysicalOps ops;
    const auto result = ProgramNativeVmcs02(ops, kVmcs01, kVmcs02, fixture.plan);
    Check(state, "native02 programming verifies every field and invalidates borrowed EPT before selection",
          result.Succeeded() && result.touched && !result.ownership.original_current &&
              result.verified == fixture.plan.image.count && ops.current == kVmcs02 &&
              ops.invalidated == fixture.plan.ept_pointer && ops.clears == 1 && ops.loads == 1);
    bool recovered = true;
    bool read_recovered = true;
    for (u32 index = 0; index < fixture.plan.image.count; ++index) {
        const auto& field = fixture.plan.image.fields[index];
        PhysicalOps failing;
        failing.fail_write = field.field;
        const auto failed = ProgramNativeVmcs02(failing, kVmcs01, kVmcs02, fixture.plan);
        recovered &= !failed.Succeeded() && failed.failure_field == field.field &&
            failed.ownership.original_current && failed.ownership.probe_released && failing.current == kVmcs01;
        PhysicalOps unreadable;
        unreadable.fail_read = field.field;
        const auto read_failed = ProgramNativeVmcs02(unreadable, kVmcs01, kVmcs02, fixture.plan);
        read_recovered &= !read_failed.Succeeded() && read_failed.failure_field == field.field &&
            read_failed.failure == NativeVmcsSwitchStep::ReadProbeField && read_failed.ownership.original_current &&
            read_failed.ownership.probe_released;
    }
    Check(state, "every native02 field write failure clears 02 and verifies recovery to 01", recovered);
    Check(state, "every native02 field readback failure clears 02 and verifies recovery to 01", read_recovered);
    bool setup_recovered = true;
    for (const bool load : {false, true}) {
        PhysicalOps failure;
        if (load) failure.fail_load = 1;
        else failure.fail_clear = 1;
        const auto failed = ProgramNativeVmcs02(failure, kVmcs01, kVmcs02, fixture.plan);
        setup_recovered &= !failed.Succeeded() && failed.ownership.original_current && failed.ownership.probe_released &&
            failure.writes == 0;
    }
    Check(state, "native02 initial clear and load failures still recover the owning VMCS", setup_recovered);
    PhysicalOps alias;
    alias.alias = true;
    const auto clobbered = ProgramNativeVmcs02(alias, kVmcs01, kVmcs02, fixture.plan);
    Check(state, "native02 verifies earlier fields after later writes can alias them",
          !clobbered.Succeeded() && clobbered.failure_field == kVmcsFieldGuestRip &&
              clobbered.ownership.original_current && clobbered.ownership.probe_released);
    PhysicalOps corrupt;
    corrupt.corrupt = kVmcsFieldGuestRip;
    const auto mismatch = ProgramNativeVmcs02(corrupt, kVmcs01, kVmcs02, fixture.plan);
    Check(state, "native02 readback mismatch cannot escape as a selected entry",
          !mismatch.Succeeded() && mismatch.failure == NativeVmcsSwitchStep::VerifyProbeField &&
              mismatch.ownership.original_current && mismatch.ownership.probe_released);
    PhysicalOps invalidation;
    invalidation.fail_invalidate = true;
    const auto stale = ProgramNativeVmcs02(invalidation, kVmcs01, kVmcs02, fixture.plan);
    Check(state, "failed physical INVEPT recovers 01 instead of entering with stale translations",
          !stale.Succeeded() && stale.invalidation_failed && stale.ownership.original_current && stale.ownership.probe_released);
    PhysicalOps foreign;
    foreign.foreign = true;
    const auto owner = ProgramNativeVmcs02(foreign, kVmcs01, kVmcs02, fixture.plan);
    Check(state, "native02 refuses an unexpected current VMCS before mutation",
          !owner.touched && foreign.clears == 0 && foreign.loads == 0 && foreign.writes == 0);
    PhysicalOps recovery;
    recovery.fail_write = kVmcsFieldGuestRip;
    recovery.fail_load = 2;
    const auto lost = ProgramNativeVmcs02(recovery, kVmcs01, kVmcs02, fixture.plan);
    Check(state, "native02 recovery failure remains distinguishable from a recoverable programming failure",
          !lost.Succeeded() && lost.ownership.recovery_failure == NativeVmcsSwitchStep::RestoreOriginal &&
              !lost.ownership.original_current);
}

void CheckPerfControls(TestState& state) {
    Vmcs02Fixture entry_only;
    entry_only.l1[kVmcsFieldEntryControls] |= 1U << 13;
    entry_only.l1[kVmcsFieldGuestPerfGlobalCtrl] = 3;
    Check(state, "native02 PERF entry load is independent of the virtual host exit load",
        entry_only.Build() == NativeVmcs02Status::Success && entry_only.Value(kVmcsFieldGuestPerfGlobalCtrl) == 3);
    Vmcs02Fixture exit_only;
    exit_only.l1[kVmcsFieldExitControls] |= 1U << 12;
    u64 ignored = 0;
    Check(state, "native02 PERF host exit load does not read an unused guest PERF entry field",
        exit_only.Build() == NativeVmcs02Status::Success &&
        !exit_only.plan.image.Get(kVmcsFieldGuestPerfGlobalCtrl, ignored));
    Vmcs02Fixture perf;
    perf.l1[kVmcsFieldEntryControls] |= 1U << 13;
    perf.l1[kVmcsFieldExitControls] |= 1U << 12;
    perf.l1[kVmcsFieldGuestPerfGlobalCtrl] = 0x700000001ULL;
    Check(state, "native02 supports virtual PERF entry and host loads while retaining the physical L0 exit policy",
        perf.Build() == NativeVmcs02Status::Success && perf.Value(kVmcsFieldGuestPerfGlobalCtrl) == 0x700000001ULL &&
        (perf.Value(kVmcsFieldEntryControls) & (1U << 13)) != 0 &&
        (perf.Value(kVmcsFieldExitControls) & (1U << 12)) == 0);
    u64 root_exit = 0;
    perf.source.Get(kVmcsFieldExitControls, root_exit);
    perf.source.Put(kVmcsFieldExitControls, root_exit | (1U << 12));
    Check(state, "native02 rejects a root PERF load even when the virtual host load is supported",
        perf.Build() == NativeVmcs02Status::UnsupportedControl && perf.plan.image.count == 0);
}

void CheckEntryEvents(TestState& state) {
    Vmcs02Fixture invalid;
    invalid.l1[kVmcsFieldVmentryIntrInfo] = 0x80000100;
    Check(state, "native02 rejects malformed entry events before any physical image is published",
        invalid.Build() == NativeVmcs02Status::InvalidControl && invalid.plan.image.count == 0 &&
        invalid.plan.failure_field == kVmcsFieldVmentryIntrInfo);
    Vmcs02Fixture ignored;
    ignored.l1[kVmcsFieldVmentryIntrInfo] = 0x7FFFFFFF;
    ignored.l1.erase(kVmcsFieldVmentryExceptionErrorCode);
    ignored.l1.erase(kVmcsFieldVmentryInstructionLength);
    Check(state, "native02 does not require unused injection payload fields or alter the original virtual event",
        ignored.Build() == NativeVmcs02Status::Success && ignored.Value(kVmcsFieldVmentryIntrInfo) == 0x7FFFFFFF &&
        ignored.Value(kVmcsFieldVmentryExceptionErrorCode) == 0 && ignored.Value(kVmcsFieldVmentryInstructionLength) == 0 &&
        ignored.l1[kVmcsFieldVmentryIntrInfo] == 0x7FFFFFFF);
    Vmcs02Fixture software;
    software.l1[kVmcsFieldVmentryIntrInfo] = 0x80000480;
    software.l1[kVmcsFieldVmentryInstructionLength] = 0;
    software.input.vmx_misc_known = true;
    Check(state, "native02 returns a virtual control failure for unsupported zero length software injection",
        software.Build() == NativeVmcs02Status::InvalidControl && software.plan.image.count == 0 &&
        software.plan.failure_field == kVmcsFieldVmentryInstructionLength);
    software.input.vmx_misc = 1ULL << 30;
    Check(state, "native02 accepts a cached supported zero length software event without rewriting VMCS12",
        software.Build() == NativeVmcs02Status::Success && software.Value(kVmcsFieldVmentryInstructionLength) == 0 &&
        software.l1[kVmcsFieldVmentryIntrInfo] == 0x80000480);
    Vmcs02Fixture code;
    code.l1[kVmcsFieldVmentryIntrInfo] = 0x80000B0D;
    code.l1[kVmcsFieldVmentryExceptionErrorCode] = 0x10000;
    Check(state, "native02 invalid entry error code is attributed to L1 rather than deferred as a physical VMfail",
        code.Build() == NativeVmcs02Status::InvalidControl && code.plan.image.count == 0 &&
        code.plan.failure_field == kVmcsFieldVmentryExceptionErrorCode);
    code.l1[kVmcsFieldVmentryExceptionErrorCode] = 0xFFFF;
    code.l1.erase(kVmcsFieldVmentryInstructionLength);
    Check(state, "native02 programs a valid hardware event without requiring an ignored instruction length field",
        code.Build() == NativeVmcs02Status::Success && code.Value(kVmcsFieldVmentryExceptionErrorCode) == 0xFFFF &&
        code.Value(kVmcsFieldVmentryInstructionLength) == 0);
    const bool had_image = code.plan.image.count != 0 && code.plan.ept_pointer != 0;
    code.l1[kVmcsFieldVmentryIntrInfo] = 0x80000100;
    Check(state, "native02 a failed replacement event clears both the prior runnable image and EPT pointer",
        had_image && code.Build() == NativeVmcs02Status::InvalidControl && code.plan.image.count == 0 &&
        code.plan.ept_pointer == 0);
    software.input.vmx_misc_known = false;
    Check(state, "native02 missing zero length capability proof cannot become a fabricated virtual control error",
        software.Build() == NativeVmcs02Status::CapabilitiesUnavailable && software.plan.image.count == 0);
}

void CheckMsrListControls(TestState& state) {
    constexpr u32 counts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount};
    constexpr u32 addresses[] = {kVmcsFieldVmentryMsrLoadAddress, kVmcsFieldVmexitMsrStoreAddress, kVmcsFieldVmexitMsrLoadAddress};
    bool invalid = true, missing = true;
    for (u32 kind = 0; kind < 3; ++kind) {
        Vmcs02Fixture fixture;
        fixture.input.vmx_misc_known = true;
        fixture.l1[counts[kind]] = 1;
        fixture.l1[addresses[kind]] = 1;
        invalid &= fixture.Build() == NativeVmcs02Status::InvalidControl && fixture.plan.image.count == 0 &&
            fixture.plan.failure_field == addresses[kind];
        fixture.l1[addresses[kind]] = (1ULL << 48) - 16;
        fixture.l1[counts[kind]] = 2;
        invalid &= fixture.Build() == NativeVmcs02Status::InvalidControl && fixture.plan.failure_field == addresses[kind];
        fixture.caps.vmx_basic |= 1ULL << 48;
        fixture.l1[addresses[kind]] = 0x100000000ULL;
        invalid &= fixture.Build() == NativeVmcs02Status::InvalidControl && fixture.plan.failure_field == addresses[kind];
        fixture.l1[counts[kind]] = 0x100000000ULL;
        invalid &= fixture.Build() == NativeVmcs02Status::InvalidControl && fixture.plan.failure_field == counts[kind];
        fixture.l1[counts[kind]] = 1;
        fixture.l1.erase(addresses[kind]);
        missing &= fixture.Build() == NativeVmcs02Status::SourceReadFailed && fixture.plan.image.count == 0 &&
            fixture.plan.failure_field == addresses[kind];
    }
    Check(state, "actual02 builder diagnoses each nonzero MSR list address before execution policy", invalid);
    Check(state, "actual02 builder retains missing list address as a backend read failure", missing);
    Vmcs02Fixture ranges;
    ranges.input.vmx_misc_known = true;
    for (u32 kind = 0; kind < 3; ++kind) {
        ranges.l1[counts[kind]] = kind + 1U;
        ranges.l1[addresses[kind]] = 0x1000ULL + kind * 16;
    }
    Check(state, "actual02 builder retains validated overlapping ranges while the MSR transfer engine is unavailable",
        ranges.Build() == NativeVmcs02Status::UnsupportedControl && ranges.plan.image.count == 0 &&
            ranges.plan.msr_lists.status == NativeMsrListsStatus::Success &&
            ranges.plan.msr_lists.ranges[0].count == 1 && ranges.plan.msr_lists.ranges[1].address == 0x1010 &&
            ranges.plan.msr_lists.ranges[2].count == 3 && ranges.plan.msr_lists.max_entries == 512);
    ranges.l1[counts[0]] = 513;
    Check(state, "actual02 builder rejects unsafe list capacity without fabricating a guest VMfail",
        ranges.Build() == NativeVmcs02Status::UnsupportedControl && ranges.plan.image.count == 0 &&
            ranges.plan.msr_lists.status == NativeMsrListsStatus::CapacityExceeded &&
            ranges.plan.failure_field == kVmcsFieldVmentryMsrLoadCount);
    ranges.input.vmx_misc_known = false;
    ranges.l1[counts[0]] = 1;
    Check(state, "actual02 builder requires sampled list capacity before accepting nonzero descriptors",
        ranges.Build() == NativeVmcs02Status::CapabilitiesUnavailable && ranges.plan.image.count == 0 &&
            ranges.plan.msr_lists.status == NativeMsrListsStatus::CapabilitiesUnavailable);
    ranges.input.vmx_misc_known = true;
    ranges.input.vmx_misc = 7ULL << 25;
    ranges.l1[counts[0]] = 4096;
    Check(state, "actual02 builder preserves the full sampled list capacity while execution remains unavailable",
        ranges.Build() == NativeVmcs02Status::UnsupportedControl && ranges.plan.msr_lists.max_entries == 4096 &&
            ranges.plan.msr_lists.ranges[0].count == 4096);
    Vmcs02Fixture empty;
    Check(state, "actual02 empty list planning records validated descriptors without requiring capacity sampling",
        empty.Build() == NativeVmcs02Status::Success && empty.plan.msr_lists.status == NativeMsrListsStatus::Success);
}

}  // namespace

void RunNativeVmcs02Contract(TestState& state) {
    CheckVirtualControlContract(state);
    CheckVirtualActivityContract(state);
    CheckImages(state);
    CheckPreemptionTimerFields(state);
    CheckPreemptionTimerRoundTrip(state);
    CheckExternalInterrupts(state);
    CheckLegacyGuests(state);
    CheckLegacyHostFailure(state);
    CheckUnrestrictedGuests(state);
    CheckRejection(state);
    CheckNmiControls(state);
    CheckMsrBitmaps(state);
    CheckProgramming(state);
    CheckPerfControls(state);
    CheckEntryEvents(state);
    CheckMsrListControls(state);
    CheckOwnedEntryArea(state);
    CheckSoftwareExitArea(state);
}

}  // namespace knhv_tests
