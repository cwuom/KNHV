#include "test_support.h"
#include "knhv_native_launch_recovery_program.h"

#include <map>
#include <cstring>

namespace knhv_tests {
namespace {
using namespace knhv;
using Status = NativeLaunchRecoveryProgramStatus;
using V = NativeLaunchValue;
constexpr u64 kUpper = 0xFFFF800000000000ULL;
VmxControlCapability Pair(u64 mandatory = 0, u64 allowed = 0xFFFFFFFFULL) {
    return {sizeof(VmxControlCapability), 1, 1, 0, mandatory, allowed};
}
struct Fixture {
    VmxCapabilitySample caps{};
    NativeLaunchSnapshot source{};
    NativeLaunchRecoveryProgram plan{};
    NativeLaunchRecoveryProgramInput input{};
    Fixture() {
        caps.size = sizeof(caps); caps.version = 1; caps.generation = 9;
        caps.status = kVmxCapabilitySampleCollected; caps.vmx_basic = 1;
        caps.feature_control = 5;
        caps.pin_controls = Pair(); caps.primary_controls = Pair(); caps.secondary_controls = Pair();
        caps.entry_controls = Pair(); caps.exit_controls = Pair();
        caps.tertiary_controls = {sizeof(VmxControlCapability), 1, 2, 0, 0, ~u64{0}};
        caps.cr0_fixed0 = 0x80000021; caps.cr0_fixed1 = 0xFFFFFFFF;
        caps.cr4_fixed0 = 0x2020; caps.cr4_fixed1 = 0xFFFFFFFF;
        source.ready = true; source.cpu_linear_bits = 48;
        source.Set(V::Cpu, 0); source.Set(V::LinearBits, 48); source.Set(V::PhysicalBits, 48);
        source.Set(V::Owner, kUpper + 0x1000); source.Set(V::Vmcs, 0x2000);
        source.Set(V::GdtBase, kUpper + 0x4000); source.Set(V::GdtLimit, 0x7F);
        source.Set(V::IdtBase, kUpper + 0x5000); source.Set(V::IdtLimit, 0xFFF);
        source.root_count = kNativeLaunchRootBaseCount;
        for (u32 i = 0; i < source.root_count; ++i) source.root[i] = {kNativeLaunchRootBaseFields[i], 0};
        Set(kVmcsFieldHostCr0, 0x80010033); Set(kVmcsFieldHostCr3, 0x6000);
        Set(kVmcsFieldHostCr4, 0x2020); Set(kVmcsFieldHostEfer, 0xD01);
        Set(kVmcsFieldHostPat, 0x0007040600070406ULL);
        Set(kVmcsFieldHostCsSelector, 0x10); Set(kVmcsFieldHostTrSelector, 0x40);
        Set(kVmcsFieldHostTrBase, kUpper + 0x7000); Set(kVmcsFieldHostGsBase, kUpper + 0x8000);
        Set(kVmcsFieldHostGdtrBase, source.Get(V::GdtBase));
        Set(kVmcsFieldHostIdtrBase, kUpper + 0x9000);
        Set(kVmcsFieldHostSysenterCs, 0x10); Set(kVmcsFieldHostSysenterEsp, kUpper + 0xA000);
        Set(kVmcsFieldHostSysenterEip, kUpper + 0xB000);
        source.segments[1] = {0, {0x00AF9B000000FFFFULL, 0}, 0xFFFFFFFF, 0xA09B, 0x10};
        source.segments[6].ar = 0x10000;
        source.segments[7] = {kUpper + 0x7000, {0x8B0070000067ULL, 0xFFFF8000}, 0x67, 0x8B, 0x40};
        input = {&caps, &source, kUpper + 0x10000, kUpper + 0x20000,
            kUpper + 0x30000, kUpper + 0x40000, 0x5000, 48, 48};
    }
    void Set(u32 field, u64 value) {
        for (u32 i = 0; i < source.root_count && i < kNativeLaunchRootCapacity; ++i)
            if (source.root[i].field == field) { source.root[i].value = value; return; }
    }
    bool Build() { return BuildNativeLaunchRecoveryProgram(input, plan); }
};
bool Find(const NativeLaunchRecoveryProgram& plan, u32 field, u64& value) {
    for (u32 i = 0; i < plan.count && i < kNativeLaunchRecoveryFieldCapacity; ++i)
        if (plan.fields[i].field == field) { value = plan.fields[i].value; return true; }
    return false;
}
bool Equals(const NativeLaunchRecoveryProgram& plan, u32 field, u64 expected) {
    u64 value = 0; return Find(plan, field, value) && value == expected;
}
struct Hardware {
    std::map<u32, u64> fields;
    u32 identities = 0, allows = 0, writes = 0, reads = 0;
    u32 fail_identity = 0, fail_allow = 0, fail_write = 0, fail_read = 0, corrupt_read = 0;
    bool Identity() { return ++identities != fail_identity; }
    bool Allows(u32, u64) { return ++allows != fail_allow; }
    bool Write(u32 field, u64 value) { if (++writes == fail_write) return false; fields[field] = value; return true; }
    bool Read(u32 field, u64& value) {
        if (++reads == fail_read) return false;
        value = fields[field] ^ (reads == corrupt_read ? 1ULL : 0ULL); return true;
    }
};
void Positive(TestState& state) {
    Fixture f;
    const auto source = f.source; const auto caps = f.caps;
    Check(state, "a complete independent recovery VMCS plan builds", f.Build());
    Check(state, "building does not claim hardware programming", f.plan.planned && !f.plan.ready && f.plan.written == 0);
    Check(state, "the complete plan has independent code and stack endpoints",
        Equals(f.plan, kVmcsFieldGuestRip, f.input.guest_rip) && Equals(f.plan, kVmcsFieldHostRip, f.input.host_rip) &&
        Equals(f.plan, kVmcsFieldGuestRsp, f.input.guest_rsp) && Equals(f.plan, kVmcsFieldHostRsp, f.input.host_rsp));
    Check(state, "recovery uses trusted root CR3 and blocks physical NMIs",
        Equals(f.plan, kVmcsFieldGuestCr3, 0x6000) && Equals(f.plan, kVmcsFieldGuestInterruptibilityInfo, 8));
    Check(state, "the private guest has a valid long CS null SS and exact native TR",
        Equals(f.plan, kVmcsFieldGuestCsArBytes, 0xA09B) && Equals(f.plan, kVmcsFieldGuestSsArBytes, 0x10000) &&
        Equals(f.plan, kVmcsFieldGuestTrLimit, 0x67) && Equals(f.plan, kVmcsFieldGuestTrArBytes, 0x8B));
    Check(state, "the fresh VMCS receives a complete required field set", f.plan.count >= 90 && f.plan.count <= 128);
    Check(state, "all events lists and guest debug state are explicit",
        Equals(f.plan, kVmcsFieldVmentryIntrInfo, 0) && Equals(f.plan, kVmcsFieldExitMsrStoreCount, 0) &&
        Equals(f.plan, kVmcsFieldExitMsrLoadCount, 0) && Equals(f.plan, kVmcsFieldVmentryMsrLoadCount, 0) &&
        Equals(f.plan, kVmcsFieldGuestDr7, 0x400) && Equals(f.plan, kVmcsFieldGuestDebugctl, 0) &&
        Equals(f.plan, kVmcsFieldGuestVmcsLinkPointer, ~u64{0}));
    u64 pin = 0, entry = 0, exit = 0;
    Check(state, "entry and exit CET stay zero and virtual NMIs stay disabled",
        Find(f.plan, kVmcsFieldPinControls, pin) && (pin & 0x28U) == 8 &&
        Find(f.plan, kVmcsFieldEntryControls, entry) && (entry & (1ULL << 20)) == 0 &&
        Find(f.plan, kVmcsFieldExitControls, exit) && (exit & (1ULL << 28)) == 0);
    Check(state, "unsupported inactive optional fields are not written",
        !Find(f.plan, kVmcsFieldSecondaryControls, pin) && !Find(f.plan, kVmcsFieldTertiaryControls, pin) &&
        !Find(f.plan, kVmcsFieldGuestSsp, pin) && !Find(f.plan, kVmcsFieldEptPointer, pin));
    Hardware hw;
    Check(state, "the actual checked programmer publishes only full readback", ProgramNativeLaunchRecovery(hw, f.plan) &&
        f.plan.ready && f.plan.written == f.plan.count && f.plan.verified == f.plan.count);
    Check(state, "the planner never changes either borrowed input", std::memcmp(&source, &f.source, sizeof(source)) == 0 &&
        std::memcmp(&caps, &f.caps, sizeof(caps)) == 0);
    Fixture ibt;
    ibt.source.features = NativeLaunchCet | NativeLaunchUserIbt;
    ibt.source.Set(V::SCet, 4);
    const bool built = ibt.Build();
    Check(state, "IBT-only source does not require active shadow-stack recovery", built);
    Hardware ibt_hw;
    u64 ibt_entry = 0, ibt_exit = 0, ibt_cr4 = 0;
    Check(state, "IBT-only planning and checked programming keep CET loading and guest root CET disabled",
        built && Find(ibt.plan, kVmcsFieldEntryControls, ibt_entry) && (ibt_entry & (1ULL << 20)) == 0 &&
        Find(ibt.plan, kVmcsFieldExitControls, ibt_exit) && (ibt_exit & (1ULL << 28)) == 0 &&
        Find(ibt.plan, kVmcsFieldGuestCr4, ibt_cr4) && (ibt_cr4 & (1ULL << 23)) == 0 &&
        ProgramNativeLaunchRecovery(ibt_hw, ibt.plan) && ibt.source.Get(V::SCet) == 4);
}
void Controls(TestState& state) {
    Fixture f;
    f.caps.pin_controls.mandatory_one = 0x16;
    f.caps.primary_controls.mandatory_one = 0x0401E172ULL | (1ULL << 31) | (1ULL << 17) | (1ULL << 28);
    f.caps.secondary_controls.mandatory_one = (1ULL << 20) | (1ULL << 25);
    Check(state, "legacy mandatory ones and supported activated dependencies build", f.Build());
    u64 primary = 0;
    Check(state, "mandatory reserved bits are retained exactly", Find(f.plan, kVmcsFieldPrimaryControls, primary) &&
        (primary & f.caps.primary_controls.mandatory_one) == f.caps.primary_controls.mandatory_one);
    Check(state, "conditional fields cover active secondary tertiary XSS clock and MSR bitmap",
        Equals(f.plan, kVmcsFieldSecondaryControls, f.caps.secondary_controls.mandatory_one) &&
        Equals(f.plan, kVmcsFieldTertiaryControls, 0) && Equals(f.plan, kVmcsFieldXssExitingBitmap, 0) &&
        Equals(f.plan, kVmcsFieldTscMultiplier, 1ULL << 48) && Equals(f.plan, kVmcsFieldMsrBitmap, f.input.msr_bitmap));
    Fixture bus_lock; bus_lock.caps.primary_controls.mandatory_one = 1ULL << 31;
    bus_lock.caps.secondary_controls.mandatory_one = 1ULL << 30;
    Check(state, "architectural bus-lock exiting uses secondary bit30 without an auxiliary field", bus_lock.Build());
    Fixture unknown; unknown.caps.primary_controls.mandatory_one = 1ULL << 31;
    unknown.caps.secondary_controls.mandatory_one = 1ULL << 29;
    Check(state, "reserved secondary bit29 is not mistaken for bus-lock exiting", !unknown.Build());
    for (const u64 bit : {1ULL << 5, 1ULL << 6, 1ULL << 7}) {
        Fixture bad; bad.caps.pin_controls.mandatory_one = bit;
        Check(state, "unsupported mandatory pin dependencies reject", !bad.Build() && !bad.plan.planned && !bad.plan.ready);
    }
    for (const u64 bit : {1ULL << 21, 1ULL << 25, 1ULL << 27, 1ULL << 0}) {
        Fixture bad; bad.caps.primary_controls.mandatory_one = bit;
        Check(state, "unsupported primary dependencies and unknown mandatory bits reject", !bad.Build());
    }
    for (const u64 bit : {1ULL << 0, 1ULL << 1, 1ULL << 5, 1ULL << 7, 1ULL << 14, 1ULL << 18}) {
        Fixture bad; bad.caps.primary_controls.mandatory_one = 1ULL << 31;
        bad.caps.secondary_controls.mandatory_one = bit;
        Check(state, "unowned secondary dependencies reject instead of inventing resources", !bad.Build());
    }
    for (const bool entry : {false, true}) {
        Fixture bad;
        (entry ? bad.caps.entry_controls : bad.caps.exit_controls).mandatory_one = 1ULL << (entry ? 20 : 28);
        Check(state, "mandatory CET loading cannot destroy unknown latent SSP", !bad.Build());
    }
}
void Invalid(TestState& state) {
    for (u32 fault = 0; fault < 25; ++fault) {
        Fixture f;
        if (fault == 0) f.input.capabilities = nullptr;
        if (fault == 1) f.input.prepared = nullptr;
        if (fault == 2) f.source.ready = false;
        if (fault == 3) f.source.root_count = 49;
        if (fault == 4) f.source.root_count = 0;
        if (fault == 5) f.source.root[1] = f.source.root[0];
        if (fault == 6) f.input.guest_rip = 0x0000800000000000ULL;
        if (fault == 7) f.input.guest_rsp += 8;
        if (fault == 8) f.input.host_rsp = 0;
        if (fault == 9) f.input.physical_bits = 53;
        if (fault == 10) f.Set(kVmcsFieldHostCr4, 0x2020 | (1ULL << 23));
        if (fault == 11) f.Set(kVmcsFieldHostCr3, 1ULL << 48);
        if (fault == 12) f.Set(kVmcsFieldHostEfer, 0);
        if (fault == 13) f.source.segments[7].limit = 0x68;
        if (fault == 14) f.source.segments[7].ar = 0x89;
        if (fault == 15) f.source.segments[6].selector = 0x20;
        if (fault == 16) f.Set(kVmcsFieldHostCsSelector, 3);
        if (fault == 17) f.caps.entry_controls.allowed_one &= ~(1ULL << 9);
        if (fault == 18) f.caps.logical_index = 1;
        if (fault == 19) f.Set(kVmcsFieldHostCr0, 0x8001003B);
        if (fault == 20) f.source.Set(V::GdtLimit, 0);
        if (fault == 21) { f.source.segments[1].selector = 0x80; f.Set(kVmcsFieldHostCsSelector, 0x80); }
        if (fault == 22) { f.source.segments[7].selector = 0x80; f.Set(kVmcsFieldHostTrSelector, 0x80); }
        if (fault == 23) f.source.segments[7].descriptor[0] ^= 1;
        if (fault == 24) f.source.Set(V::SCet, 1);
        f.plan.ready = true; f.plan.planned = true; f.plan.count = 3;
        Check(state, "bad source or profile never leaves a stale runnable plan", !f.Build() && !f.plan.ready && !f.plan.planned);
    }
}
void Programming(TestState& state) {
    Fixture base;
    if (!base.Build()) { Check(state, "fault enumeration needs the actual production plan", false); return; }
    Hardware good;
    Check(state, "a real complete program establishes the identity checkpoint count", ProgramNativeLaunchRecovery(good, base.plan));
    for (u32 kind = 0; kind < 4; ++kind) for (u32 point = 1; point <= base.plan.count; ++point) {
        Fixture f; if (!f.Build()) continue;
        Hardware hw;
        if (kind == 0) hw.fail_allow = point;
        if (kind == 1) hw.fail_write = point;
        if (kind == 2) hw.fail_read = point;
        if (kind == 3) hw.corrupt_read = point;
        Check(state, "every field authorization write read and readback failure blocks readiness",
            !ProgramNativeLaunchRecovery(hw, f.plan) && !f.plan.ready && f.plan.verified < f.plan.count);
        const u32 written = kind == 0 ? 0 : kind == 1 ? point - 1 : point;
        const u32 verified = kind == 0 ? 0 : point - 1;
        Check(state, "partial progress records only actual successful writes and verified reads",
            f.plan.written == written && f.plan.verified == verified &&
            f.plan.failure_field == f.plan.fields[point - 1].field);
        if (kind == 0) Check(state, "all field authorization finishes before any VMCS write", hw.writes == 0);
    }
    for (u32 point = 1; point <= good.identities; ++point) {
        Fixture f; if (!f.Build()) continue;
        Hardware hw; hw.fail_identity = point;
        Check(state, "every real ownership boundary failure blocks readiness", !ProgramNativeLaunchRecovery(hw, f.plan) && !f.plan.ready);
    }
    for (u32 fault = 0; fault < 4; ++fault) {
        Fixture f; if (!f.Build()) continue;
        if (fault == 0) f.plan.count = 129;
        if (fault == 1) f.plan.fields[1] = f.plan.fields[0];
        if (fault == 2) f.plan.fields[0].field = kVmcsFieldExitReason;
        if (fault == 3) --f.plan.count;
        Hardware hw;
        Check(state, "malformed duplicate unsupported and incomplete plans have no hardware side effects",
            !ProgramNativeLaunchRecovery(hw, f.plan) && !f.plan.ready && hw.writes == 0);
    }
}
void ProtocolIntegrity(TestState& state) {
    constexpr u32 fields[] = {kVmcsFieldEntryControls, kVmcsFieldExitControls, kVmcsFieldPinControls,
        kVmcsFieldPrimaryControls, kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldExitMsrLoadCount,
        kVmcsFieldGuestCr4, kVmcsFieldGuestSsArBytes, kVmcsFieldGuestTrLimit,
        kVmcsFieldGuestRflags, kVmcsFieldGuestRip};
    constexpr u64 values[] = {0x10C204, 0x10280204, 0x28, 1ULL << 27, 0, 1, 0x802020, 0, 0x68, 0x202, 0};
    for (u32 i = 0; i < sizeof(fields) / sizeof(u32); ++i) {
        Fixture f; if (!f.Build()) continue;
        for (u32 j = 0; j < f.plan.count; ++j)
            if (f.plan.fields[j].field == fields[i]) f.plan.fields[j].value = values[i];
        Hardware hw;
        Check(state, "protocol-invalid values cannot become ready even when physically allowed",
            !ProgramNativeLaunchRecovery(hw, f.plan) && !f.plan.ready && hw.writes == 0);
    }
}
}
void RunNativeLaunchRecoveryProgramContract(TestState& state) {
    Positive(state); Controls(state); Invalid(state); Programming(state); ProtocolIntegrity(state);
}
} // namespace knhv_tests
