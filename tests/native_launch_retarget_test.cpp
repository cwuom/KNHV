#include "test_support.h"
#include "knhv_native_launch_retarget.h"

#include <array>
#include <cstring>
#include <map>
#include <memory>

namespace knhv_tests {
namespace {
using namespace knhv;
using V = NativeLaunchValue;
constexpr u64 kUpper = 0xFFFF800000000000ULL;
constexpr u64 kFrame = kUpper + 0x8000, kThunk = kUpper + 0x10000;
constexpr u32 kActivePrimary = (1U << 31) | (1U << 17);
constexpr u32 kActiveSecondary = 1U << 20;
void SetRoot(NativeLaunchSnapshot& s, u32 field, u64 value) {
    for (u32 i = 0; i < s.root_count && i < kNativeLaunchRootCapacity; ++i)
        if (s.root[i].field == field) { s.root[i].value = value; return; }
}

NativeLaunchSnapshot Source() {
    NativeLaunchSnapshot s{};
    s.features = NativeLaunchXsave | NativeLaunchXsaves | NativeLaunchCet |
        NativeLaunchUserShadow | NativeLaunchUserIbt | NativeLaunchXfd |
        NativeLaunchPt | NativeLaunchCetSImage | NativeLaunchCetUImage;
    s.debugctl_mask = 0x3F;
    s.Set(V::Owner, kUpper + 0x1000); s.Set(V::Vmcs, 0x3000);
    s.Set(V::Cpu, 2); s.Set(V::LinearBits, 48); s.Set(V::PhysicalBits, 48);
    s.Set(V::Cr0, 0x80010033); s.Set(V::Cr3, 0x20007);
    s.Set(V::Cr4, (1U << 23) | (1U << 18) | (1U << 17) | (1U << 13) | (1U << 5));
    s.Set(V::Efer, 0xD01); s.Set(V::Pat, 0x0007040600070406ULL);
    s.Set(V::GsBase, kUpper + 0x2000); s.Set(V::KernelGs, 0x7000);
    s.Set(V::Dr7, 0x400); s.Set(V::Debugctl, 1);
    s.Set(V::Xcr0, 7); s.Set(V::Xss, 0x900); s.Set(V::SCet, 0x38);
    s.Set(V::Pl1, kUpper + 0x3000); s.Set(V::Ist, kUpper + 0x4000);
    s.Set(V::UCet, 1); s.Set(V::Pl3, 0x8000);
    s.Set(V::SysenterCs, 0x10); s.Set(V::SysenterEsp, kUpper + 0x5000);
    s.Set(V::SysenterEip, kUpper + 0x6000);
    s.Set(V::GdtBase, kUpper + 0x7000); s.Set(V::GdtLimit, 0x7F);
    s.Set(V::IdtBase, kUpper + 0x9000); s.Set(V::IdtLimit, 0xFFF);
    for (u32 i = 0; i < 8; ++i) {
        auto& segment = s.segments[i];
        segment.selector = static_cast<u16>(0x18 + i * 8);
        segment.limit = 0xFFFFFFFF; segment.ar = 0xC093;
        segment.descriptor[0] = 0x00CF93000000FFFFULL;
    }
    s.segments[1].selector = 0x10; s.segments[1].ar = 0xA09B;
    s.segments[1].descriptor[0] = 0x00AF9B000000FFFFULL;
    s.segments[6].selector = 0; s.segments[6].limit = 0;
    s.segments[6].ar = 0x10000; s.segments[6].descriptor[0] = 0;
    s.segments[7].selector = 0x60; s.segments[7].limit = 0x67;
    s.segments[7].ar = 0x8B; s.segments[7].base = kUpper + 0xA000;
    s.segments[7].descriptor[0] = 0x8B00A0000067ULL;
    s.segments[7].descriptor[1] = 0xFFFF8000;
    s.segments[5].base = s.Get(V::GsBase);
    for (u32 i = 0; i < 8; ++i)
        for (u32 j = 0; j < 2; ++j) s.prepared_descriptors[i][j] = s.segments[i].descriptor[j];
    s.idt_words = 512;
    for (u32 i = 0; i < 512; ++i) s.idt[i] = 0xA000 + i;
    for (u32 i = 0; i < 7; ++i) s.tss_ist[i] = kUpper + 0xB000 + i * 0x1000;
    s.root_count = BuildNativeLaunchRootFieldList(kActivePrimary, kActiveSecondary, true, s.root);
    SetRoot(s, kVmcsFieldHostCr0, s.Get(V::Cr0));
    SetRoot(s, kVmcsFieldHostCr3, 0x4000);
    SetRoot(s, kVmcsFieldHostCr4, s.Get(V::Cr4) & ~(1U << 23));
    SetRoot(s, kVmcsFieldPrimaryControls, kActivePrimary);
    SetRoot(s, kVmcsFieldSecondaryControls, kActiveSecondary);
    SetRoot(s, kVmcsFieldEntryControls, 0xD204);
    SetRoot(s, kVmcsFieldExitControls, 0x360204);
    s.ready = true;
    return s;
}
struct Fixture {
    NativeLaunchSnapshot source = Source(), prepared = source, current{};
    NativeLaunchRetargetPlan plan{};
    std::map<u32, u64> vmcs;
    std::map<u32, u64> extra_root{{kVmcsFieldSecondaryControls,kActiveSecondary},
        {kVmcsFieldTertiaryControls,0}, {kVmcsFieldXssExitingBitmap,0}, {kVmcsFieldTscOffset,0}};
    std::map<u32, u32> root_reads;
    std::array<bool, static_cast<u32>(V::Count)> sampled{};
    u32 calls = 0, identities = 0, fail_call = 0, fail_identity = 0;
    u32 writes = 0, reads = 0, publications = 0;
    u32 fail_write = 0, fail_read = 0, corrupt_read = 0;
    u32 corrupt_root_field = ~u32{0}, corrupt_root_visit = 0;
    bool commit = true;
    bool Identity() { return ++identities != fail_identity; }
    bool Step() { return ++calls != fail_call; }
    u32 Features() const { return source.features; }
    u32 CpuLinearBits() const { return source.cpu_linear_bits; }
    u64 DebugctlMask() const { return source.debugctl_mask; }
    bool ReadValue(V value, u64& out) {
        sampled[static_cast<u32>(value)] = true; out = source.Get(value); return Step();
    }
    bool ReadSegment(u32 i, NativeLaunchSegment& out) { out = source.segments[i]; return Step(); }
    bool ReadDescriptor(u16 selector, u64 (&out)[2]) {
        for (const auto& segment : prepared.segments) if (segment.selector == selector) {
            out[0] = segment.descriptor[0]; out[1] = segment.descriptor[1]; return Step();
        }
        return false;
    }
    bool ReadIdtWord(u32 i, u64& out) { out = source.idt[i]; return Step(); }
    bool ReadIst(u32 i, u64& out) { out = source.tss_ist[i]; return Step(); }
    bool ReadRootField(u32 field, u64& out) {
        ++root_reads[field];
        if (source.root_count > kNativeLaunchRootCapacity) return false;
        for (u32 i = 0; i < source.root_count; ++i)
            if (source.root[i].field == field) { out = source.root[i].value; return RootResult(field, out); }
        const auto found = extra_root.find(field);
        if (found == extra_root.end()) return false;
        out = found->second; return RootResult(field, out);
    }
    bool RootResult(u32 field, u64& out) {
        if (field == corrupt_root_field && root_reads[field] == corrupt_root_visit) out ^= 1U << 20;
        return Step();
    }
    void ChangeRoot(u32 field, u64 value) { SetRoot(source, field, value); extra_root[field] = value; }
    bool Write(u32 field, u64 value) { vmcs[field] = value; return ++writes != fail_write; }
    bool Read(u32 field, u64& value) {
        value = vmcs[field]; ++reads;
        if (reads == corrupt_read) value ^= 1;
        return reads != fail_read;
    }
    bool Publish(const NativeLaunchSnapshot&, const NativeLaunchRetargetPlan&) {
        ++publications; return commit;
    }
    bool Run() {
        return CaptureNativeLaunchSnapshot(*this, current, &prepared) &&
            CommitNativeLaunchRetarget(*this, prepared, current, kFrame, kThunk, 0x246, plan);
    }
};

void Positive(TestState& state) {
    auto f = std::make_unique<Fixture>();
    f->source.segments[2] = {};
    f->source.segments[2].ar = 0x10000;
    f->source.Set(V::Cr3, 0x5000B); f->source.Set(V::KernelGs, 0xC000);
    f->source.Set(V::Dr7, 0x401); f->source.Set(V::Debugctl, 2);
    f->source.Set(V::UCet, 0x38); f->source.Set(V::Pl3, 0xA000);
    Check(state, "retarget accepts actual null SS and fresh IPI state", f->Run());
    Check(state, "retarget publishes only a fully verified plan", f->plan.ready &&
        f->plan.count != 0 && f->plan.verified == f->plan.count && f->publications == 1);
    Check(state, "actual frame flags and guest CR3 are written", f->vmcs[kVmcsFieldGuestRsp] == kFrame &&
        f->vmcs[kVmcsFieldGuestRip] == kThunk && f->vmcs[kVmcsFieldGuestRflags] == 0x246 &&
        f->vmcs[kVmcsFieldGuestCr3] == 0x5000B);
    Check(state, "null SS is refreshed as a complete tuple", f->vmcs[kVmcsFieldGuestSsSelector] == 0 &&
        f->vmcs[kVmcsFieldGuestSsBase] == 0 && f->vmcs[kVmcsFieldGuestSsLimit] == 0 &&
        f->vmcs[kVmcsFieldGuestSsArBytes] == 0x10000);
    Check(state, "guest debug state comes from the actual IPI source",
        f->vmcs[kVmcsFieldGuestDr7] == 0x401 && f->vmcs[kVmcsFieldGuestDebugctl] == 2);
    Check(state, "retarget never writes control ownership or a PL0 SSP alias",
        f->vmcs.count(kVmcsFieldCr4ReadShadow) == 0 && f->vmcs.count(kVmcsFieldEntryControls) == 0 &&
        f->vmcs.count(kVmcsFieldExitControls) == 0 && f->vmcs[kVmcsFieldGuestSsp] == 0);
    auto minimal = std::make_unique<Fixture>();
    minimal->source.features = minimal->prepared.features = 0;
    for (const auto value : {V::Xcr0,V::Xss,V::SCet,V::Pl0,V::Pl1,V::Pl2,V::Ist,V::UCet,V::Pl3}) {
        minimal->source.Set(value, 0); minimal->prepared.Set(value, 0);
    }
    minimal->source.Set(V::Cr4, (1U << 13) | (1U << 5) | (1U << 17));
    minimal->prepared.Set(V::Cr4, minimal->source.Get(V::Cr4));
    minimal->source.root_count = BuildNativeLaunchRootFieldList(0, 0, false, minimal->source.root);
    SetRoot(minimal->source, kVmcsFieldPrimaryControls, 0);
    SetRoot(minimal->source, kVmcsFieldHostCr4, minimal->source.Get(V::Cr4));
    minimal->prepared = minimal->source;
    Check(state, "FX path skips unsupported optional state", minimal->Run());
    bool optional_skipped = true;
    for (const auto value : {V::Xcr0,V::Xss,V::SCet,V::Pl0,V::Pl1,V::Pl2,V::Ist,V::UCet,V::Pl3,V::Pt,V::Xfd,V::XfdError})
        optional_skipped = optional_skipped && !minimal->sampled[static_cast<u32>(value)];
    Check(state, "unsupported optional MSRs are never requested", optional_skipped);
    auto wide = std::make_unique<Fixture>();
    wide->prepared.cpu_linear_bits = wide->source.cpu_linear_bits = 57;
    wide->source.Set(V::Pl1, 0xFF10000000003000ULL);
    Check(state, "CPU57 PL1 state remains accepted with a four-level root", wide->Run());
    auto wide_user = std::make_unique<Fixture>();
    wide_user->prepared.cpu_linear_bits = wide_user->source.cpu_linear_bits = 57;
    wide_user->source.Set(V::UCet, 0xFF10000000000038ULL);
    wide_user->source.Set(V::Pl3, 0xFF10000000008000ULL);
    Check(state, "USER CET retains the existing CPU-width canonicality contract", wide_user->Run());
    auto segment_change = std::make_unique<Fixture>();
    segment_change->source.segments[3].selector = 0x73;
    segment_change->source.segments[3].ar = 0xC0F3;
    segment_change->source.segments[3].descriptor[0] = 0x00CFF3000000FFFFULL;
    Check(state, "a legal new data selector is retargeted rather than rejected", segment_change->Run() &&
        segment_change->vmcs[kVmcsFieldGuestDsSelector] == 0x73 && segment_change->vmcs[kVmcsFieldHostDsSelector] == 0x70);
    auto unchanged = std::make_unique<Fixture>();
    const auto before = unchanged->source;
    const auto prepared = unchanged->prepared;
    Check(state, "source snapshots remain immutable through a successful transaction", unchanged->Run() &&
        std::memcmp(&before, &unchanged->source, sizeof(before)) == 0 &&
        std::memcmp(&prepared, &unchanged->prepared, sizeof(prepared)) == 0);
}
void InvalidSources(TestState& state) {
    const std::array<V, 14> unchanged{V::Owner,V::Vmcs,V::Cpu,V::LinearBits,V::PhysicalBits,
        V::Cr0,V::Cr4,V::Efer,V::Pat,V::GsBase,V::GdtBase,V::GdtLimit,V::IdtBase,V::IdtLimit};
    for (const auto value : unchanged) {
        auto f = std::make_unique<Fixture>(); f->source.Set(value, f->source.Get(value) ^ 1);
        Check(state, "changed root source blocks entry before any writes", !f->Run() && f->writes == 0 && !f->plan.ready);
    }
    for (const auto value : {V::Xcr0,V::Xss,V::Xfd,V::XfdError}) {
        auto f = std::make_unique<Fixture>(); f->source.Set(value, f->source.Get(value) ^ 1);
        Check(state, "selector or XFD drift blocks entry", !f->Run() && f->writes == 0);
    }
    for (const auto value : {V::SCet,V::Pt}) {
        auto f = std::make_unique<Fixture>(); f->source.Set(value, f->source.Get(value) | 1);
        Check(state, "active supervisor CET and PT gates remain", !f->Run() && f->writes == 0);
    }
    for (u32 kind = 0; kind < 6; ++kind) {
        auto f = std::make_unique<Fixture>();
        if (kind == 0) f->source.idt[511] ^= 1;
        if (kind == 1) f->source.tss_ist[6] ^= 8;
        if (kind == 2) f->source.root[0].value ^= 0x1000;
        if (kind == 3) f->source.segments[1].descriptor[0] ^= 1;
        if (kind == 4) f->source.segments[7].base += 0x1000;
        if (kind == 5) f->source.segments[2].ar = 0;
        Check(state, "descriptor IDT IST and VMCS drift are rejected", !f->Run() && f->writes == 0);
    }
    auto mismatch = std::make_unique<Fixture>();
    mismatch->source.segments[5].base += 0x1000;
    Check(state, "inconsistent GS tuple cannot replace the physical GS seal", !mismatch->Run() && mismatch->writes == 0);
    for (u32 kind = 0; kind < 9; ++kind) {
        auto f = std::make_unique<Fixture>();
        if (kind == 0) f->source.Set(V::UCet, 1ULL << 6);
        if (kind == 1) f->source.Set(V::Pl3, 3);
        if (kind == 2) f->source.Set(V::Cr3, 0);
        if (kind == 3) f->source.Set(V::Debugctl, 1ULL << 63);
        if (kind == 4) f->source.Set(V::Dr7, 0);
        if (kind == 5) f->source.root_count = kNativeLaunchRootCapacity + 1;
        if (kind == 6) f->source.Set(V::IdtLimit, 0x100F);
        if (kind == 7) f->source.Set(V::GdtLimit, 0x10000);
        if (kind == 8) f->source.root[1].field = f->source.root[0].field;
        Check(state, "malformed optional state and snapshot capacities fail before writes", !f->Run() && f->writes == 0);
    }
    for (const u64 flags : {0ULL, 0x20002ULL, 0x80002ULL, 0x100002ULL, 1ULL << 63}) {
        auto f = std::make_unique<Fixture>(); f->current = f->source;
        Check(state, "invalid original frame flags reject without writes",
            !CommitNativeLaunchRetarget(*f, f->prepared, f->current, kFrame, kThunk, flags, f->plan) && f->writes == 0);
    }
    for (const auto field : {kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
                             kVmcsFieldVmentryMsrLoadCount, kVmcsFieldVmentryIntrInfo}) {
        auto f = std::make_unique<Fixture>();
        f->source.root[f->source.root_count++] = {field, 1};
        f->prepared = f->source;
        Check(state, "matching but unsupported entry side effects are rejected", !f->Run() && f->writes == 0);
    }
    for (u32 kind = 0; kind < 3; ++kind) {
        auto f = std::make_unique<Fixture>();
        if (kind == 0) f->source.Set(V::Pat, 0x0202020202020202ULL);
        if (kind == 1) f->source.features &= ~NativeLaunchXsave;
        if (kind == 2) f->source.segments[3].ar ^= 0x20;
        f->prepared = f->source;
        Check(state, "self-consistent snapshots still reject impossible native metadata", !f->Run() && f->writes == 0);
    }
}
void Failures(TestState& state) {
    auto baseline = std::make_unique<Fixture>();
    const bool success = baseline->Run();
    Check(state, "failure enumeration starts from successful real policy", success);
    if (!success) return;
    for (u32 i = 1; i <= baseline->calls; ++i) {
        auto f = std::make_unique<Fixture>(); f->fail_call = i;
        Check(state, "every capture backend failure prevents publication", !f->Run() && f->publications == 0 && !f->plan.ready);
    }
    for (u32 i = 1; i <= baseline->identities; ++i) {
        auto f = std::make_unique<Fixture>(); f->fail_identity = i;
        Check(state, "every ownership boundary prevents false readiness", !f->Run() && !f->plan.ready);
    }
    for (u32 i = 1; i <= baseline->writes; ++i) {
        for (u32 kind = 0; kind < 3; ++kind) {
            auto f = std::make_unique<Fixture>();
            if (kind == 0) f->fail_write = i;
            if (kind == 1) f->fail_read = i;
            if (kind == 2) f->corrupt_read = i;
            Check(state, "each write read and exact readback failure blocks entry",
                !f->Run() && !f->plan.ready && f->publications == 0);
        }
    }
    auto f = std::make_unique<Fixture>(); f->commit = false;
    Check(state, "metadata commit failure cannot publish a ready plan", !f->Run() && !f->plan.ready);
}
void RootFieldCapture(TestState& state) {
    for (const auto field : {kVmcsFieldSecondaryControls, kVmcsFieldXssExitingBitmap,
                            kVmcsFieldTertiaryControls, kVmcsFieldTscOffset}) {
        auto f = std::make_unique<Fixture>();
        const u64 value = field == kVmcsFieldSecondaryControls ? kActiveSecondary | (1U << 26) : 0x100000001ULL;
        f->ChangeRoot(field, value);
        Check(state, "actual active root control drift is captured and rejects entry", !f->Run() && f->writes == 0);
    }
    for (u32 primary_bits = 0; primary_bits < 4; ++primary_bits) {
        for (u32 xsaves = 0; xsaves < 2; ++xsaves) {
            for (u32 cet = 0; cet < 2; ++cet) {
                auto f = std::make_unique<Fixture>();
                const u32 primary = ((primary_bits & 1U) ? 1U << 31 : 0U) |
                    ((primary_bits & 2U) ? 1U << 17 : 0U);
                f->ChangeRoot(kVmcsFieldPrimaryControls, primary);
                f->ChangeRoot(kVmcsFieldSecondaryControls, xsaves ? kActiveSecondary : 0);
                auto capture = std::make_unique<NativeLaunchSnapshot>();
                const bool good = CaptureNativeLaunchRootFields(*f, *capture, cet != 0);
                Check(state, "root field selection reads only activated optional controls", good &&
                    (f->root_reads[kVmcsFieldSecondaryControls] != 0) == ((primary_bits & 1U) != 0) &&
                    (f->root_reads[kVmcsFieldXssExitingBitmap] != 0) == ((primary_bits & 1U) != 0 && xsaves != 0) &&
                    (f->root_reads[kVmcsFieldTertiaryControls] != 0) == ((primary_bits & 2U) != 0) &&
                    (f->root_reads[kVmcsFieldHostSCet] != 0) == (cet != 0));
                Check(state, "root snapshot preserves fixed metadata indexes and always captures TSC offset", good &&
                    capture->root[0].field == kVmcsFieldHostCr0 && capture->root[1].field == kVmcsFieldHostCr3 &&
                    capture->root[2].field == kVmcsFieldHostCr4 && f->root_reads[kVmcsFieldTscOffset] != 0 &&
                    capture->root_count <= kNativeLaunchRootCapacity);
            }
        }
    }
    for (const auto field : {kVmcsFieldPrimaryControls, kVmcsFieldSecondaryControls}) {
        auto malformed = std::make_unique<Fixture>();
        malformed->ChangeRoot(field, 1ULL << 32);
        auto capture = std::make_unique<NativeLaunchSnapshot>();
        Check(state, "root control selectors reject high reserved bits", !CaptureNativeLaunchRootFields(*malformed, *capture, true) &&
            capture->failure == NativeLaunchRetargetFailure::InvalidState);
        auto changed = std::make_unique<Fixture>();
        changed->corrupt_root_field = field; changed->corrupt_root_visit = 2;
        Check(state, "control activation cannot change between selection and snapshot", !CaptureNativeLaunchRootFields(*changed, *capture, true) &&
            capture->failure == NativeLaunchRetargetFailure::StaleRoot);
    }
    auto full = std::make_unique<Fixture>();
    auto capture = std::make_unique<NativeLaunchSnapshot>();
    Check(state, "fully active root snapshot is bounded to forty-four fields", CaptureNativeLaunchRootFields(*full, *capture, true) &&
        capture->root_count == 44 && capture->root_count == kNativeLaunchRootMaximumCount);
}
}  // namespace
void RunNativeLaunchRetargetContract(TestState& state) {
    Positive(state); InvalidSources(state); Failures(state); RootFieldCapture(state);
}
}  // namespace knhv_tests
