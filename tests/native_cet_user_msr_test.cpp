#include "test_support.h"
#include "knhv_native_msr_entry_shadow.h"
#include "knhv_native_msr_host_runtime.h"
#include "native_msr_transfer_fixture.h"
#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture : msr_transfer::Fixture {
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    NativeHost12Snapshot host{};
    NativeMsrShadowIdentity source{};
    NativeMsrShadowPolicy policy{};
    NativeMsrHostProfile profile{};
    NativeMsrLiveInput observed{};
    NativeMsrLiveSnapshot live{};
    NativeMsrExitAssembly assembly{};
    NativeMsrHostRuntime runtime{};
    NativeVmcsImage image{};
    bool owned = true;

    Fixture() {
        host.ready = host.xss_available = true;
        host.generation = bank.capabilities.generation;
        host.logical_index = bank.capabilities.logical_index;
        host.capabilities.linear_bits = 48;
        host.capabilities.efer_allowed = 0xD01;
        host.capabilities.cet_ss = host.capabilities.cet_ibt = true;
        source = {host.generation, 7, 11, 0xA000, host.logical_index, 9};
        policy = {&host, &bank, 0, true, true, true};
        profile = {&host, 0, true, true};
        observed.identity = {host.generation, 7, 11, 1, 0x2000, host.logical_index, 9, NativeMsrLiveOrigin::Normal02};
        observed.context = this;
        observed.read_field = ReadField;
        observed.exit_controls = (1U << 2) | (1U << 18) | (1U << 20);
        observed.kernel_gs_known = observed.xss_known = true;
        observed.user_cet = 1;
        observed.pl3_ssp = 0x1004;
        observed.user_cet_known = observed.pl3_ssp_known = true;
        constexpr u32 fields[] = {kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase, kVmcsFieldGuestSysenterCs,
            kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip, kVmcsFieldGuestDebugctl,
            kVmcsFieldGuestPat, kVmcsFieldGuestEfer};
        for (const auto field : fields) image.Put(field, 0);
        image.Put(kVmcsFieldGuestCr0, 0x80000021);
        image.Put(kVmcsFieldGuestEfer, 0xD01);
        input.msrs = {this, ReadLive, WriteHost};
    }
    static bool ReadField(void* opaque, u32 field, u64& value) {
        return static_cast<Fixture*>(opaque)->image.Get(field, value);
    }
    static NativeMsrValueResult ReadLive(void* opaque, u32 msr) {
        const auto& f = *static_cast<const Fixture*>(opaque);
        return ReadNativeMsrLive(f.live, f.observed.identity, msr);
    }
    static NativeMsrValueStatus WriteHost(void* opaque, u32 msr, u64 value) {
        auto& f = *static_cast<Fixture*>(opaque);
        return WriteNativeMsrHostRuntime(f.runtime, f.observed.identity, f.profile, msr, value);
    }
    bool Identity() const { return owned; }
    bool Capture() { return CaptureNativeMsrLive(observed, live) == NativeMsrLiveStatus::Success; }
    bool Seed(bool failed = false) {
        observed.normal_exit = !failed;
        return CaptureNativeMsrExitAssembly(observed, true, assembly) &&
            SeedNativeMsrHostRuntime(image, assembly, observed.identity, failed, runtime);
    }
    bool HostLoad() { return ExecuteNativeMsrHostLoad(*this, input, runtime, state); }
    NativeMsrShadowEntry Classify(u32 msr, u64 value) const {
        return ClassifyNativeMsrShadowEntry(policy, source, {msr, 0, value});
    }
};

void CheckAbsentHardware(TestState& state) {
    const auto bank = BuildTestNativeVmxMsrBank();
    NativeHost12Snapshot host{};
    host.ready = true;
    host.generation = bank.capabilities.generation;
    host.logical_index = bank.capabilities.logical_index;
    host.capabilities.linear_bits = 48;
    const NativeMsrShadowIdentity source{host.generation, 7, 11, 0xA000, host.logical_index, 9};
    const NativeMsrShadowPolicy policy{&host, &bank, 0, false, true};
    for (const auto msr : {0x6A0U, 0x6A7U}) {
        Check(state, "absent CET hardware preserves the physical entry MSR failure",
            ClassifyNativeMsrShadowEntry(policy, source, {msr, 0, 0}) == NativeMsrShadowEntry::HardwareFailure);
    }
}

void CheckClassification(TestState& state) {
    Fixture f;
    Check(state, "user CET lists accept active enforcement and PL3 bit2 without supervisor bitmap alignment",
        f.Classify(0x6A0, 0x3005) == NativeMsrShadowEntry::Safe &&
        f.Classify(0x6A7, 0x1004) == NativeMsrShadowEntry::Safe);
    f.policy.cet_user_frame_known = false;
    Check(state, "architecturally valid CET list loads require the private user frame protocol",
        f.Classify(0x6A0, 0) == NativeMsrShadowEntry::Unsupported &&
        f.Classify(0x6A7, 0) == NativeMsrShadowEntry::Unsupported);
    Check(state, "invalid CET values remain guaranteed hardware failures before preservation admission",
        f.Classify(0x6A0, 0x40) == NativeMsrShadowEntry::HardwareFailure &&
        f.Classify(0x6A0, 0xC04) == NativeMsrShadowEntry::HardwareFailure &&
        f.Classify(0x6A7, 0x1002) == NativeMsrShadowEntry::HardwareFailure);
    f.policy.cet_user_frame_known = true;
    Check(state, "user CET control and PL3 use the CPU canonical width",
        f.Classify(0x6A0, 0x0001000000000004ULL) == NativeMsrShadowEntry::HardwareFailure &&
        f.Classify(0x6A7, 0x0001000000000004ULL) == NativeMsrShadowEntry::HardwareFailure);
    f.host.capabilities.linear_bits = 57;
    Check(state, "CPU57 CET user lists retain valid addresses above the CPU48 range",
        f.Classify(0x6A0, 0x0001000000000004ULL) == NativeMsrShadowEntry::Safe &&
        f.Classify(0x6A7, 0x0001000000000004ULL) == NativeMsrShadowEntry::Safe);
    f.host.capabilities.cet_ss = false;
    Check(state, "IBT only hardware implements U CET independently from absent PL3",
        f.Classify(0x6A0, 4) == NativeMsrShadowEntry::Safe &&
        f.Classify(0x6A0, 1) == NativeMsrShadowEntry::HardwareFailure &&
        f.Classify(0x6A7, 0) == NativeMsrShadowEntry::HardwareFailure);
    ++f.source.cpu;
    Check(state, "CET list admission retains CPU and capability ownership validation",
        f.Classify(0x6A0, 4) == NativeMsrShadowEntry::BackendFailure);
}

void CheckObservations(TestState& state) {
    Fixture f;
    const bool captured = f.Capture();
    const auto control = ReadNativeMsrLive(f.live, f.observed.identity, 0x6A0);
    const auto pl3 = ReadNativeMsrLive(f.live, f.observed.identity, 0x6A7);
    Check(state, "normal exits expose the actual independent user CET and PL3 sources",
        captured && f.live.known == 0xFFF && control.status == NativeMsrValueStatus::Success && control.value == 1 &&
        pl3.status == NativeMsrValueStatus::Success && pl3.value == 0x1004);
    f.observed.user_cet = 0;
    f.observed.pl3_ssp_known = false;
    Check(state, "a known zero user control does not imply a PL3 source on IBT only hardware",
        f.Capture() && ReadNativeMsrLive(f.live, f.observed.identity, 0x6A0).status == NativeMsrValueStatus::Success &&
        f.live.values[10] == 0 && ReadNativeMsrLive(f.live, f.observed.identity, 0x6A7).status == NativeMsrValueStatus::Unsupported);
    f.observed.user_cet_known = false;
    f.observed.pl3_ssp_known = true;
    Check(state, "PL3 source knowledge does not invent a user control observation",
        f.Capture() && ReadNativeMsrLive(f.live, f.observed.identity, 0x6A0).status == NativeMsrValueStatus::Unsupported &&
        ReadNativeMsrLive(f.live, f.observed.identity, 0x6A7).value == 0x1004);
    f.live.known |= 1U << 12;
    Check(state, "live observation masks reject bits beyond all twelve defined slots",
        ReadNativeMsrLive(f.live, f.observed.identity, 0x174).status == NativeMsrValueStatus::BackendFailure);
    const bool resealed = f.Capture();
    auto stale = f.observed.identity;
    ++stale.serial;
    Check(state, "optional user slots cannot bypass the actual capture identity",
        resealed && ReadNativeMsrLive(f.live, stale, 0x6A7).status == NativeMsrValueStatus::BackendFailure);
    f.observed.exit_msr_load_count = 1;
    Check(state, "physical exit MSR loads invalidate optional user observations without erasing VMCS saves",
        f.Capture() && (f.live.known & 0xC00U) == 0 &&
        ReadNativeMsrLive(f.live, f.observed.identity, 0x277).status == NativeMsrValueStatus::Success);
    f.observed.normal_exit = false;
    Check(state, "late failed entry cannot be read as a normal live snapshot",
        CaptureNativeMsrLive(f.observed, f.live) == NativeMsrLiveStatus::NoNormalExit && !f.live.ready && f.live.known == 0);
}

void CheckFailureCapture(TestState& state) {
    for (const bool failed : {false, true}) {
        Fixture f;
        Check(state, "normal and late failed entries seed host runtime from the actual user assembly capture",
            f.Seed(failed) && f.assembly.entry_failure == failed && f.runtime.values[10] == 1 &&
            f.runtime.values[11] == 0x1004 && (f.runtime.known & 0xC00U) == 0xC00U && f.runtime.written == 0);
    }
    Fixture f;
    f.observed.normal_exit = false;
    NativeMsrExitAssembly rejected{};
    Check(state, "an invalid assembly prefix cannot certify late failure user state",
        !CaptureNativeMsrExitAssembly(f.observed, false, rejected) && !rejected.ready && !rejected.user_cet_known);
    f.observed.exit_msr_load_count = 1;
    Check(state, "late failure assembly clears user knowledge when physical exit load ordering is uncertain",
        f.Seed(true) && !f.assembly.user_cet_known && !f.assembly.pl3_ssp_known && (f.runtime.known & 0xC00U) == 0);
    Fixture ibt;
    ibt.observed.pl3_ssp_known = false;
    Check(state, "host runtime inherits user CET without requiring nonexistent PL3",
        ibt.Seed(true) && (ibt.runtime.known & 0xC00U) == 0x400U && ibt.HostLoad());
}

void CheckHostLoads(TestState& state) {
    Fixture f;
    f.Table(NativeMsrListKind::ExitLoad, 0x1000, 4);
    f.Entry(0x1000, 0x6A0, 0);
    f.Entry(0x1010, 0x6A0, 0x3005);
    f.Entry(0x1020, 0x6A7, 0);
    f.Entry(0x1030, 0x6A7, 0x2004);
    Check(state, "duplicate user exit loads preserve list order and seal the final overlay values",
        f.Seed(true) && f.HostLoad() && IsNativeMsrHostRuntimeSealed(f.runtime, f.observed.identity) &&
        f.runtime.values[10] == 0x3005 && f.runtime.values[11] == 0x2004 &&
        f.runtime.written == 0xC00 && f.state.committed_msrs == 4);
    f.runtime.known |= 1U << 12;
    Check(state, "runtime sealing rejects a genuinely out of range known bit",
        !IsNativeMsrHostRuntimeSealed(f.runtime, f.observed.identity));
    Fixture stale;
    const bool seeded = stale.Seed();
    stale.runtime.status = NativeMsrHostStatus::Loading;
    ++stale.observed.identity.serial;
    Check(state, "user host writes retain the original runtime capture owner",
        seeded && Fixture::WriteHost(&stale, 0x6A0, 4) == NativeMsrValueStatus::BackendFailure &&
        stale.runtime.values[10] == 1 && stale.runtime.written == 0);
    Fixture unknown;
    unknown.observed.user_cet_known = unknown.observed.pl3_ssp_known = false;
    unknown.Table(NativeMsrListKind::ExitLoad, 0x1000, 2);
    unknown.Entry(0x1000, 0x6A0, 4);
    unknown.Entry(0x1010, 0x6A7, 0x2004);
    Check(state, "explicit exit loads can establish independently unknown final user values",
        unknown.Seed() && unknown.HostLoad() && unknown.runtime.values[10] == 4 &&
        unknown.runtime.values[11] == 0x2004 && (unknown.runtime.known & 0xC00U) == 0xC00U);
    Fixture partial;
    partial.Table(NativeMsrListKind::ExitLoad, 0x1000, 3);
    partial.Entry(0x1000, 0x6A0, 4);
    partial.Entry(0x1010, 0x6A7, 0x2004);
    partial.Entry(0x1020, 0x6A7, 0x2002);
    Check(state, "a faulting user exit load retains its successful prefix and abort four without sealing",
        partial.Seed() && !partial.HostLoad() && partial.state.abort_code == 4 &&
        partial.state.committed_msrs == 2 && partial.runtime.values[10] == 4 && partial.runtime.values[11] == 0x2004 &&
        partial.runtime.written == 0xC00 && !IsNativeMsrHostRuntimeSealed(partial.runtime, partial.observed.identity));
    Fixture no_frame;
    no_frame.profile.cet_user_frame_known = false;
    no_frame.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    no_frame.Entry(0x1000, 0x6A0, 4);
    Check(state, "missing private user preservation remains Unsupported without modifying inherited values",
        no_frame.Seed() && !no_frame.HostLoad() && no_frame.state.status == NativeMsrTransferStatus::Unsupported &&
        no_frame.runtime.values[10] == 1 && no_frame.runtime.written == 0);
    Fixture absent;
    absent.host.capabilities.cet_ss = false;
    absent.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    absent.Entry(0x1000, 0x6A7, 0);
    Check(state, "PL3 on IBT only hardware causes exit load abort four",
        absent.Seed() && !absent.HostLoad() && absent.state.abort_code == 4 && absent.runtime.written == 0);
}

void CheckStoreThenLoad(TestState& state) {
    Fixture f;
    f.Table(NativeMsrListKind::ExitStore, 0x1000, 2);
    f.Entry(0x1000, 0x6A0, 0xDEAD);
    f.Entry(0x1010, 0x6A7, 0xDEAD);
    f.Table(NativeMsrListKind::ExitLoad, 0x2000, 2);
    f.Entry(0x2000, 0x6A0, 4);
    f.Entry(0x2010, 0x6A7, 0x3004);
    NativeMsrTransferState stored{};
    const bool done = f.Capture() && ExecuteNativeMsrList(f.input, NativeMsrListKind::ExitStore, stored) &&
        f.Seed() && f.HostLoad();
    Check(state, "exit store observes actual CET before exit load overlays distinct final user values",
        done && f.Entry(0x1000).value == 1 && f.Entry(0x1010).value == 0x1004 &&
        f.runtime.values[10] == 4 && f.runtime.values[11] == 0x3004 &&
        ReadNativeMsrLive(f.live, f.observed.identity, 0x6A0).value == 1);
}

void CheckEntryPrefix(TestState& state) {
    Fixture f;
    f.Table(NativeMsrListKind::EntryLoad, 0x1000, 4);
    f.Entry(0x1000, 0x6A0, 4);
    f.Entry(0x1010, 0x6A7, 0x1004);
    f.Entry(0x1020, 0x6A0, 0x40);
    f.Entry(0x1030, 0xDEADBEEF, ~u64{0});
    std::array<NativeMsrListEntry, 4> entries{};
    NativeEntryMsrShadowInput input{};
    input.lists = &f.plan;
    input.memory = f.input.memory;
    input.source = f.source;
    input.policy = f.policy;
    input.destination = entries.data();
    input.physical = 0x8000;
    input.capacity = 4;
    input.physical_bits = 48;
    input.vmx_basic = f.bank.capabilities.vmx_basic;
    input.vmx_misc_known = true;
    input.owner = &f;
    input.identity = [](void* opaque) { return static_cast<const Fixture*>(opaque)->owned; };
    NativeEntryMsrShadowState shadow{};
    Check(state, "physical entry shadow preserves valid CET prefix the exact failure and unreachable raw suffix",
        PrepareNativeEntryMsrShadow(input, shadow) && shadow.first_guaranteed_failure == 3 && shadow.copied_entries == 4 &&
        entries[0].value == 4 && entries[1].value == 0x1004 && entries[2].value == 0x40 &&
        entries[3].index == 0xDEADBEEF && entries[3].value == ~u64{0} && f.writes.empty());
}
}  // namespace

void RunNativeCetUserMsrContract(TestState& state) {
    CheckAbsentHardware(state);
    CheckClassification(state);
    CheckObservations(state);
    CheckFailureCapture(state);
    CheckHostLoads(state);
    CheckStoreThenLoad(state);
    CheckEntryPrefix(state);
}
}  // namespace knhv_tests
