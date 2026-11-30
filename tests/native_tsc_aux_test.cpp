#include "test_support.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_tsc_aux.h"
#include "knhv_native_msr_entry_shadow.h"

namespace knhv_tests {
extern "C" knhv::u64 HvTestRootMsrFixup(knhv::u64*, const knhv::u64*, knhv::u64*);
extern "C" void HvRootWriteTscAuxInstruction();
extern "C" bool HvRootWriteTscAuxFailure();
namespace {
using namespace knhv;

struct Fixture : msr_transfer::Fixture {
    NativeMsrLiveIdentity id{19, 7, 11, 3, 0x9000, 3, 9, NativeMsrLiveOrigin::Normal02};
    NativeHost12Snapshot host{};
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    NativeVmcsImage image{};
    NativeMsrLiveInput source{};
    NativeMsrLiveSnapshot live{};
    NativeMsrExitAssembly assembly{};
    NativeMsrHostRuntime runtime{};
    NativeMsrHostProfile profile{&host, 0, false};

    Fixture() {
        host.ready = host.tsc_aux_available = true;
        host.generation = id.capability_generation;
        host.logical_index = id.cpu;
        host.capabilities.linear_bits = 48;
        host.capabilities.efer_allowed = 0xD01;
        constexpr u32 fields[] = {kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase, kVmcsFieldGuestSysenterCs,
            kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip, kVmcsFieldGuestDebugctl,
            kVmcsFieldGuestPat, kVmcsFieldGuestEfer};
        for (const auto field : fields) image.Put(field, 0);
        image.Put(kVmcsFieldGuestCr0, 0x80000021);
        image.Put(kVmcsFieldGuestEfer, 0xD01);
        source.identity = id;
        source.context = &image;
        source.read_field = [](void* context, u32 field, u64& value) { return static_cast<NativeVmcsImage*>(context)->Get(field, value); };
        source.exit_controls = (1U << 2) | (1U << 18) | (1U << 20);
        source.kernel_gs_known = true;
        source.tsc_aux = 0xABCDEF01;
        source.tsc_aux_known = source.tsc_aux_required = true;
    }
    bool Seed(bool failed = false) {
        source.normal_exit = !failed;
        return CaptureNativeMsrExitAssembly(source, true, assembly) && SeedNativeMsrHostRuntime(image, assembly, id, failed, runtime);
    }
    bool Identity() const { return true; }
};

void CheckLists(TestState& state) {
    Fixture f;
    const bool captured = CaptureNativeMsrLive(f.source, f.live) == NativeMsrLiveStatus::Success;
    const auto read = ReadNativeMsrLive(f.live, f.id, kNativeTscAuxMsr);
    Check(state, "normal AUX source is bound to this capture and preserves all32 bits", captured && read.status == NativeMsrValueStatus::Success && read.value == 0xABCDEF01);
    auto stale = f.id;
    ++stale.serial;
    Check(state, "a previous AUX capture cannot serve a newer exit", ReadNativeMsrLive(f.live, stale, kNativeTscAuxMsr).status == NativeMsrValueStatus::BackendFailure);
    f.Table(NativeMsrListKind::ExitStore, 0x1000, 1);
    f.Entry(0x1000, kNativeTscAuxMsr, 0);
    f.input.msrs.context = &f;
    f.input.msrs.read = [](void* opaque, u32 msr) { auto& current = *static_cast<Fixture*>(opaque); return ReadNativeMsrLive(current.live, current.id, msr); };
    Check(state, "software exit-store writes the captured AUX into the original table", f.Run(NativeMsrListKind::ExitStore) && f.Entry(0x1000).value == 0xABCDEF01);
    for (const bool failed : {false, true}) {
        Fixture h;
        const bool seeded = h.Seed(failed);
        h.runtime.status = NativeMsrHostStatus::Loading;
        const auto first = WriteNativeMsrHostRuntime(h.runtime, h.id, h.profile, kNativeTscAuxMsr, 0);
        const auto last = WriteNativeMsrHostRuntime(h.runtime, h.id, h.profile, kNativeTscAuxMsr, 0xFFFFFFFF);
        Check(state, "normal and bit31 HOST runtime inherit AUX and apply duplicate loads in order",
            seeded && h.assembly.tsc_aux_known && h.runtime.tsc_aux_known && h.runtime.tsc_aux_required &&
                first == NativeMsrValueStatus::Success && last == NativeMsrValueStatus::Success && h.runtime.tsc_aux == 0xFFFFFFFF && h.runtime.tsc_aux_written);
        const auto invalid = WriteNativeMsrHostRuntime(h.runtime, h.id, h.profile, kNativeTscAuxMsr, 1ULL << 32);
        Check(state, "reserved AUX high bits fail without losing the completed load prefix",
            invalid == NativeMsrValueStatus::GuestGp && h.runtime.tsc_aux == 0xFFFFFFFF);
    }
    Fixture absent;
    absent.host.tsc_aux_available = false;
    const bool seeded = absent.Seed();
    absent.runtime.status = NativeMsrHostStatus::Loading;
    Check(state, "unadvertised AUX remains unsupported without inventing a fault for unknown legacy models",
        seeded && WriteNativeMsrHostRuntime(absent.runtime, absent.id, absent.profile, kNativeTscAuxMsr, 0) == NativeMsrValueStatus::Unsupported);
    const NativeMsrShadowIdentity key{f.bank.capabilities.generation, 7, 11, 0xA000, f.bank.capabilities.logical_index, 9};
    f.host.generation = key.capability_generation;
    f.host.logical_index = key.cpu;
    const NativeMsrShadowPolicy policy{&f.host, &f.bank, 0, false, true};
    Check(state, "owned entry AUX is safe only for a supported CPU and low32 data",
        ClassifyNativeMsrShadowEntry(policy, key, {kNativeTscAuxMsr, 0, 0xFFFFFFFF}) == NativeMsrShadowEntry::Safe &&
            ClassifyNativeMsrShadowEntry(policy, key, {kNativeTscAuxMsr, 0, 1ULL << 32}) == NativeMsrShadowEntry::HardwareFailure);
    f.host.tsc_aux_available = false;
    Check(state, "unadvertised AUX cannot be classified as a guaranteed hardware entry-load failure", ClassifyNativeMsrShadowEntry(policy, key, {kNativeTscAuxMsr, 0, 0}) == NativeMsrShadowEntry::Unsupported);
    Fixture missing;
    missing.source.tsc_aux_known = false;
    Check(state, "required AUX cannot publish an independent post-entry-failure source without a successful read", !missing.Seed(true));
    Fixture high;
    high.source.tsc_aux = 1ULL << 32;
    Check(state, "a malformed AUX observation cannot become valid captured state", !high.Seed() && CaptureNativeMsrLive(high.source, high.live) != NativeMsrLiveStatus::Success);
    Fixture prefix;
    const bool ready = prefix.Seed();
    prefix.Table(NativeMsrListKind::ExitLoad, 0x2000, 3);
    prefix.Entry(0x2000, kNativeTscAuxMsr, 1);
    prefix.Entry(0x2010, kNativeTscAuxMsr, 2);
    prefix.Entry(0x2020, kNativeTscAuxMsr, 1ULL << 32);
    prefix.input.msrs.context = &prefix;
    prefix.input.msrs.write = [](void* opaque, u32 msr, u64 value) {
        auto& current = *static_cast<Fixture*>(opaque);
        return WriteNativeMsrHostRuntime(current.runtime, current.id, current.profile, msr, value);
    };
    Check(state, "ordered AUX loads retain the completed prefix when a later entry causes abort4",
        ready && !ExecuteNativeMsrHostLoad(prefix, prefix.input, prefix.runtime, prefix.state) &&
            prefix.state.status == NativeMsrTransferStatus::VirtualAbort && prefix.state.completed_entries == 2 && prefix.runtime.tsc_aux == 2);
}

struct AuxOps {
    u64 value = 0xABCDEF01;
    u32 reads = 0, writes = 0;
    bool owned = true, fail_read = false, fail_write = false, bad_readback = false, lose_final = false;
    NativeMsrHostRuntime* changed_runtime = nullptr;
    bool Identity() const { return owned && !(lose_final && writes != 0); }
    bool ReadAux(u64& output) {
        ++reads;
        if (changed_runtime != nullptr && reads == 1) changed_runtime->tsc_aux ^= 1U;
        output = bad_readback && writes != 0 ? value ^ 1U : value;
        return !fail_read;
    }
    bool WriteAux(u64 input) { ++writes; if (fail_write) return false; value = input; return true; }
};

void CheckCommit(TestState& state) {
    Fixture f;
    const bool seeded = f.Seed();
    f.runtime.status = NativeMsrHostStatus::Loading;
    const bool loaded = WriteNativeMsrHostRuntime(f.runtime, f.id, f.profile, kNativeTscAuxMsr, 0x42) == NativeMsrValueStatus::Success;
    f.runtime.status = NativeMsrHostStatus::Sealed;
    AuxOps ops;
    NativeTscAuxCommit journal{};
    const bool committed = CommitNativeHostTscAux(ops, f.runtime, f.id, journal);
    Check(state, "sealed HOST AUX is written to hardware and read back before publication",
        seeded && loaded && committed && ops.value == 0x42 && ops.writes == 1 && ops.reads == 2 && journal.written && journal.status == NativeTscAuxCommitStatus::Committed);
    Check(state, "completed AUX commit cannot execute the write again", !CommitNativeHostTscAux(ops, f.runtime, f.id, journal) && ops.writes == 1);
    bool stopped = true;
    for (u32 fault = 0; fault < 6; ++fault) {
        AuxOps bad;
        auto expected = f.id;
        NativeTscAuxCommit result{};
        if (fault == 0) bad.owned = false;
        if (fault == 1) bad.fail_read = true;
        if (fault == 2) bad.fail_write = true;
        if (fault == 3) bad.bad_readback = true;
        if (fault == 4) bad.lose_final = true;
        if (fault == 5) ++expected.serial;
        stopped &= !CommitNativeHostTscAux(bad, f.runtime, expected, result) && result.status == NativeTscAuxCommitStatus::Failed;
        if (fault == 3 || fault == 4)
            stopped &= result.write_attempted && result.written && result.before == 0xABCDEF01 && result.target == 0x42 && MatchNativeMsrLiveIdentity(result.capture, f.id);
        const u32 writes = bad.writes;
        stopped &= !CommitNativeHostTscAux(bad, f.runtime, expected, result) && writes == bad.writes;
    }
    Check(state, "AUX read write readback stale source or final identity failure is sticky and never replayed", stopped);
    AuxOps unchanged;
    unchanged.value = 0x42;
    NativeTscAuxCommit equal{};
    Check(state, "an unchanged AUX target does not issue a redundant WRMSR", CommitNativeHostTscAux(unchanged, f.runtime, f.id, equal) && unchanged.writes == 0);
    bool boundary = true;
    for (const u64 target : {0ULL, 0xFFFFFFFFULL}) {
        f.runtime.tsc_aux = target;
        AuxOps current;
        NativeTscAuxCommit committed_boundary{};
        boundary &= CommitNativeHostTscAux(current, f.runtime, f.id, committed_boundary) && current.value == target && current.writes == 1;
    }
    Check(state, "AUX physical commit preserves zero and the complete unsigned32 boundary", boundary);
    f.runtime.tsc_aux = 0x42;
    auto changed = f.runtime;
    AuxOps mutation;
    mutation.changed_runtime = &changed;
    NativeTscAuxCommit raced{};
    Check(state, "a callback cannot substitute another AUX target between source validation and the physical write",
        !CommitNativeHostTscAux(mutation, changed, f.id, raced) && mutation.writes == 0 && raced.target == 0x42 && raced.status == NativeTscAuxCommitStatus::Failed);
    f.runtime.tsc_aux_written = false;
    AuxOps passthrough;
    NativeTscAuxCommit inherited{};
    Check(state, "inherited AUX with no exit-load write needs no hardware access", CommitNativeHostTscAux(passthrough, f.runtime, f.id, inherited) && passthrough.reads == 0 && passthrough.writes == 0);
    NativeTscAuxCommit dirty{};
    dirty.write_attempted = true;
    AuxOps old;
    Check(state, "a dirty Idle AUX journal cannot erase previous side-effect evidence", !CommitNativeHostTscAux(old, f.runtime, f.id, dirty) && dirty.status == NativeTscAuxCommitStatus::Failed && dirty.write_attempted && old.reads == 0);
}

void CheckFixup(TestState& state) {
    std::array<u64, 6> frame{0, reinterpret_cast<u64>(&HvRootWriteTscAuxInstruction), 0x10, 0x202, 0x8000, 0x18};
    std::array<u64, 15> registers{}, output{};
    registers.fill(0x123456789ABCDEF0ULL);
    auto expected = frame;
    expected[1] = reinterpret_cast<u64>(&HvRootWriteTscAuxFailure);
    Check(state, "the production GP whitelist recovers only the dedicated AUX WRMSR and preserves the entire frame and GPRs",
        HvTestRootMsrFixup(frame.data(), registers.data(), output.data()) == 1 && frame == expected && registers == output);
    bool rejected = true;
    for (u32 fault = 0; fault < 3; ++fault) {
        frame = {0, reinterpret_cast<u64>(&HvRootWriteTscAuxInstruction), 0x10, 0x202, 0x8000, 0x18};
        if (fault == 0) frame[0] = 1;
        if (fault == 1) frame[2] |= 3;
        if (fault == 2) ++frame[1];
        const auto original = frame;
        rejected &= HvTestRootMsrFixup(frame.data(), registers.data(), output.data()) == 0 && frame == original && output == registers;
    }
    Check(state, "the AUX GP fixup refuses nonzero errors lower privilege and adjacent instruction addresses", rejected);
    Check(state, "the AUX writer rejects reserved high bits before any privileged instruction", !HvRootWriteTscAux(1ULL << 32));
}

}  // namespace

void RunNativeTscAuxContract(const fs::path& root, TestState& state) {
    CheckLists(state); CheckCommit(state); CheckFixup(state);
    const auto capture = ReadText(root / "src/vmx/native_msr_live_capture.cpp", state);
    const auto load = ReadText(root / "src/vmx/native_msr_exit_load.cpp", state);
    Check(state, "only requested exit lists sample AUX on the current02 serial", ContainsInOrder(capture, {"tsc_aux_required", "ranges[1].count", "ranges[2].count", "HvRootReadMsr(kNativeTscAuxMsr"}));
    Check(state, "actual HOST Context commits AUX with the guarded physical writer", ContainsInOrder(load, {"ApplyCapturedNativeHostMsrs01", "NativeReflectionCommitStep::Context", "CommitNativeHostTscAux"}) && Contains(load, "HvRootWriteTscAux"));
}

}  // namespace knhv_tests
