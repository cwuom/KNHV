#include "test_support.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_msr_host_runtime.h"
#include "knhv_native_msr_store_memory.h"

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture : msr_transfer::Fixture {
    NativeMsrLiveIdentity expected{19, 7, 11, 1, 0x2000, 3, 9, NativeMsrLiveOrigin::Normal02};
    NativeMsrLiveInput assembly_input{};
    NativeMsrExitAssembly assembly{};
    NativeMsrHostRuntime runtime{};
    NativeHost12Snapshot host{};
    NativeMsrHostProfile profile{&host, 0x100, true};
    NativeVmcsImage image{};
    bool owned = true, lose_final = false, lose_after_read = false;

    Fixture() {
        assembly_input.identity = expected;
        assembly_input.kernel_gs = 0xFFFF800000001000ULL;
        assembly_input.xss = 0x100;
        assembly_input.kernel_gs_known = assembly_input.xss_known = true;
        host.ready = true;
        host.generation = expected.capability_generation;
        host.logical_index = expected.cpu;
        host.capabilities.linear_bits = 48;
        host.capabilities.efer_allowed = 0xD01;
        host.xss_available = true;
        host.xss_arch_mask = 0x900;
        constexpr u32 fields[] = {kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase, kVmcsFieldGuestSysenterCs,
            kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip, kVmcsFieldGuestDebugctl,
            kVmcsFieldGuestPat, kVmcsFieldGuestEfer};
        for (const auto field : fields) image.Put(field, 0);
        image.Put(kVmcsFieldGuestSysenterCs, 0x10);
        image.Put(kVmcsFieldGuestPat, 0x0007040600070406ULL);
        image.Put(kVmcsFieldGuestEfer, 0xD01);
        image.Put(kVmcsFieldGuestCr0, 0x80000021);
        input.msrs = {this, nullptr, Write};
        input.memory = {this, nullptr, ReadTable, nullptr};
    }
    bool Seed(bool failed = false) {
        assembly_input.normal_exit = !failed;
        return CaptureNativeMsrExitAssembly(assembly_input, true, assembly) &&
            SeedNativeMsrHostRuntime(image, assembly, expected, failed, runtime);
    }
    bool Identity() const { return owned && !(lose_final && state.status == NativeMsrTransferStatus::Success); }
    NativeMemoryStatus Prepare(u64 address, u32 length, NativeMemoryAccess mode, u32& type) const {
        type = 6;
        return Identity() && mode == NativeMemoryAccess::Read &&
            IsNativeMsrExitLoadRead(plan.ranges[2], state, address, length) ?
            NativeMemoryStatus::Success : NativeMemoryStatus::HostFailure;
    }
    NativeMemoryResult Read(u64 address, NativeMsrListEntry& output, u32) {
        const auto result = ReadMemory(this, address, &output, sizeof(output));
        if (lose_after_read) owned = false;
        return result;
    }
    static NativeMemoryResult ReadTable(void* opaque, u64 address, void* output, u32 length) {
        if (output == nullptr || length != sizeof(NativeMsrListEntry)) return {NativeMemoryStatus::InvalidRange, 0};
        return ReadNativeMsrListEntry(*static_cast<Fixture*>(opaque), address, *static_cast<NativeMsrListEntry*>(output));
    }
    NativeMsrValueStatus Write(u32 msr, u64 value) { return WriteNativeMsrHostRuntime(runtime, expected, profile, msr, value); }
    static NativeMsrValueStatus Write(void* opaque, u32 msr, u64 value) {
        auto& f = *static_cast<Fixture*>(opaque);
        return f.Identity() ? f.Write(msr, value) : NativeMsrValueStatus::BackendFailure;
    }
    bool Run() { return ExecuteNativeMsrHostLoad(*this, input, runtime, state); }
};

void CheckAssembly(TestState& state) {
    Fixture failed;
    Check(state, "failed entry ASM provenance does not require a normal guest VMCS observation",
        failed.Seed(true) && failed.assembly.entry_failure && failed.runtime.entry_failure &&
            failed.runtime.values[8] == 0xFFFF800000001000ULL && failed.runtime.values[9] == 0x100);
    Check(state, "a failed entry ASM source cannot be relabelled as a normal02 source",
        !IsNativeMsrHostSource(failed.assembly, failed.expected, false));
    Fixture overwritten;
    overwritten.assembly_input.exit_msr_load_count = 1;
    Check(state, "physical exit load uncertainty leaves both ASM MSRs unknown while preserving explicit provenance",
        overwritten.Seed() && (overwritten.runtime.known & 0x300U) == 0);
    NativeMsrExitAssembly rejected{};
    Check(state, "an invalid ASM prefix cannot certify host runtime values on an entry failure",
        !CaptureNativeMsrExitAssembly(failed.assembly_input, false, rejected) && !rejected.ready);
}

void CheckRules(TestState& state) {
    Fixture f;
    const bool seeded = f.Seed();
    f.runtime.status = NativeMsrHostStatus::Loading;
    Check(state, "SYSENTER CS list load ignores upper32 while preserving writable31to16 and accepting selector zero",
        seeded && f.Write(0x174, 0xDEADBEEFABCD0000ULL) == NativeMsrValueStatus::Success && f.runtime.values[2] == 0xABCD0000);
    Check(state, "EFER LMA write is ignored after HOST64 instead of producing a false abort four",
        f.Write(0xC0000080, 0x901) == NativeMsrValueStatus::Success && f.runtime.values[7] == 0xD01);
    Check(state, "EFER LME changes with paging enabled and reserved bits fail without changing the last value",
        f.Write(0xC0000080, 0x801) == NativeMsrValueStatus::GuestGp &&
            f.Write(0xC0000080, 0x8000000000000D01ULL) == NativeMsrValueStatus::GuestGp && f.runtime.values[7] == 0xD01);
    Check(state, "valid PAT list values are writable and invalid cache encodings fail before mutation",
        f.Write(0x277, 0x0606060606060606ULL) == NativeMsrValueStatus::Success &&
            f.Write(0x277, 0x0606060606060602ULL) == NativeMsrValueStatus::GuestGp && f.runtime.values[6] == 0x0606060606060606ULL);
    const u64 wide = 0x0080000000001000ULL;
    const bool narrow = f.Write(0xC0000102, wide) == NativeMsrValueStatus::GuestGp;
    f.host.capabilities.linear_bits = 57;
    Check(state, "KGS and SYSENTER list writes use CPU canonical width without imposing a48bit paging policy",
        narrow && f.Write(0xC0000102, wide) == NativeMsrValueStatus::Success &&
            f.Write(0x175, wide) == NativeMsrValueStatus::Success && f.Write(0x176, wide) == NativeMsrValueStatus::Success);
    Check(state, "XSS architectural faults remain distinct from a supported value outside the fixed saved layout",
        f.Write(0xDA0, 2) == NativeMsrValueStatus::GuestGp && f.Write(0xDA0, 0x800) == NativeMsrValueStatus::Unsupported &&
            f.Write(0xDA0, 0) == NativeMsrValueStatus::Success && f.runtime.values[9] == 0);
    Check(state, "unknown model DEBUGCTL and MSRs are unsupported instead of invented guest faults",
        f.Write(0x1D9, 2) == NativeMsrValueStatus::Unsupported && f.Write(0x10, 0) == NativeMsrValueStatus::Unsupported &&
            f.Write(0x1D9, 0) == NativeMsrValueStatus::Success);
    f.host.capabilities.bus_lock_detect = true;
    Check(state, "a frozen BLD capability permits only the proven DEBUGCTL bus lock bit",
        f.Write(0x1D9, 4) == NativeMsrValueStatus::Success && f.runtime.values[5] == 4 &&
            f.Write(0x1D9, 5) == NativeMsrValueStatus::Unsupported && f.runtime.values[5] == 4);
    f.host.capabilities.bus_lock_detect = false;
    Check(state, "absent architectural BLD faults without erasing the earlier successful DEBUGCTL value",
        f.Write(0x1D9, 4) == NativeMsrValueStatus::GuestGp && f.runtime.values[5] == 4);
    Check(state, "FS and GS base remain prohibited for list load despite existing host runtime slots",
        f.Write(0xC0000100, 0) == NativeMsrValueStatus::GuestGp && f.Write(0xC0000101, 0) == NativeMsrValueStatus::GuestGp);
    ++f.expected.serial;
    Check(state, "a stale capture cannot modify host runtime even for otherwise valid MSR values",
        f.Write(0x174, 0x20) == NativeMsrValueStatus::BackendFailure && f.runtime.values[2] == 0xABCD0000);
}

void CheckPipeline(TestState& state) {
    for (const bool failed : {false, true}) {
        Fixture f;
        f.Table(NativeMsrListKind::ExitLoad, 0x1000, 4);
        f.Entry(0x1000, 0x174, 0xAAAA0010);
        f.Entry(0x1010, 0x174, 0xBBBB0020);
        f.Entry(0x1020, 0xC0000102, 0xFFFF800000002000ULL);
        f.Entry(0x1030, 0xDA0, 0);
        struct Context { u64 GuestKernelGsBase = 7, GuestXss = 0x100, Rax = 11; } context;
        const bool done = f.Seed(failed) && f.Run() && OverlayNativeMsrHostRuntime(f.runtime, f.expected, f.image) &&
            ApplyNativeMsrHostContext(f.runtime, f.expected, context);
        u64 cs = 0;
        Check(state, "normal and failed entry exit loads override HOST12 in order and reach the consumed VMCS and ASM values",
            done && f.image.Get(kVmcsFieldGuestSysenterCs, cs) && cs == 0xBBBB0020 &&
                context.GuestKernelGsBase == 0xFFFF800000002000ULL && context.GuestXss == 0 && context.Rax == 11 &&
                f.state.committed_msrs == 4 && f.state.completed_entries == 4 && f.runtime.written == 0x304);
        const auto reads = f.reads;
        Check(state, "a sealed exit load cannot replay its list or overwrite the runtime source",
            !f.Run() && f.reads == reads && !SeedNativeMsrHostRuntime(f.image, f.assembly, f.expected, failed, f.runtime) &&
                f.runtime.status == NativeMsrHostStatus::Sealed);
    }
    Fixture zero;
    zero.input.memory = {};
    zero.input.msrs = {};
    Check(state, "zero count exit load preserves HOST12 and inherited ASM values without table access",
        zero.Seed() && zero.Run() && zero.reads == 0 && zero.runtime.values[2] == 0x10 && zero.runtime.written == 0);
    Fixture bld;
    bld.host.capabilities.bus_lock_detect = true;
    bld.Table(NativeMsrListKind::ExitLoad, 0x1000, 3);
    bld.Entry(0x1000, 0x1D9, 0);
    bld.Entry(0x1010, 0x1D9, 4);
    bld.Entry(0x1020, 0x1D9, 5);
    Check(state, "an unsupported DEBUGCTL combination preserves the repeated BLD write prefix without sealing runtime",
        bld.Seed() && !bld.Run() && bld.state.status == NativeMsrTransferStatus::Unsupported &&
            bld.state.committed_msrs == 2 && bld.runtime.values[5] == 4 && bld.runtime.written == (1U << 5));
    Fixture absent;
    absent.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    absent.Entry(0x1000, 0x1D9, 4);
    Check(state, "architecturally absent BLD becomes exit load abort four without changing the baseline DEBUGCTL",
        absent.Seed() && !absent.Run() && absent.state.status == NativeMsrTransferStatus::VirtualAbort &&
            absent.state.abort_code == 4 && absent.state.committed_msrs == 0 && absent.runtime.values[5] == 0);
}

void CheckFailures(TestState& state) {
    Fixture f;
    f.Table(NativeMsrListKind::ExitLoad, 0x1000, 2);
    f.Entry(0x1000, 0x174, 0x12340010);
    f.Entry(0x1010, 0x277, 2);
    struct Context { u64 GuestKernelGsBase = 7, GuestXss = 9; } context;
    Check(state, "invalid exit load retains its runtime prefix and abort four but cannot publish host context",
        f.Seed() && !f.Run() && f.state.status == NativeMsrTransferStatus::VirtualAbort && f.state.abort_code == 4 &&
            f.state.committed_msrs == 1 && f.runtime.values[2] == 0x12340010 && f.runtime.written == 4 &&
            !ApplyNativeMsrHostContext(f.runtime, f.expected, context) && context.GuestKernelGsBase == 7);
    Fixture short_read;
    short_read.Table(NativeMsrListKind::ExitLoad, 0x1000, 2);
    short_read.Entry(0x1000, 0x174, 0x20);
    short_read.Entry(0x1010, 0x174, 0x30);
    short_read.short_read = 2;
    Check(state, "short exit load table read preserves prior runtime writes without replay or fabricated abort",
        short_read.Seed() && !short_read.Run() && short_read.state.status == NativeMsrTransferStatus::BackendFailure &&
            short_read.state.committed_msrs == 1 && short_read.runtime.values[2] == 0x20 && short_read.state.abort_code == 0);
    Fixture lost;
    lost.lose_final = true;
    Check(state, "final identity loss cannot seal host runtime even after a successful zero count load",
        lost.Seed() && !lost.Run() && lost.state.status == NativeMsrTransferStatus::BackendFailure &&
            lost.runtime.status == NativeMsrHostStatus::Failed);
    Fixture missing;
    missing.assembly_input.exit_msr_load_count = 1;
    Check(state, "unknown inherited KGS cannot be silently zero filled when sealing a zero count load",
        missing.Seed() && !missing.Run() && missing.state.status == NativeMsrTransferStatus::Unsupported);
    Fixture unknown;
    unknown.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    unknown.Entry(0x1000, 0x10, 0);
    Check(state, "unimplemented exit MSRs retain Unsupported and cannot be committed as a successful host load",
        unknown.Seed() && !unknown.Run() && unknown.state.status == NativeMsrTransferStatus::Unsupported && unknown.state.abort_code == 0);
}

void CheckBoundaries(TestState& state) {
    Fixture bad_mode;
    bad_mode.image.Put(kVmcsFieldGuestEfer, 0x901);
    Check(state, "host runtime cannot certify a baseline missing the HOST64 LMA state",
        !bad_mode.Seed() && bad_mode.runtime.status == NativeMsrHostStatus::Failed && bad_mode.runtime.known == 0);
    Fixture missing;
    missing.image.count = 2;
    Check(state, "a partial HOST12 image fails without publishing an invented MSR baseline",
        !missing.Seed() && missing.runtime.status == NativeMsrHostStatus::Failed && missing.runtime.known == 0);
    Fixture source;
    const bool seeded = source.Seed(true);
    bool isolated = true;
    for (u32 change = 0; change < 8; ++change) {
        auto expected = source.expected;
        switch (change) {
            case 0: ++expected.cpu; break;
            case 1: ++expected.capability_generation; break;
            case 2: ++expected.epoch; break;
            case 3: ++expected.sequence; break;
            case 4: ++expected.serial; break;
            case 5: ++expected.model_generation; break;
            case 6: expected.vmcs += 0x1000; break;
            default: expected.origin = NativeMsrLiveOrigin::Normal01; break;
        }
        isolated &= !IsNativeMsrHostSource(source.assembly, expected, true);
    }
    Check(state, "entry failure ASM provenance separates every capture identity component", seeded && isolated);
    Fixture lost;
    lost.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    lost.Entry(0x1000, 0x174, 0x20);
    lost.lose_after_read = true;
    Check(state, "exit load read identity loss keeps the real read count without publishing its MSR index or value",
        lost.Seed() && !lost.Run() && lost.state.status == NativeMsrTransferStatus::BackendFailure &&
            lost.state.access.transferred == 16 && !lost.state.msr_index_known && lost.runtime.written == 0);
    Fixture resolved;
    resolved.assembly_input.exit_msr_load_count = 1;
    resolved.Table(NativeMsrListKind::ExitLoad, 0x1000, 2);
    resolved.Entry(0x1000, 0xC0000102, 0x1000);
    resolved.Entry(0x1010, 0xDA0, 0);
    Check(state, "ordered exit load can resolve unknown inherited ASM values before sealing without borrowing old observations",
        resolved.Seed(true) && resolved.Run() && resolved.runtime.values[8] == 0x1000 && resolved.runtime.values[9] == 0);
    Fixture profile;
    const bool ready = profile.Seed();
    profile.runtime.status = NativeMsrHostStatus::Loading;
    ++profile.host.generation;
    const bool stale = profile.Write(0x174, 0x20) == NativeMsrValueStatus::BackendFailure;
    --profile.host.generation;
    profile.host.xss_available = false;
    const bool absent = profile.Write(0xDA0, 0) == NativeMsrValueStatus::GuestGp;
    profile.host.xss_available = true;
    profile.profile.xss_frame_known = false;
    Check(state, "MSR writes require a matching capability generation and distinguish missing XSS from an unavailable save frame",
        ready && stale && absent && profile.Write(0xDA0, 0) == NativeMsrValueStatus::Unsupported);
    Fixture final;
    final.Table(NativeMsrListKind::ExitLoad, 0x1000, 2);
    final.Entry(0x1000, 0x174, 0x12340010);
    final.Entry(0x1010, 0xC0000102, 0x2000);
    final.lose_final = true;
    const bool failed = final.Seed() && !final.Run();
    const auto reads = final.reads;
    Check(state, "identity loss after a nonzero load retains every committed MSR and dirty value while refusing seal and replay",
        failed && final.state.status == NativeMsrTransferStatus::BackendFailure && final.state.committed_msrs == 2 &&
            final.runtime.written == 0x104 && final.runtime.values[8] == 0x2000 &&
            final.runtime.status == NativeMsrHostStatus::Failed && !final.Run() && final.reads == reads);
    Fixture missing_xss;
    missing_xss.assembly_input.exit_msr_load_count = 1;
    missing_xss.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    missing_xss.Entry(0x1000, 0xC0000102, 0x2000);
    Check(state, "an enabled XSS save frame requires a known final XSS even when KGS is explicitly resolved",
        missing_xss.Seed() && !missing_xss.Run() && missing_xss.runtime.values[8] == 0x2000 &&
            missing_xss.state.status == NativeMsrTransferStatus::Unsupported && missing_xss.state.committed_msrs == 1);
    Fixture overlay;
    const bool sealed = overlay.Seed() && overlay.Run();
    overlay.image.count = 2;
    Check(state, "an incomplete target image cannot receive a partial runtime overlay",
        sealed && !OverlayNativeMsrHostRuntime(overlay.runtime, overlay.expected, overlay.image) && overlay.image.count == 2);
}

}  // namespace

void RunNativeMsrHostRuntimeContract(const fs::path& root, TestState& state) {
    CheckAssembly(state); CheckRules(state); CheckPipeline(state); CheckFailures(state); CheckBoundaries(state);
    const auto nested = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    Check(state, "actual reflection prepares exit load after HOST12 planning and before completing its model transaction",
        ContainsInOrder(nested, {"bool ReflectOwnedExit", "ExecuteNativeExitStore02", "BuildNativeReflectionPlan",
            "PrepareNativeExitLoad01(vcpu)", "CommitNativeReflection"}));
    Check(state, "reflection consumes the sealed host MSRs while internal continuation retains its normal02 source",
        ContainsInOrder(nested, {"struct ReflectionOps", "ApplyCapturedNativeHostMsrs01(vcpu, *context)",
            "struct ContinueOps", "ApplyCapturedNativeKgs02(vcpu, *context)"}));
    const auto capture = ReadText(root / "src/vmx/native_msr_live_capture.cpp", state);
    Check(state, "failed entry ASM capture checks physical control state before returning without reading guest fields",
        ContainsInOrder(capture, {"bool CaptureNativeMsrLive02", "Current02(vcpu) || !Controls(input)",
            "CaptureNativeMsrExitAssembly", "if (!input.normal_exit)", "MemoryBarrier()", "input.context = &entry.exit_capture.guest"}));
    const auto binding = ReadText(root / "src/vmx/native_msr_exit_load.cpp", state);
    Check(state, "actual host runtime context consumption is scoped to the committed reflection step with current01",
        ContainsInOrder(binding, {"bool ApplyCapturedNativeHostMsrs01", "owner.pending", "NativeReflectionCommitStep::Context",
            "model_committed", "NativeVmEntryPhase::Pending02", "HvVmPtrSt(&current)", "ApplyNativeMsrHostContext"}));
    const auto runner = binding.substr(0, binding.find("bool ApplyCapturedNativeHostMsrs01"));
    Check(state, "the exit load runner reads exact entries without physical MSR or list writes before HOST Context",
        ContainsInOrder(runner, {"CheckNativePhysicalContext", "SelectNativeMsrListMemoryType", "ReadNativePhysical"}) &&
            !Contains(runner, "WriteNativePhysical") && !Contains(runner, "__writemsr") &&
            !Contains(runner, "HvRootReadMsr") && !Contains(runner, "HvRootWriteTscAux"));
}

}  // namespace knhv_tests
