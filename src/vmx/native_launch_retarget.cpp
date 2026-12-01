#include "vmm_internal.h"
#include "knhv_native_launch_retarget.h"

bool MatchesFrozenNativeLaunch(u32 cpu, u64 epoch);

namespace {
using namespace knhv;
using V = NativeLaunchValue;

struct SnapshotOps {
    VcpuContext& vcpu;
    NativeLaunchSnapshot& output;
    const NativeLaunchSnapshot* prepared;
    u32 cpu;
    u64 epoch, source_cr3, expected_cr0, expected_cr4;
    u32 features = 0, cpu_bits = 48, physical_bits = 0;

    SnapshotOps(VcpuContext& owner, NativeLaunchSnapshot& target,
                const NativeLaunchSnapshot* previous, u64 held_epoch)
        : vcpu(owner), output(target), prepared(previous), cpu(CurrentProcessorIndex()),
          epoch(held_epoch), source_cr3(__readcr3()),
          expected_cr0(AdjustCr0(owner.OriginalCr0)),
          expected_cr4(AdjustCr4(owner.OriginalCr4 | CR4_VMXE)) {
        int registers[4]{};
        __cpuid(registers, 0);
        const auto maximum = static_cast<u32>(registers[0]);
        if (maximum >= 7) {
            __cpuidex(registers, 7, 0);
            if ((static_cast<u32>(registers[1]) & (1U << 25)) != 0) features |= NativeLaunchPt;
            if ((static_cast<u32>(registers[2]) & CPUID_7_ECX_CET_SHSTK) != 0)
                features |= NativeLaunchUserShadow | NativeLaunchCet;
            if ((static_cast<u32>(registers[3]) & CPUID_7_EDX_CET_IBT) != 0)
                features |= NativeLaunchUserIbt | NativeLaunchCet;
        }
        if (g_XstateMode != XstateSaveFxsave) features |= NativeLaunchXsave;
        if (g_XsavesEnabled) features |= NativeLaunchXsaves;
        if ((vcpu.XstateCapabilities.instruction_features & CPUID_D1_XFD) != 0) features |= NativeLaunchXfd;
        if (g_XsavesEnabled && (g_XsavesMask & IA32_XSS_CET_S) != 0) features |= NativeLaunchCetSImage;
        if (g_XsavesEnabled && (g_XsavesMask & IA32_XSS_CET_U) != 0) features |= NativeLaunchCetUImage;
        __cpuid(registers, static_cast<int>(0x80000000U));
        if (static_cast<u32>(registers[0]) >= 0x80000008U) {
            __cpuidex(registers, static_cast<int>(0x80000008U), 0);
            physical_bits = static_cast<u32>(registers[0]) & 0xFFU;
            cpu_bits = (static_cast<u32>(registers[0]) >> 8) & 0xFFU;
        }
    }
    bool Identity() const {
        u64 current = 0;
        const auto* control = NativeEntryControl(vcpu);
        return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu &&
            CurrentProcessorIndex() == cpu &&
            InterlockedCompareExchange(&g_HvLifecycle, 0, 0) == kHvLifecycleStarting &&
            InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuVmxOn &&
            InterlockedCompareExchange(&vcpu.VmcsCurrent, 0, 0) == VmcsCurrentStateActive &&
            InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) == 0 &&
            InterlockedCompareExchange(&vcpu.VmcsReadFailed, 0, 0) == 0 &&
            InterlockedCompareExchange(&vcpu.VmcsWriteFailed, 0, 0) == 0 &&
            control != nullptr && control->phase == NativeVmEntryPhase::Root01 &&
            IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) &&
            __readcr0() == expected_cr0 && __readcr4() == expected_cr4 && __readcr3() == source_cr3 &&
            (epoch == 0 ? KeGetCurrentIrql() <= DISPATCH_LEVEL :
                KeGetCurrentIrql() == IPI_LEVEL && MatchesFrozenNativeLaunch(cpu, epoch)) &&
            VmxOk(HvVmPtrSt(&current)) && current == vcpu.VmcsPhys;
    }
    u32 Features() const { return features; }
    u32 CpuLinearBits() const { return cpu_bits; }
    u64 DebugctlMask() const { return g_DebugctlMask; }
    bool ReadValue(V value, u64& out) const {
        switch (value) {
        case V::Owner: out = reinterpret_cast<u64>(&vcpu); return true;
        case V::Vmcs: out = vcpu.VmcsPhys; return true;
        case V::Cpu: out = cpu; return true;
        case V::LinearBits: out = g_LinearAddressBits; return true;
        case V::PhysicalBits: out = physical_bits; return true;
        case V::Cr0: out = __readcr0(); return true;
        case V::Cr3: out = NormalizeCr3(__readcr3(), __readcr4()); return true;
        case V::Cr4: out = __readcr4(); return true;
        case V::Dr7: out = GetDr7(); return IsValidGuestDr7(out);
        case V::Xcr0: out = _xgetbv(0); return out == g_HostXcr0Mask;
        case V::GdtBase: out = GetGdtBase(); return true;
        case V::GdtLimit: out = GetGdtLimit(); return true;
        case V::IdtBase: out = GetIdtBase(); return true;
        case V::IdtLimit: out = GetIdtLimit(); return true;
        default: break;
        }
        u32 msr = 0;
        switch (value) {
        case V::Efer: msr = MSR_IA32_EFER; break;
        case V::Pat: msr = MSR_IA32_PAT; break;
        case V::FsBase: msr = MSR_FS_BASE; break;
        case V::GsBase: msr = MSR_GS_BASE; break;
        case V::KernelGs: msr = MSR_IA32_KERNEL_GS_BASE; break;
        case V::Debugctl: msr = MSR_IA32_DEBUGCTL; break;
        case V::Xss: msr = MSR_IA32_XSS; break;
        case V::SCet: msr = MSR_IA32_S_CET; break;
        case V::Pl0: msr = MSR_IA32_PL0_SSP; break;
        case V::Pl1: msr = MSR_IA32_PL1_SSP; break;
        case V::Pl2: msr = MSR_IA32_PL2_SSP; break;
        case V::Ist: msr = MSR_IA32_INTERRUPT_SSP_TABLE; break;
        case V::UCet: msr = MSR_IA32_U_CET; break;
        case V::Pl3: msr = MSR_IA32_PL3_SSP; break;
        case V::Pt: msr = MSR_IA32_RTIT_CTL; break;
        case V::Xfd: msr = MSR_IA32_XFD; break;
        case V::XfdError: msr = MSR_IA32_XFD_ERR; break;
        case V::SysenterCs: msr = MSR_IA32_SYSENTER_CS; break;
        case V::SysenterEsp: msr = MSR_IA32_SYSENTER_ESP; break;
        case V::SysenterEip: msr = MSR_IA32_SYSENTER_EIP; break;
        default: return false;
        }
        return ReadMsrSafe(msr, &out) && (value != V::Xss || out == g_HostXssMask);
    }
    bool TablesMatch() const {
        // these resident native tables were checked during DPC setup; changed mappings need preparation again
        return output.Get(V::GdtBase) == vcpu.HostGdtBase && output.Get(V::GdtLimit) == vcpu.HostGdtLimit &&
            output.Get(V::IdtBase) == vcpu.HostIdtBase && output.Get(V::IdtLimit) == vcpu.HostIdtLimit;
    }
    bool ReadDescriptor(u16 selector, u64 (&out)[2]) const {
        out[0] = 0; out[1] = 0;
        if (selector == 0) return true;
        const u64 offset = selector & 0xFFF8U;
        const bool tss = selector == GetTr();
        const u64 bytes = tss ? 16U : 8U;
        if (!TablesMatch() || (selector & 4U) != 0 || offset > output.Get(V::GdtLimit) ||
            output.Get(V::GdtLimit) - offset < bytes - 1) return false;
        RtlCopyMemory(out, reinterpret_cast<const void*>(output.Get(V::GdtBase) + offset), static_cast<SIZE_T>(bytes));
        return true;
    }
    bool ReadSegment(u32 i, NativeLaunchSegment& out) const {
        if (i >= 8 || !TablesMatch()) return false;
        switch (i) {
        case 0: out.selector = GetEs(); break; case 1: out.selector = GetCs(); break;
        case 2: out.selector = GetSs(); break; case 3: out.selector = GetDs(); break;
        case 4: out.selector = GetFs(); break; case 5: out.selector = GetGs(); break;
        case 6: out.selector = GetLdtr(); break; case 7: out.selector = GetTr(); break;
        default: return false;
        }
        out.limit = HvGetSegmentLimit(out.selector); out.ar = HvGetSegmentAr(out.selector); out.base = 0;
        if (i == 4) out.base = output.Get(V::FsBase);
        if (i == 5) out.base = output.Get(V::GsBase);
        if (i == 7) out.base = GetTssBase(output.Get(V::GdtBase), static_cast<u16>(output.Get(V::GdtLimit)), out.selector);
        return ReadDescriptor(out.selector, out.descriptor);
    }
    bool ReadIdtWord(u32 i, u64& out) const {
        if (!TablesMatch() || i >= kNativeLaunchIdtWords ||
            static_cast<u64>(i) * 8 + 7 > output.Get(V::IdtLimit)) return false;
        RtlCopyMemory(&out, reinterpret_cast<const void*>(output.Get(V::IdtBase) + static_cast<u64>(i) * 8), sizeof(out));
        return true;
    }
    bool ReadIst(u32 i, u64& out) const {
        const auto& tr = output.segments[7];
        const u32 offset = 36U + i * 8U;
        if (!TablesMatch() || i >= 7 || tr.base != vcpu.HostTrBase || tr.limit != vcpu.HostTrLimit ||
            tr.ar != vcpu.HostTrAr || tr.limit < offset + 7) return false;
        RtlCopyMemory(&out, reinterpret_cast<const void*>(tr.base + offset), sizeof(out));
        return true;
    }
    bool ReadRootField(u32 field, u64& out) const { return VmReadChecked(field, &out); }
};

struct RetargetOps {
    SnapshotOps& source;
    bool Identity() const { return source.Identity(); }
    bool Write(u32 field, u64 value) const { return VmWriteChecked(field, value); }
    bool Read(u32 field, u64& value) const { return VmReadChecked(field, &value); }
    bool Publish(const NativeLaunchSnapshot& state, const NativeLaunchRetargetPlan&) const {
        if (!Identity()) return false;
        auto& vcpu = source.vcpu;
        auto* frame = reinterpret_cast<u8*>(vcpu.HostStackTop - VMEXIT_FRAME_SIZE);
        const auto store = [&](u64 offset, u64 value) { RtlCopyMemory(frame + offset, &value, sizeof(value)); };
        store(VMEXIT_HOST_KGS_OFFSET, state.Get(V::KernelGs));
        store(VMEXIT_HOST_DR7_OFFSET, state.Get(V::Dr7));
        store(VMEXIT_HOST_DEBUGCTL_OFFSET, state.Get(V::Debugctl));
        store(VMEXIT_HOST_XCR0_OFFSET, state.Get(V::Xcr0));
        store(VMEXIT_HOST_XSS_OFFSET, state.Get(V::Xss));
        vcpu.GuestGsBase = state.Get(V::GsBase); vcpu.GuestKernelGsBase = state.Get(V::KernelGs);
        vcpu.HostDr7 = state.Get(V::Dr7); vcpu.GuestDr7 = state.Get(V::Dr7);
        vcpu.HostDebugctl = state.Get(V::Debugctl); vcpu.GuestDebugctl = state.Get(V::Debugctl);
        vcpu.HostXcr0 = state.Get(V::Xcr0); vcpu.GuestXcr0 = state.Get(V::Xcr0);
        vcpu.HostXss = state.Get(V::Xss); vcpu.GuestXss = state.Get(V::Xss);
        const auto& s = state.segments;
        vcpu.HostSegmentSelectorsLow = PackSegmentSelectors(s[1].selector, s[2].selector, s[3].selector, s[0].selector);
        vcpu.HostSegmentSelectorsHigh = PackSegmentSelectors(s[4].selector, s[5].selector, s[6].selector, s[7].selector);
        vcpu.HostCsLimit = s[1].limit; vcpu.HostCsAr = s[1].ar;
        vcpu.HostSsLimit = s[2].limit; vcpu.HostSsAr = s[2].ar;
        vcpu.LaunchRawGuestCr3 = source.source_cr3; vcpu.LaunchGuestCr3 = state.Get(V::Cr3);
        vcpu.LaunchCr3Metadata = PackLaunchCr3Metadata(source.source_cr3, vcpu.HostCr3,
            state.Get(V::Cr4), vcpu.NativeLaunchPrepared.root[2].value);
        MemoryBarrier();
        return Identity();
    }
};
}  // namespace

bool CapturePreparedNativeLaunchState(VcpuContext& vcpu) {
    SnapshotOps ops{vcpu, vcpu.NativeLaunchPrepared, nullptr, 0};
    if (!CaptureNativeLaunchSnapshot(ops, vcpu.NativeLaunchPrepared)) return false;
    if (!PrepareNativeLaunchRecovery(vcpu)) {
        vcpu.NativeLaunchPrepared.failure = NativeLaunchRetargetFailure::Capture;
        return false;
    }
    if (PrepareNativeLaunchSource(vcpu)) return true;
    vcpu.NativeLaunchPrepared.failure = NativeLaunchRetargetFailure::Capture;
    vcpu.NativeLaunchPrepared.failure_index = static_cast<u32>(vcpu.NativeLaunchSource.failure);
    return false;
}

bool RetargetFrozenNativeLaunchState(VcpuContext& vcpu, u64 epoch, void* frame, void* thunk) {
    auto& plan = vcpu.NativeLaunchPlan;
    plan.ready = false; plan.count = 0; plan.verified = 0; plan.failure_index = 0;
    plan.failure = NativeLaunchRetargetFailure::InvalidState;
    vcpu.NativeLaunchCurrent.ready = false;
    const u64 address = reinterpret_cast<u64>(frame), target = reinterpret_cast<u64>(thunk);
    if (epoch == 0 || !vcpu.NativeLaunchPrepared.ready || address < 0x10000 ||
        (address & 15U) != 0 || address > ~0ULL - 0x188 || !IsCanonical(address) ||
        !IsCanonical(address + 0x187) || !IsCanonical(target) ||
        vcpu.HostStackTop < VMEXIT_FRAME_SIZE) return false;
    SnapshotOps capture{vcpu, vcpu.NativeLaunchCurrent, &vcpu.NativeLaunchPrepared, epoch};
    if (!capture.Identity()) { plan.failure = NativeLaunchRetargetFailure::Identity; return false; }
    if (!CaptureNativeLaunchSnapshot(capture, vcpu.NativeLaunchCurrent, &vcpu.NativeLaunchPrepared)) {
        plan.failure = vcpu.NativeLaunchCurrent.failure;
        plan.failure_index = vcpu.NativeLaunchCurrent.failure_index;
        return false;
    }
    // the caller checked the actual native stack range before entering this saved frame
    u64 flags = 0;
    RtlCopyMemory(&flags, reinterpret_cast<const void*>(address + 0x178), sizeof(flags));
    RetargetOps ops{capture};
    return CommitNativeLaunchRetarget(ops, vcpu.NativeLaunchPrepared, vcpu.NativeLaunchCurrent,
        address, target, flags, plan);
}
