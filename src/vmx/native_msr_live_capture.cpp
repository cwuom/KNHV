#include "nested_vmx_internal.h"

namespace {

knhv::NativeMsrLiveIdentity Identity(const VcpuContext& vcpu, bool second) {
    const auto& entry = *vcpu.NativeEntry;
    const auto& owner = entry.coordinator;
    return {vcpu.NestedCapabilitySample.generation, owner.epoch,
        second ? entry.ticket.sequence : owner.sequence, second ? entry.live02_serial : entry.live01_serial,
        second ? vcpu.NativeVmcs02Phys : vcpu.VmcsPhys, vcpu.NestedCapabilitySample.logical_index,
        second ? owner.generation : vcpu.NestedState->generation,
        second ? knhv::NativeMsrLiveOrigin::Normal02 : knhv::NativeMsrLiveOrigin::Normal01};
}

bool Fail(VcpuContext& vcpu, knhv::NativeMsrLiveSnapshot& snapshot) {
    snapshot.ready = false;
    snapshot.known = 0;
    if (snapshot.status == knhv::NativeMsrLiveStatus::Success) snapshot.status = knhv::NativeMsrLiveStatus::InvalidInput;
    vcpu.NativeEntry->coordinator.quarantined = true;
    return false;
}

bool Controls(knhv::NativeMsrLiveInput& input) {
    u64 exit = 0, count = 0;
    if (!VmxOk(HvVmReadChecked(knhv::kVmcsFieldExitControls, &exit)) || exit > 0xFFFFFFFFULL ||
        !VmxOk(HvVmReadChecked(knhv::kVmcsFieldExitMsrLoadCount, &count)) || count > 0xFFFFFFFFULL) return false;
    input.exit_controls = static_cast<u32>(exit);
    input.exit_msr_load_count = static_cast<u32>(count);
    return true;
}

bool Assembly(knhv::NativeMsrLiveInput& input, const VcpuContext& vcpu, const GuestContext& context, bool prefix_valid) {
    knhv::SetNativeMsrLiveAssembly(input, context, prefix_valid,
        g_XsavesEnabled && vcpu.NativeEntry->host_capabilities.xss_available);
    if (!HasNativeCetUserImage(vcpu)) return true;
    knhv::CetUserState state{};
    if (!prefix_valid || !ReadNativeCetUserContext(vcpu, context, state)) return false;
    input.user_cet = state.control;
    input.pl3_ssp = state.pl3_ssp;
    input.user_cet_known = true;
    input.pl3_ssp_known = vcpu.NativeEntry->host_capabilities.capabilities.cet_ss;
    return true;
}

bool ReadImage(void* context, u32 field, u64& value) {
    return static_cast<const knhv::NativeVmcsImage*>(context)->Get(field, value);
}

bool CaptureTscAux02(const VcpuContext& vcpu, knhv::NativeMsrLiveInput& input) {
    using namespace knhv;
    const auto& entry = *vcpu.NativeEntry;
    input.tsc_aux_required = entry.host_capabilities.tsc_aux_available &&
        (entry.plan02.msr_lists.ranges[1].count != 0 || entry.plan02.msr_lists.ranges[2].count != 0);
    if (!input.tsc_aux_required) return true;
    input.tsc_aux_known = input.exit_msr_load_count == 0 && HvRootReadMsr(kNativeTscAuxMsr, &input.tsc_aux) && input.tsc_aux <= 0xFFFFFFFFULL;
    return input.tsc_aux_known;
}

struct ContextSource {
    const GuestContext& context;
    static bool Read(void* opaque, u32 field, u64& value) {
        const auto& source = static_cast<const ContextSource*>(opaque)->context;
        switch (field) {
            case knhv::kVmcsFieldGuestFsBase: value = source.GuestFsBase; break;
            case knhv::kVmcsFieldGuestGsBase: value = source.GuestGsBase; break;
            case knhv::kVmcsFieldGuestSysenterCs: value = source.GuestSysenterCs; break;
            case knhv::kVmcsFieldGuestSysenterEsp: value = source.GuestSysenterEsp; break;
            case knhv::kVmcsFieldGuestSysenterEip: value = source.GuestSysenterEip; break;
            case knhv::kVmcsFieldGuestDebugctl: value = source.GuestDebugctl; break;
            case knhv::kVmcsFieldGuestPat: value = source.GuestPat; break;
            case knhv::kVmcsFieldGuestEfer: value = source.GuestEfer; break;
            default: return false;
        }
        return true;
    }
};

bool Current02(VcpuContext& vcpu) {
    auto& entry = *vcpu.NativeEntry;
    u64 current = 0;
    return HasNativeVmxMsrData(vcpu) && !entry.coordinator.quarantined &&
        knhv::ValidatePreparedNestedEntry(entry.coordinator, entry.ticket) &&
        VmxOk(HvVmPtrSt(&current)) && current == vcpu.NativeVmcs02Phys;
}

}  // namespace

void InvalidateNativeMsrLive01(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return;
    auto& snapshot = vcpu.NativeEntry->live01;
    snapshot.ready = false;
    snapshot.known = 0;
    snapshot.status = knhv::NativeMsrLiveStatus::InvalidInput;
}

bool RefreshNativeMsrLive01(VcpuContext& vcpu, const GuestContext& context, u32 reason) {
    using namespace knhv;
    if (vcpu.NativeEntry == nullptr) return true;
    auto& entry = *vcpu.NativeEntry;
    if (entry.track_live01 && vcpu.NestedState != nullptr && vcpu.NestedState->vmxon_active == 0) entry.track_live01 = false;
    if (!entry.track_live01 && reason != VM_EXIT_REASON_VMLAUNCH && reason != VM_EXIT_REASON_VMRESUME) return true;
    if (InterlockedCompareExchange(&vcpu.NestedStateReady, 0, 0) == 0) return !entry.track_live01;
    u64 current = 0;
    if (vcpu.NestedState == nullptr || !HasNativeVmxMsrData(vcpu) || !knhv_native::ReadNativeRoot01Current(vcpu, current) ||
        entry.live01_serial == ~u64{0}) return Fail(vcpu, entry.live01);
    ++entry.live01_serial;
    NativeMsrLiveInput input{};
    input.identity = Identity(vcpu, false);
    ContextSource source{context};
    input.context = &source;
    input.read_field = ContextSource::Read;
    if (!Assembly(input, vcpu, context, context.HaltVm == 0 && context.AbortVm == 0) ||
        !Controls(input) || CaptureNativeMsrLive(input, entry.live01) != NativeMsrLiveStatus::Success ||
        !knhv_native::ReadNativeRoot01Current(vcpu, current) ||
        ReadNativeMsrLive(entry.live01, Identity(vcpu, false), 0xC0000100U).status != NativeMsrValueStatus::Success)
        return Fail(vcpu, entry.live01);
    MemoryBarrier();
    return true;
}

namespace knhv_native {

bool CaptureNativeMsrLive02(VcpuContext& vcpu, const GuestContext& context, bool prefix_valid) {
    using namespace knhv;
    auto& entry = *vcpu.NativeEntry;
    entry.live02 = {};
    entry.exit_assembly = {};
    if (entry.live02_serial == ~u64{0}) return Fail(vcpu, entry.live02);
    ++entry.live02_serial;
    NativeMsrLiveInput input{};
    input.identity = Identity(vcpu, true);
    input.normal_exit = !entry.exit_capture.entry_failure;
    if (!Current02(vcpu) || !Controls(input)) return Fail(vcpu, entry.live02);
    if (!Assembly(input, vcpu, context, prefix_valid) || !CaptureTscAux02(vcpu, input) ||
        !CaptureNativeMsrExitAssembly(input, prefix_valid, entry.exit_assembly) || !Current02(vcpu))
        return Fail(vcpu, entry.live02);
    if (!input.normal_exit) {
        const auto status = CaptureNativeMsrLive(input, entry.live02);
        MemoryBarrier();
        return status == NativeMsrLiveStatus::NoNormalExit;
    }
    input.context = &entry.exit_capture.guest;
    input.read_field = ReadImage;
    if (CaptureNativeMsrLive(input, entry.live02) != NativeMsrLiveStatus::Success || !Current02(vcpu) ||
        ReadNativeMsrLive(entry.live02, Identity(vcpu, true), 0xC0000100U).status != NativeMsrValueStatus::Success)
        return Fail(vcpu, entry.live02);
    MemoryBarrier();
    return true;
}

bool ApplyCapturedNativeKgs02(VcpuContext& vcpu, GuestContext& context) {
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    const auto& owner = entry.coordinator;
    const auto* control = NativeEntryControl(vcpu);
    if (!HasNativeVmxMsrData(vcpu) || owner.quarantined || owner.vcpu != vcpu.NestedState ||
        vcpu.NestedState->generation != owner.generation || entry.exit_capture.entry_failure ||
        entry.ticket.owner != &owner || entry.ticket.epoch != owner.epoch || entry.ticket.sequence != owner.sequence ||
        entry.ticket.logical_index != owner.logical_index || control == nullptr ||
        control->phase != knhv::NativeVmEntryPhase::Pending02 || control->sequence != entry.ticket.sequence ||
        control->original_vmcs != vcpu.VmcsPhys ||
        !knhv::IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys)) return false;
    const bool continuation = entry.continuation_commit.step == knhv::NativeContinueStep::Context &&
        knhv::ValidatePreparedNestedEntry(owner, entry.ticket);
    u64 current = 0;
    if (!continuation || !VmxOk(HvVmPtrSt(&current)) || current != vcpu.NativeVmcs02Phys) return false;
    return knhv::ApplyNativeMsrLiveKernelGs(entry.live02, Identity(vcpu, true), context);
}

}  // namespace knhv_native
