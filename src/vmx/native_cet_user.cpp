#include "nested_vmx_internal.h"
#include "knhv_native_cet_user_transfer.h"

namespace {
constexpr u64 kUserCet = IA32_XSS_CET_U;

bool PreservesUserCet() {
    return g_XsavesEnabled && g_XstateMode == XstateSaveXsaves && g_XstatePreservationPlan.ready &&
        g_XstatePreservationPlan.format == knhv::XstatePreservationFormat::Xsaves &&
        g_XstatePreservationPlan.supervisor == g_XsavesMask && (g_XsavesMask & kUserCet) != 0;
}

knhv::CetUserImageSource ImageSource(const VcpuContext& vcpu) {
    const auto& host = vcpu.NativeEntry->host_capabilities;
    return {&vcpu.XstateCapabilities, g_XsaveXcr0Mask, g_XsavesMask,
        static_cast<u32>(VMEXIT_XSAVE_MAX), {host.capabilities.linear_bits,
            host.capabilities.cet_ss, host.capabilities.cet_ibt, PreservesUserCet()}};
}

bool OwnerFrame(const VcpuContext& vcpu, const GuestContext& context) {
    const u32 cpu = CurrentProcessorIndex();
    return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu &&
        vcpu.HostStackTop >= VMEXIT_FRAME_SIZE &&
        reinterpret_cast<u64>(&context) == vcpu.HostStackTop - VMEXIT_FRAME_SIZE &&
        vcpu.NativeEntry->host_capabilities.logical_index == cpu;
}
}  // namespace

knhv::CetUserContract GetNativeCetUserContract() {
    knhv::CetUserContract contract{};
    int registers[4]{};
    __cpuid(registers, 0);
    if (static_cast<u32>(registers[0]) >= 7) {
        __cpuidex(registers, 7, 0);
        contract.shadow_stack = (static_cast<u32>(registers[2]) & CPUID_7_ECX_CET_SHSTK) != 0;
        contract.ibt = (static_cast<u32>(registers[3]) & CPUID_7_EDX_CET_IBT) != 0;
    }
    __cpuid(registers, static_cast<int>(0x80000000U));
    if (static_cast<u32>(registers[0]) >= 0x80000008U) {
        __cpuidex(registers, static_cast<int>(0x80000008U), 0);
        contract.linear_bits = (static_cast<u32>(registers[0]) >> 8) & 0xFFU;
    }
    contract.preserved = PreservesUserCet();
    return contract;
}

bool HasNativeCetUserImage(const VcpuContext& vcpu) {
    if (!PreservesUserCet() || vcpu.NativeEntry == nullptr) return false;
    const auto& host = vcpu.NativeEntry->host_capabilities;
    const auto& caps = vcpu.XstateCapabilities;
    const auto& component = caps.components[11];
    return host.ready && host.xss_available && (host.xss_arch_mask & kUserCet) != 0 &&
        (host.capabilities.cet_ss || host.capabilities.cet_ibt) &&
        (host.capabilities.linear_bits == 48 || host.capabilities.linear_bits == 57) &&
        caps.ready && (caps.supervisor_supported & kUserCet) != 0 &&
        component.size == 16 && component.standard_offset == 0 && (component.flags & 1U) != 0;
}

bool ReadNativeCetUserContext(const VcpuContext& vcpu, const GuestContext& context, knhv::CetUserState& state) {
    return HasNativeCetUserImage(vcpu) && OwnerFrame(vcpu, context) &&
        knhv::ReadPrivateCetUserState(ImageSource(vcpu), &context, state);
}

namespace knhv_native {
bool ApplyNativeCetUserContext(const VcpuContext& vcpu, GuestContext& context,
    const knhv::NativeMsrHostRuntime& runtime, const knhv::NativeMsrLiveIdentity& expected) {
    constexpr u32 user_fields = (1U << 10) | (1U << 11);
    if (!knhv::IsNativeMsrHostRuntimeSealed(runtime, expected)) return false;
    if (((runtime.known | runtime.written) & user_fields) == 0) return true;
    return HasNativeCetUserImage(vcpu) && OwnerFrame(vcpu, context) &&
        knhv::ApplyNativeCetUserHostImage(ImageSource(vcpu), &context, runtime, expected);
}
}  // namespace knhv_native
