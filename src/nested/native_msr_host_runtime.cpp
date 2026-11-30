#include "knhv_native_msr_host_runtime.h"
#include "knhv_debugctl_capability.h"
#include "knhv_cet_user_state.h"

namespace knhv {
namespace {

constexpr u32 kFields[] = {kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase, kVmcsFieldGuestSysenterCs,
    kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip, kVmcsFieldGuestDebugctl,
    kVmcsFieldGuestPat, kVmcsFieldGuestEfer};
constexpr u32 kMsrs[] = {0xC0000100U, 0xC0000101U, 0x174, 0x175, 0x176, 0x1D9,
    0x277, 0xC0000080U, 0xC0000102U, 0xDA0, 0x6A0, 0x6A7};
static_assert(sizeof(kMsrs) / sizeof(kMsrs[0]) == kNativeMsrLiveValues);

bool Shape(const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected) {
    return expected.origin == NativeMsrLiveOrigin::Normal02 && MatchNativeMsrLiveIdentity(runtime.capture, expected) &&
        (runtime.known & ~0xFFFU) == 0 && (runtime.known & 0xFFU) == 0xFFU &&
        (runtime.written & ~runtime.known) == 0 && (runtime.cr0 & (1ULL << 31)) != 0 &&
        (!runtime.tsc_aux_known || (runtime.tsc_aux_required && runtime.tsc_aux <= 0xFFFFFFFFULL)) &&
        (!runtime.tsc_aux_written || runtime.tsc_aux_known) &&
        (runtime.values[7] & 0x500U) == 0x500U && runtime.values[2] <= 0xFFFFFFFFULL;
}
bool Canonical(u64 value, u32 bits) {
    const u64 upper = value >> (bits - 1);
    return upper == 0 || upper == (~u64{0} >> (bits - 1));
}
bool Pat(u64 value) {
    for (u32 slot = 0; slot < 8; ++slot) {
        const u64 type = (value >> (slot * 8)) & 0xFFU;
        if (type > 7 || type == 2 || type == 3) return false;
    }
    return true;
}

}  // namespace

bool CaptureNativeMsrExitAssembly(const NativeMsrLiveInput& input, bool prefix_valid, NativeMsrExitAssembly& output) {
    output = {};
    if (!prefix_valid || input.identity.origin != NativeMsrLiveOrigin::Normal02 ||
        !MatchNativeMsrLiveIdentity(input.identity, input.identity)) return false;
    if ((input.tsc_aux_known && !input.tsc_aux_required) ||
        (input.tsc_aux_required && (!input.tsc_aux_known || input.tsc_aux > 0xFFFFFFFFULL || input.exit_msr_load_count != 0))) return false;
    output.capture = input.identity;
    output.entry_failure = !input.normal_exit;
    output.xss_required = input.xss_known;
    output.tsc_aux_required = input.tsc_aux_required;
    output.tsc_aux_known = input.tsc_aux_known;
    output.tsc_aux = input.tsc_aux_known ? input.tsc_aux : 0;
    if (input.exit_msr_load_count == 0) {
        output.kernel_gs_known = input.kernel_gs_known;
        output.xss_known = input.xss_known;
        if (output.kernel_gs_known) output.kernel_gs = input.kernel_gs;
        if (output.xss_known) output.xss = input.xss;
        output.user_cet_known = input.user_cet_known;
        output.pl3_ssp_known = input.pl3_ssp_known;
        if (output.user_cet_known) output.user_cet = input.user_cet;
        if (output.pl3_ssp_known) output.pl3_ssp = input.pl3_ssp;
    }
    output.ready = true;
    return true;
}

bool IsNativeMsrHostSource(const NativeMsrExitAssembly& source, const NativeMsrLiveIdentity& expected, bool failed) {
    return source.ready && expected.origin == NativeMsrLiveOrigin::Normal02 &&
        source.entry_failure == failed && MatchNativeMsrLiveIdentity(source.capture, expected) &&
        (!source.xss_known || source.xss_required) &&
        (source.tsc_aux_required == source.tsc_aux_known) && (!source.tsc_aux_known || source.tsc_aux <= 0xFFFFFFFFULL);
}

bool SeedNativeMsrHostRuntime(const NativeVmcsImage& image, const NativeMsrExitAssembly& source,
    const NativeMsrLiveIdentity& expected, bool failed, NativeMsrHostRuntime& runtime) {
    if (runtime.status != NativeMsrHostStatus::Idle) return false;
    runtime.status = NativeMsrHostStatus::Failed;
    if (!IsNativeMsrHostSource(source, expected, failed) || image.count > kNativeVmcsImageCapacity) return false;
    NativeMsrHostRuntime candidate{};
    candidate.capture = expected;
    candidate.entry_failure = failed;
    candidate.xss_required = source.xss_required;
    candidate.tsc_aux_required = source.tsc_aux_required;
    candidate.tsc_aux_known = source.tsc_aux_known;
    candidate.tsc_aux = source.tsc_aux;
    if (!image.Get(kVmcsFieldGuestCr0, candidate.cr0) || (candidate.cr0 & (1ULL << 31)) == 0) {
        runtime.failure_field = kVmcsFieldGuestCr0;
        return false;
    }
    for (u32 slot = 0; slot < 8; ++slot) {
        if (!image.Get(kFields[slot], candidate.values[slot])) {
            runtime.failure_field = kFields[slot];
            return false;
        }
        candidate.known |= 1U << slot;
    }
    if ((candidate.values[7] & 0x500U) != 0x500U || candidate.values[2] > 0xFFFFFFFFULL) {
        runtime.failure_field = candidate.values[2] > 0xFFFFFFFFULL ? kVmcsFieldGuestSysenterCs : kVmcsFieldGuestEfer;
        return false;
    }
    if (source.kernel_gs_known) { candidate.values[8] = source.kernel_gs; candidate.known |= 1U << 8; }
    if (source.xss_known) { candidate.values[9] = source.xss; candidate.known |= 1U << 9; }
    if (source.user_cet_known) { candidate.values[10] = source.user_cet; candidate.known |= 1U << 10; }
    if (source.pl3_ssp_known) { candidate.values[11] = source.pl3_ssp; candidate.known |= 1U << 11; }
    candidate.status = NativeMsrHostStatus::Ready;
    runtime = candidate;
    return true;
}

NativeMsrValueStatus WriteNativeMsrHostRuntime(NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected,
    const NativeMsrHostProfile& profile, u32 msr, u64 value) {
    using Status = NativeMsrValueStatus;
    const auto* host = profile.host;
    if (runtime.status != NativeMsrHostStatus::Loading || !Shape(runtime, expected) || host == nullptr || !host->ready ||
        host->generation != expected.capability_generation || host->logical_index != expected.cpu ||
        (host->capabilities.linear_bits != 48 && host->capabilities.linear_bits != 57)) return Status::BackendFailure;
    if (msr == kNativeTscAuxMsr) {
        if (!host->tsc_aux_available) return Status::Unsupported;
        if (value > 0xFFFFFFFFULL) return Status::GuestGp;
        if (!runtime.tsc_aux_required || !runtime.tsc_aux_known) return Status::BackendFailure;
        runtime.tsc_aux = value;
        runtime.tsc_aux_written = true;
        return Status::Success;
    }
    u32 slot = 0;
    while (slot < kNativeMsrLiveValues && kMsrs[slot] != msr) ++slot;
    if (slot == kNativeMsrLiveValues) return Status::Unsupported;
    if (slot < 2) return Status::GuestGp;
    if (msr == 0x174) value = static_cast<u32>(value);
    if ((msr == 0x175 || msr == 0x176 || msr == 0xC0000102U) &&
        !Canonical(value, host->capabilities.linear_bits)) return Status::GuestGp;
    if (msr == 0x1D9 && value != 0) {
        if (value != kNativeDebugctlBusLock) return Status::Unsupported;
        if (!host->capabilities.bus_lock_detect) return Status::GuestGp;
    }
    if (msr == 0x277 && !Pat(value)) return Status::GuestGp;
    if (msr == 0xC0000080U) {
        if ((host->capabilities.efer_allowed & 0x500U) != 0x500U) return Status::BackendFailure;
        if ((value & ~host->capabilities.efer_allowed) != 0 ||
            (((value ^ runtime.values[7]) & 0x100U) != 0 && (runtime.cr0 & (1ULL << 31)) != 0)) return Status::GuestGp;
        value = (value & ~0x400ULL) | (runtime.values[7] & 0x400U);
    }
    if (msr == 0xDA0) {
        if (!host->xss_available || (value & ~host->xss_arch_mask) != 0) return Status::GuestGp;
        if (!profile.xss_frame_known || (value & ~profile.xss_frame_mask) != 0) return Status::Unsupported;
    }
    if (msr == 0x6A0 || msr == 0x6A7) {
        const auto& capabilities = host->capabilities;
        const bool present = msr == 0x6A0 ? capabilities.cet_ss || capabilities.cet_ibt : capabilities.cet_ss;
        if (!present) return Status::GuestGp;
        const CetUserContract contract{capabilities.linear_bits, capabilities.cet_ss, capabilities.cet_ibt, true};
        const bool valid = msr == 0x6A0 ? IsCetUserControlValid(value, contract) :
            IsCetPl3SspValid(value, capabilities.linear_bits);
        if (!valid) return Status::GuestGp;
        if (!profile.cet_user_frame_known) return Status::Unsupported;
    }
    runtime.values[slot] = value;
    runtime.known |= 1U << slot;
    runtime.written |= 1U << slot;
    return Status::Success;
}

bool IsNativeMsrHostRuntimeSealed(const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected) {
    return runtime.status == NativeMsrHostStatus::Sealed && Shape(runtime, expected) &&
        (runtime.known & (1U << 8)) != 0 && (!runtime.xss_required || (runtime.known & (1U << 9)) != 0) &&
        (!runtime.tsc_aux_required || runtime.tsc_aux_known);
}

bool OverlayNativeMsrHostRuntime(const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected,
    NativeVmcsImage& image) {
    if (!IsNativeMsrHostRuntimeSealed(runtime, expected) || image.count > kNativeVmcsImageCapacity) return false;
    u64 previous = 0;
    for (const auto field : kFields) if (!image.Get(field, previous)) return false;
    for (u32 slot = 0; slot < 8; ++slot) if (!image.Put(kFields[slot], runtime.values[slot])) return false;
    return true;
}

}  // namespace knhv
